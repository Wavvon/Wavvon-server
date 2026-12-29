use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use super::models::MemberRow;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::permissions::{self, ALLIANCES_MANAGE};
use crate::routes::alliance_models::*;
use crate::state::AppState;

use super::models::{AllianceRow, PendingInviteRow};

/// How long an alliance invite stays redeemable.
const INVITE_TTL_SECS: i64 = 7 * 86_400;

/// A fresh single-use invite for `alliance_id`: random, stored, expiring.
async fn mint_invite(state: &AppState, alliance_id: &str) -> Result<String, (StatusCode, String)> {
    let mut bytes = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut bytes);
    let token = hex::encode(bytes);
    let now = crate::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO alliance_invites (token, alliance_id, created_at, expires_at) VALUES ($1, $2, $3, $4)",
    )
    .bind(&token)
    .bind(alliance_id)
    .bind(now)
    .bind(now + INVITE_TTL_SECS)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(token)
}

/// What an inviting hub signs to vouch that `member` joined `alliance_id`.
/// Bound to the member's key and domain-tagged, so it can neither be
/// presented by another hub nor mistaken for anything else the hub signs.
fn member_voucher_bytes(alliance_id: &str, member: &str) -> Vec<u8> {
    let mut b = b"wavvon/alliance-member/v1\0".to_vec();
    b.extend_from_slice(alliance_id.as_bytes());
    b.push(0);
    b.extend_from_slice(member.as_bytes());
    b
}

// Invite: generate a token that another hub can use to join
pub async fn create_invite(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
) -> Result<Json<AllianceInviteResponse>, (StatusCode, String)> {
    // Inviting another hub is about this one relationship, so the grant list
    // answers for it as well as the hub-wide permission (decisions.md,
    // "Alliance permissions").
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;

    let alliance = sqlx::query_as::<_, AllianceRow>(
        "SELECT id, name, created_by, created_at FROM alliances WHERE id = $1",
    )
    .bind(&alliance_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Alliance not found".to_string()))?;

    let token = mint_invite(&state, &alliance_id).await?;

    Ok(Json(AllianceInviteResponse {
        token,
        alliance_id: alliance.id,
        alliance_name: alliance.name,
        hub_url: "self".to_string(), // The receiving hub knows our URL from the API call
    }))
}

// Joining-side: this hub's admin pastes an invite. We call the inviter to
// register, fetch the alliance details, and mirror them into our own DB.
// Without this our `list_alliances` would never show alliances we joined.
pub async fn join_alliance_local(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<JoinAllianceLocalRequest>,
) -> Result<Json<AllianceDetailResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ALLIANCES_MANAGE)?;

    let inviter_url = req.inviter_hub_url.trim_end_matches('/').to_string();
    let detail = do_join_alliance(
        &state,
        &inviter_url,
        &req.alliance_id,
        &req.invite_token,
        &req.own_hub_url,
    )
    .await?;
    // The member list came from the inviter, whose rows for the others may
    // be older than their names: read them now, not at the next hourly pass.
    let refresh = state.clone();
    tokio::spawn(async move {
        crate::alliance_names_worker::refresh_ally_names(&refresh).await;
    });
    Ok(Json(detail))
}

// ---------------------------------------------------------------------------
// Push-invite feature
// ---------------------------------------------------------------------------

/// Extract a common join sequence shared by `join_alliance_local` and
/// `accept_pending_invite` to avoid duplication.
pub(super) async fn do_join_alliance(
    state: &Arc<AppState>,
    inviter_url: &str,
    alliance_id: &str,
    invite_token: &str,
    own_hub_url: &str,
) -> Result<AllianceDetailResponse, (StatusCode, String)> {
    // An invite to an alliance this hub is already in can only be an attempt
    // to add the inviter to it: the detail below would list it as a member.
    let already: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM alliances WHERE id = $1)")
        .bind(alliance_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if already {
        return Err((
            StatusCode::CONFLICT,
            "This hub is already a member of the alliance.".to_string(),
        ));
    }

    let token = state
        .federation_client
        .authenticate(inviter_url, &state.hub_identity)
        .await
        .map_err(|e| {
            tracing::warn!("Alliance join: could not authenticate with inviter {inviter_url}: {e}");
            (
                StatusCode::BAD_GATEWAY,
                "Could not reach the inviting hub. It may be offline or its URL has changed."
                    .to_string(),
            )
        })?;

    let join_resp = state
        .federation_client
        .post_alliance_join(inviter_url, &token, alliance_id, invite_token, own_hub_url)
        .await
        .map_err(|e| {
            tracing::warn!("Alliance join: join request to {inviter_url} failed: {e}");
            (
                StatusCode::BAD_GATEWAY,
                "Could not reach the inviting hub. It may be offline or its URL has changed."
                    .to_string(),
            )
        })?;
    if !join_resp.status().is_success() {
        let status = join_resp.status();
        let body = join_resp.text().await.unwrap_or_default();
        tracing::warn!(
            "Alliance join: inviter {inviter_url} rejected join (HTTP {status}): {body}"
        );
        let msg = if status == StatusCode::FORBIDDEN || status == StatusCode::UNAUTHORIZED {
            "The invite has expired or has already been used.".to_string()
        } else if status == StatusCode::CONFLICT {
            "This hub is already a member of the alliance.".to_string()
        } else {
            "The inviting hub declined the join request. The invite may be invalid or expired."
                .to_string()
        };
        return Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            msg,
        ));
    }

    // An older inviter answers 200 with no body and no voucher; the join
    // stands, only the announcements below will be refused.
    let voucher = join_resp
        .json::<JoinAllianceResponse>()
        .await
        .map(|r| r.voucher)
        .unwrap_or_default();

    let detail = state
        .federation_client
        .get_alliance_detail(inviter_url, &token, alliance_id)
        .await
        .map_err(|e| {
            tracing::warn!("Alliance join: could not fetch detail from {inviter_url}: {e}");
            (
                StatusCode::BAD_GATEWAY,
                "Joined the alliance but could not load its details. Try refreshing the page."
                    .to_string(),
            )
        })?;

    if detail.id != alliance_id {
        tracing::warn!(
            "Alliance join: {inviter_url} answered for alliance {} when asked for {alliance_id}",
            detail.id
        );
        return Err((
            StatusCode::BAD_GATEWAY,
            "The inviting hub described a different alliance than the invite named.".to_string(),
        ));
    }

    // The member list is the inviter's word. Each hub on it is kept only if
    // the hub at its address presents that key, the inviter included, so an
    // inviter cannot seat keys of its choosing in the alliance.
    let inviter_key = match state.federation_client.get_info(inviter_url).await {
        Ok(info) => info.public_key,
        Err(e) => {
            tracing::warn!("Alliance join: could not read {inviter_url}/info: {e}");
            return Err((
                StatusCode::BAD_GATEWAY,
                "Could not reach the inviting hub. It may be offline or its URL has changed."
                    .to_string(),
            ));
        }
    };
    let own_key = state.hub_identity.public_key_hex();
    let mut verified = Vec::with_capacity(detail.members.len());
    for m in &detail.members {
        let ok = if m.hub_public_key == own_key {
            true
        } else if m.hub_url == "self" || m.hub_url == inviter_url {
            m.hub_public_key == inviter_key
        } else {
            is_member_url(&m.hub_url)
                && matches!(
                    state.federation_client.get_info(&m.hub_url).await,
                    Ok(info) if info.public_key == m.hub_public_key
                )
        };
        if ok {
            verified.push(m);
        } else {
            tracing::warn!(
                "Alliance join: {inviter_url} listed {} at {} and that address does not present it; skipping",
                m.hub_public_key,
                m.hub_url
            );
        }
    }

    // Mirror locally
    let now = crate::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO alliances (id, name, created_by, created_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&detail.id)
    .bind(&detail.name)
    .bind(&detail.created_by)
    .bind(detail.created_at)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for m in &verified {
        // `m.hub_url` is "self" whenever the inviter reported its OWN row --
        // that only means "self" from the inviter's point of view. From here
        // (the joiner), the inviter's real address is `inviter_url`. Without
        // this correction we'd persist the literal string "self" for the
        // inviter, which breaks any later federation call this hub makes
        // back to the inviter (e.g. resolving the inviter's shared-channel
        // tree) since there's no such reachable URL.
        let stored_hub_url = if m.hub_public_key == state.hub_identity.public_key_hex() {
            "self".to_string()
        } else if m.hub_url == "self" {
            inviter_url.to_string()
        } else {
            m.hub_url.clone()
        };

        sqlx::query(
            "INSERT INTO alliance_members (alliance_id, hub_public_key, hub_name, hub_url, joined_at) VALUES ($1, $2, $3, $4, $5)
             ON CONFLICT (alliance_id, hub_public_key) DO NOTHING",
        )
        .bind(&detail.id)
        .bind(&m.hub_public_key)
        .bind(&m.hub_name)
        .bind(stored_hub_url)
        .bind(m.joined_at)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    super::roles::pull_roles(state, inviter_url, &token, &detail.id).await;

    // Cache the inviter's session token for future federation calls.
    let inviter_pubkey: Option<String> = sqlx::query_scalar(
        "SELECT hub_public_key FROM alliance_members WHERE alliance_id = $1 AND hub_url = $2",
    )
    .bind(&detail.id)
    .bind(inviter_url)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    if let Some(pk) = inviter_pubkey {
        state
            .peer_tokens
            .write()
            .await
            .insert(inviter_url.to_string(), token.clone());

        let exists: Option<String> =
            sqlx::query_scalar("SELECT public_key FROM peers WHERE public_key = $1")
                .bind(&pk)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if exists.is_none() {
            for m in &detail.members {
                if m.hub_url != "self" && m.hub_url == inviter_url {
                    let _ = sqlx::query(
                        "INSERT INTO peers (public_key, name, url, added_at) VALUES ($1, $2, $3, $4)
                         ON CONFLICT (public_key) DO NOTHING",
                    )
                    .bind(&m.hub_public_key)
                    .bind(&m.hub_name)
                    .bind(&m.hub_url)
                    .bind(now)
                    .execute(&state.db)
                    .await;
                }
            }
        }
    }

    // The inviter reports its own row as "self", which is how the mirroring
    // above recognises it; its key is what vouches for us to everybody else.
    let inviter_key = detail
        .members
        .iter()
        .find(|m| m.hub_url == "self")
        .map(|m| m.hub_public_key.clone());

    // Tell the members who were already here. A join only ever told two
    // hubs — the joiner pulled the list, the inviter recorded the joiner —
    // and every hub's fan-out walks its own member rows, so without this an
    // existing member never sees the newcomer's shared channels at all.
    //
    // Best-effort: a member that is down stays behind, the same way the rest
    // of this file treats an unreachable peer. The announcement is
    // idempotent, so a later one repairs it.
    for m in inviter_key.iter().flat_map(|_| detail.members.iter()) {
        if m.hub_public_key == state.hub_identity.public_key_hex() {
            continue;
        }
        let member_url = if m.hub_url == "self" {
            inviter_url
        } else {
            m.hub_url.as_str()
        };
        if member_url == inviter_url {
            continue; // it recorded us as part of the join
        }
        let announcement = crate::routes::alliance_models::AllianceMemberAnnouncement {
            alliance_id: detail.id.clone(),
            hub_url: own_hub_url.to_string(),
            inviter_public_key: inviter_key.clone().unwrap_or_default(),
            voucher: voucher.clone(),
        };
        let target = member_url.trim_end_matches('/');
        // Announced as ourselves: the member checks the voucher against the
        // key that authenticated, not against a key the body names.
        let member_token = match state
            .federation_client
            .authenticate(target, &state.hub_identity)
            .await
        {
            Ok(t) => t,
            Err(e) => {
                tracing::warn!("Alliance member announcement to {target}: auth failed: {e}");
                continue;
            }
        };
        match state
            .http_client
            .post(format!("{target}/federation/alliance-member"))
            .bearer_auth(&member_token)
            .json(&announcement)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!(
                "Alliance member announcement to {target} refused: {}",
                r.status()
            ),
            Err(e) => tracing::warn!("Alliance member announcement to {target} failed: {e}"),
        }
    }

    tracing::info!("Joined alliance '{}' via {}", detail.name, inviter_url);
    Ok(detail)
}

/// `POST /alliances/{alliance_id}/push-invite`
/// Hub A admin pushes a direct invite to Hub B over HTTP.
pub async fn push_invite_handler(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Json(req): Json<crate::routes::alliance_models::PushInviteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    // The direct push is the same act as minting the invite, one hop shorter.
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;

    // Verify alliance exists
    let alliance = sqlx::query_as::<_, AllianceRow>(
        "SELECT id, name, created_by, created_at FROM alliances WHERE id = $1",
    )
    .bind(&alliance_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Alliance not found".to_string()))?;

    let hub_name = crate::routes::hub::current_hub_name(&state).await;
    let member_hub_names = member_hub_names(&state, &alliance_id, &hub_name).await?;
    let shared_channel_count = super::channels::shared_channel_count(&state, &alliance_id).await?;

    let invite_token = mint_invite(&state, &alliance_id).await?;

    let payload = crate::routes::alliance_models::FederationAllianceInvitePayload {
        id: Uuid::new_v4().to_string(),
        alliance_id: alliance.id,
        alliance_name: alliance.name,
        from_hub_url: req.own_hub_url.clone(),
        from_hub_name: hub_name,
        from_hub_public_key: state.hub_identity.public_key_hex(),
        invite_token,
        message: req.message.clone(),
        member_hub_names: Some(member_hub_names),
        shared_channel_count: Some(shared_channel_count),
    };

    let target_url = req.target_hub_url.trim_end_matches('/').to_string();
    // The target shows the sender to its admins, so it takes the sender from
    // who authenticated, not from the payload.
    let token = state
        .federation_client
        .authenticate(&target_url, &state.hub_identity)
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Failed to reach target hub: {e}"),
            )
        })?;
    let resp = state
        .http_client
        .post(format!("{target_url}/federation/alliance-invite"))
        .bearer_auth(&token)
        .json(&payload)
        .send()
        .await
        .map_err(|e| {
            (
                StatusCode::BAD_GATEWAY,
                format!("Failed to reach target hub: {e}"),
            )
        })?;

    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            format!("Target hub rejected invite: {body}"),
        ));
    }

    Ok(StatusCode::OK)
}

/// Every member of `alliance_id`, oldest first, this hub under `own_name`:
/// its own row keeps the name it had when the alliance was made.
async fn member_hub_names(
    state: &AppState,
    alliance_id: &str,
    own_name: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let own_key = state.hub_identity.public_key_hex();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT hub_public_key, hub_name FROM alliance_members
         WHERE alliance_id = $1 ORDER BY joined_at, hub_public_key",
    )
    .bind(alliance_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(rows
        .into_iter()
        .map(|(key, name)| {
            if key == own_key {
                own_name.to_string()
            } else {
                name
            }
        })
        .collect())
}

const MAX_PENDING_INVITES_PER_SENDER: i64 = 5;
/// Bounds on what an inviter may have stored here about its alliance.
const MAX_INVITE_MEMBER_NAMES: usize = 256;
const MAX_INVITE_MEMBER_NAME_LEN: usize = 200;

/// `POST /federation/alliance-invite`
/// Hub B receives a pushed invite from Hub A (no auth required).
pub async fn receive_federation_alliance_invite(
    State(state): State<Arc<AppState>>,
    peer: crate::auth::middleware::PeerHub,
    Json(payload): Json<crate::routes::alliance_models::FederationAllianceInvitePayload>,
) -> Result<StatusCode, (StatusCode, String)> {
    if payload.from_hub_public_key != peer.public_key {
        return Err((
            StatusCode::FORBIDDEN,
            "from_hub_public_key is not the calling hub".to_string(),
        ));
    }
    let now = crate::auth::handlers::unix_timestamp();

    if let Some(names) = &payload.member_hub_names {
        if names.len() > MAX_INVITE_MEMBER_NAMES
            || names
                .iter()
                .any(|n| n.chars().count() > MAX_INVITE_MEMBER_NAME_LEN)
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "member_hub_names is too long".to_string(),
            ));
        }
    }
    if payload.shared_channel_count.is_some_and(|c| c < 0) {
        return Err((
            StatusCode::BAD_REQUEST,
            "shared_channel_count cannot be negative".to_string(),
        ));
    }
    let member_hub_names = payload
        .member_hub_names
        .as_ref()
        .map(|n| serde_json::to_string(n).unwrap_or_else(|_| "[]".to_string()));

    // Each invite waits in front of an admin; a sender gets a few at a time.
    let pending: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM pending_alliance_invites WHERE from_hub_public_key = $1",
    )
    .bind(&peer.public_key)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if pending >= MAX_PENDING_INVITES_PER_SENDER {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "too many pending invites from this hub".to_string(),
        ));
    }

    sqlx::query(
        "INSERT INTO pending_alliance_invites
         (id, alliance_id, alliance_name, from_hub_url, from_hub_name, from_hub_public_key, invite_token, created_at, message,
          member_hub_names, shared_channel_count)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11) ON CONFLICT (id) DO NOTHING",
    )
    .bind(&payload.id)
    .bind(&payload.alliance_id)
    .bind(&payload.alliance_name)
    .bind(&payload.from_hub_url)
    .bind(&payload.from_hub_name)
    .bind(&payload.from_hub_public_key)
    .bind(&payload.invite_token)
    .bind(now)
    .bind(payload.message.as_deref())
    .bind(member_hub_names)
    .bind(payload.shared_channel_count)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    tracing::info!(
        "Received alliance invite from '{}' for alliance '{}'",
        payload.from_hub_name,
        payload.alliance_name
    );

    Ok(StatusCode::OK)
}

/// `GET /alliances/pending-invites`
/// List all pending push invites received by this hub (requires `alliances.manage`).
pub async fn list_pending_invites(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<crate::routes::alliance_models::PendingAllianceInviteRow>>, (StatusCode, String)>
{
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ALLIANCES_MANAGE)?;

    let rows = sqlx::query_as::<_, PendingInviteRow>(
        "SELECT id, alliance_id, alliance_name, from_hub_url, from_hub_name, from_hub_public_key, invite_token, created_at, message, member_hub_names, shared_channel_count
         FROM pending_alliance_invites
         ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(
                |r| crate::routes::alliance_models::PendingAllianceInviteRow {
                    id: r.id,
                    alliance_id: r.alliance_id,
                    alliance_name: r.alliance_name,
                    from_hub_url: r.from_hub_url,
                    from_hub_name: r.from_hub_name,
                    from_hub_public_key: r.from_hub_public_key,
                    invite_token: r.invite_token,
                    created_at: r.created_at,
                    message: r.message,
                    member_hub_names: r
                        .member_hub_names
                        .and_then(|n| serde_json::from_str(&n).ok()),
                    shared_channel_count: r.shared_channel_count,
                },
            )
            .collect(),
    ))
}

/// `POST /alliances/pending-invites/{invite_id}/accept`
/// Accept a pending push invite, join the alliance, and remove the invite row.
/// The request body must contain `own_hub_url` — the publicly reachable URL of
/// this hub — so the inviting hub can call back to verify identity.
pub async fn accept_pending_invite(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(invite_id): Path<String>,
    Json(req): Json<crate::routes::alliance_models::AcceptPendingInviteRequest>,
) -> Result<Json<AllianceDetailResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ALLIANCES_MANAGE)?;

    let invite = sqlx::query_as::<_, PendingInviteRow>(
        "SELECT id, alliance_id, alliance_name, from_hub_url, from_hub_name, from_hub_public_key, invite_token, created_at, message, member_hub_names, shared_channel_count
         FROM pending_alliance_invites WHERE id = $1",
    )
    .bind(&invite_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Pending invite not found".to_string()))?;

    let inviter_url = invite.from_hub_url.trim_end_matches('/').to_string();

    let detail = do_join_alliance(
        &state,
        &inviter_url,
        &invite.alliance_id,
        &invite.invite_token,
        &req.own_hub_url,
    )
    .await?;

    // Remove the pending invite now that we've successfully joined.
    sqlx::query("DELETE FROM pending_alliance_invites WHERE id = $1")
        .bind(&invite_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(detail))
}

/// `DELETE /alliances/pending-invites/{invite_id}`
/// Decline (remove) a pending push invite.
pub async fn decline_pending_invite(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(invite_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ALLIANCES_MANAGE)?;

    sqlx::query("DELETE FROM pending_alliance_invites WHERE id = $1")
        .bind(&invite_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

// Join: a remote hub calls this with an invite token to join the alliance
pub async fn join_alliance(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Path(alliance_id): Path<String>,
    Json(req): Json<JoinAllianceRequest>,
) -> Result<Json<JoinAllianceResponse>, (StatusCode, String)> {
    let now = crate::auth::handlers::unix_timestamp();

    // Spend the invite: it must exist for this alliance, be unexpired and
    // unused. One statement, so two hubs cannot both redeem it.
    let spent: Option<String> = sqlx::query_scalar(
        "UPDATE alliance_invites SET used_at = $3
          WHERE token = $1 AND alliance_id = $2 AND used_at IS NULL AND expires_at > $3
          RETURNING token",
    )
    .bind(&req.invite_token)
    .bind(&alliance_id)
    .bind(now)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if spent.is_none() {
        return Err((StatusCode::FORBIDDEN, "Invalid invite token".to_string()));
    }

    // The member is the hub that authenticated to make this call. The URL it
    // gives has to answer for that same key, or we would record a key paired
    // with an address someone else controls.
    if !is_member_url(&req.hub_url) {
        return Err((
            StatusCode::BAD_REQUEST,
            "hub_url must be an http(s) URL without query or fragment".to_string(),
        ));
    }
    let hub_info = state
        .federation_client
        .get_info(&req.hub_url)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Cannot reach hub: {e}")))?;
    if hub_info.public_key != peer.public_key {
        return Err((
            StatusCode::FORBIDDEN,
            "The hub URL does not answer for the joining hub's key".to_string(),
        ));
    }

    sqlx::query(
        "INSERT INTO alliance_members (alliance_id, hub_public_key, hub_name, hub_url, joined_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (alliance_id, hub_public_key) DO NOTHING",
    )
    .bind(&alliance_id)
    .bind(&hub_info.public_key)
    .bind(&hub_info.name)
    .bind(&req.hub_url)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Also peer with them if not already peered
    let peer_exists: Option<String> =
        sqlx::query_scalar("SELECT public_key FROM peers WHERE public_key = $1")
            .bind(&hub_info.public_key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if peer_exists.is_none() {
        sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ($1, $2, $3, $4)")
            .bind(&hub_info.public_key)
            .bind(&hub_info.name)
            .bind(&req.hub_url)
            .bind(now)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    tracing::info!(
        "Hub '{}' joined alliance {}",
        hub_info.name,
        &alliance_id[..8]
    );

    let voucher = state
        .hub_identity
        .sign(&member_voucher_bytes(&alliance_id, &peer.public_key));
    Ok(Json(JoinAllianceResponse {
        voucher: hex::encode(voucher.to_bytes()),
    }))
}

/// `POST /federation/alliance-member`
///
/// "I joined this alliance, and here is a member's signature saying I was
/// invited." Sent by a hub that has just joined, to every other member it
/// learned about from the inviter.
///
/// It exists because a join only ever told two hubs: the joiner pulled the
/// member list from the inviter, and the inviter recorded the joiner. Nobody
/// told the members who were already there, and every hub's fan-out walks its
/// **own** member rows — so in an alliance of three, the hub that was there
/// first kept asking the one hub it knew and never saw the newcomer's shared
/// channels at all. The federation client's own comment claimed membership was
/// "already replicated to every hub at join time"; this is what makes that
/// true.
///
/// No new trust: the announcement carries the same invite token
/// `create_invite` mints — a signature by the inviting hub over the alliance
/// id — and the receiver verifies it against a hub **already in its own
/// member list**. A stranger cannot write itself into an alliance, and an
/// existing member cannot use it to reach an alliance it is not in.
pub async fn receive_alliance_member(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Json(req): Json<crate::routes::alliance_models::AllianceMemberAnnouncement>,
) -> Result<StatusCode, (StatusCode, String)> {
    // We must be in this alliance ourselves. Answering otherwise would let any
    // hub discover whether an alliance exists here.
    let ours: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE alliance_id = $1 AND hub_public_key = $2)",
    )
    .bind(&req.alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if !ours {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }

    // The voucher must be a member we already know.
    let voucher: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE alliance_id = $1 AND hub_public_key = $2)",
    )
    .bind(&req.alliance_id)
    .bind(&req.inviter_public_key)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if !voucher {
        return Err((
            StatusCode::FORBIDDEN,
            "Vouching hub is not a member of this alliance".to_string(),
        ));
    }

    // The voucher names the hub presenting it: a voucher another member was
    // given proves nothing about this caller.
    let sig = hex::decode(&req.voucher)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid voucher hex".to_string()))?;
    wavvon_identity::verify_signature(
        &req.inviter_public_key,
        &member_voucher_bytes(&req.alliance_id, &peer.public_key),
        &sig,
    )
    .map_err(|_| (StatusCode::FORBIDDEN, "Invalid voucher".to_string()))?;

    // The address it gives has to answer for the key that authenticated.
    if !is_member_url(&req.hub_url) {
        return Err((
            StatusCode::BAD_REQUEST,
            "hub_url must be an http(s) URL without query or fragment".to_string(),
        ));
    }
    let hub_info = state
        .federation_client
        .get_info(&req.hub_url)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Cannot reach hub: {e}")))?;
    if hub_info.public_key != peer.public_key {
        return Err((
            StatusCode::FORBIDDEN,
            "The hub URL does not answer for the announcing hub's key".to_string(),
        ));
    }

    let now = crate::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO alliance_members (alliance_id, hub_public_key, hub_name, hub_url, joined_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (alliance_id, hub_public_key) DO NOTHING",
    )
    .bind(&req.alliance_id)
    .bind(&hub_info.public_key)
    .bind(&hub_info.name)
    .bind(&req.hub_url)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query(
        "INSERT INTO peers (public_key, name, url, added_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(&hub_info.public_key)
    .bind(&hub_info.name)
    .bind(&req.hub_url)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    tracing::info!(
        "Alliance {}: hub '{}' announced by {}",
        &req.alliance_id[..8.min(req.alliance_id.len())],
        hub_info.name,
        &req.inviter_public_key[..8.min(req.inviter_public_key.len())],
    );
    Ok(StatusCode::OK)
}

/// `DELETE /federation/alliance-member`
///
/// "I am leaving this alliance." Sent by a hub to every member it knows, and
/// it removes **the caller's own row** — a hub can unmake only its own
/// membership, so `PeerHub` is the whole authorisation: it names who is
/// asking, and nothing else is claimed.
///
/// Without it a departure was local. The partners kept the row, kept calling
/// the hub, kept showing it as a member — and, since `alliance_members` is
/// what `require_alliance_visibility` reads, a hub that had left could still
/// read the channels shared into the alliance it left.
pub async fn receive_alliance_member_left(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Json(req): Json<crate::routes::alliance_models::AllianceMemberDeparture>,
) -> Result<StatusCode, (StatusCode, String)> {
    sqlx::query("DELETE FROM alliance_members WHERE alliance_id = $1 AND hub_public_key = $2")
        .bind(&req.alliance_id)
        .bind(&peer.public_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::allied::members::left_alliance(&state, &peer.public_key, &req.alliance_id).await;

    tracing::info!(
        "Alliance {}: hub {} left",
        &req.alliance_id[..8.min(req.alliance_id.len())],
        &peer.public_key[..8.min(peer.public_key.len())],
    );
    Ok(StatusCode::OK)
}

/// Tell every other member that this hub is leaving `alliance_id`.
///
/// Best-effort per member, like the join announcement: a member that is down
/// keeps a stale row until it asks again (`get_alliance` reconciles). Called
/// before the local rows go, because afterwards there is nobody left to tell.
pub(super) async fn announce_departure(state: &Arc<AppState>, alliance_id: &str) {
    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for m in members {
        if m.hub_url == "self" || m.hub_url.is_empty() {
            continue;
        }
        let Some(token) = crate::federation::peer_token(state, &m.hub_url).await else {
            continue;
        };
        let target = m.hub_url.trim_end_matches('/');
        let body = crate::routes::alliance_models::AllianceMemberDeparture {
            alliance_id: alliance_id.to_string(),
        };
        match state
            .http_client
            .delete(format!("{target}/federation/alliance-member"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!("Alliance departure to {target} refused: {}", r.status()),
            Err(e) => tracing::warn!("Alliance departure to {target} failed: {e}"),
        }
    }
}

/// Pull in members this hub has not heard of, from the members it has.
///
/// The join announcement is best-effort by nature: a hub that is down when
/// somebody joins is told nothing, and nothing re-sends. Without a second
/// route to the same fact, one missed message would blind a hub to a member
/// for good — the exact failure the announcement was added to fix, one level
/// down.
///
/// So the question "who is in this alliance" answers itself: whenever a local
/// caller asks, this hub asks the members it knows and adds whoever they name.
/// Only additions, and only from hubs already in this alliance — a member
/// vouches for a member, which is the same standing the announcement requires.
/// A peer's own call does not reconcile, which is what keeps two hubs from
/// asking each other about each other forever.
pub(crate) async fn reconcile_members(state: &Arc<AppState>, alliance_id: &str) {
    let known = sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let ours = state.hub_identity.public_key_hex();
    for m in &known {
        if m.hub_url == "self" || m.hub_url.is_empty() {
            continue;
        }
        let Some(token) = crate::federation::peer_token(state, &m.hub_url).await else {
            continue;
        };
        let Ok(detail) = state
            .federation_client
            .get_alliance_detail(&m.hub_url, &token, alliance_id)
            .await
        else {
            continue;
        };

        for reported in detail.members {
            if reported.hub_public_key == ours
                || known
                    .iter()
                    .any(|k| k.hub_public_key == reported.hub_public_key)
            {
                continue;
            }
            // "self" is self *from the reporter's* point of view — its own
            // address is the one we just called.
            let url = if reported.hub_url == "self" {
                m.hub_url.clone()
            } else {
                reported.hub_url.clone()
            };
            // The reporter's word is checked like a joiner's: the address has
            // to answer for the key it is listed under.
            if !is_member_url(&url)
                || !matches!(
                    state.federation_client.get_info(&url).await,
                    Ok(info) if info.public_key == reported.hub_public_key
                )
            {
                continue;
            }
            let now = crate::auth::handlers::unix_timestamp();
            let _ = sqlx::query(
                "INSERT INTO alliance_members (alliance_id, hub_public_key, hub_name, hub_url, joined_at) VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (alliance_id, hub_public_key) DO NOTHING",
            )
            .bind(alliance_id)
            .bind(&reported.hub_public_key)
            .bind(&reported.hub_name)
            .bind(&url)
            .bind(reported.joined_at)
            .execute(&state.db)
            .await;
            let _ = sqlx::query(
                "INSERT INTO peers (public_key, name, url, added_at) VALUES ($1, $2, $3, $4)
                 ON CONFLICT (public_key) DO NOTHING",
            )
            .bind(&reported.hub_public_key)
            .bind(&reported.hub_name)
            .bind(&url)
            .bind(now)
            .execute(&state.db)
            .await;
            tracing::info!(
                "Alliance {}: learned of member {} from {}",
                &alliance_id[..8.min(alliance_id.len())],
                &reported.hub_public_key[..8.min(reported.hub_public_key.len())],
                &m.hub_public_key[..8.min(m.hub_public_key.len())],
            );
        }
    }
    super::roles::pull_all_roles(state, alliance_id).await;
}

/// A member address is a base URL the hub appends paths to. A path is fine
/// (a farm hosts hubs under `/hub/<slug>`); a query or fragment would swallow
/// the appended path and let the member choose what we fetch.
fn is_member_url(url: &str) -> bool {
    reqwest::Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.query().is_none()
            && u.fragment().is_none()
            && u.username().is_empty()
            && u.password().is_none()
    })
}

#[cfg(test)]
mod tests {
    use super::is_member_url;

    #[test]
    fn member_url_refuses_what_would_swallow_the_path() {
        assert!(is_member_url("https://hub.example"));
        assert!(is_member_url("https://farm.example/hub/abc"));
        assert!(!is_member_url("https://evil.example/x#"));
        assert!(!is_member_url("https://evil.example/x?a="));
        assert!(!is_member_url("https://u:p@evil.example"));
        assert!(!is_member_url("file:///etc/passwd"));
        assert!(!is_member_url("self"));
    }
}
