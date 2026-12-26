use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::Deserialize;

use super::models;
use crate::auth::middleware::AuthUser;
use crate::federation::client::Vouch;
use crate::permissions;
use crate::routes::alliance_models::*;
use crate::routes::post_models::{
    CreatePostRequest, CreateReplyRequest, PostDetail, PostListParams, PostSummary,
    ReplyListParams, ReplyView,
};
use crate::routes::posts::ReactionRequest;
use crate::state::AppState;

use super::models::{EffectiveChannelRow, LocalMessageRow, MemberRow};

/// Resolves the effective shared-channel set for an alliance: explicit
/// `alliance_shared_channels` rows, plus (for rows with
/// `include_descendants = true`) every channel reachable by following
/// `parent_id` down from the shared root. Depth-guarded at 32 to protect
/// against pathological parent chains. This is computed at read time (no
/// descendant rows are materialized), so it gives live semantics: a child
/// created after the share still shows up, and unsharing the root drops
/// the whole subtree.
///
/// The returned rows form well-rooted trees: `parent_id` is set to `None`
/// whenever the real parent is not itself part of the effective set.
/// Order is depth-first-ish (depth, then display_order) so categories tend
/// to precede their children.
/// The member of `alliance_id` that owns `channel_id`, with a token for it.
/// Walks the other members asking each for its shared channels; a cached
/// token that is refused is dropped and that member asked once more.
pub(super) async fn owning_member(
    state: &AppState,
    alliance_id: &str,
    channel_id: &str,
) -> Result<Option<(MemberRow, String)>, (StatusCode, String)> {
    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for member in members {
        for retry in [false, true] {
            let Some(token) = crate::federation::peer_token(state, &member.hub_url).await else {
                break;
            };
            match state
                .federation_client
                .get_alliance_shared_channels(&member.hub_url, &token, alliance_id)
                .await
            {
                Ok(shared) if shared.iter().any(|s| s.channel_id == channel_id) => {
                    return Ok(Some((member, token)));
                }
                Ok(_) => break,
                Err(_) if !retry => {
                    crate::federation::forget_peer_token(state, &member.hub_url).await
                }
                Err(_) => break,
            }
        }
    }
    // No member answered as the owner. If the one that last listed it did not
    // answer at all, it is unreachable rather than gone (Wavvon-server#729).
    let last_owner = last_known_owner(state, alliance_id, channel_id).await;
    if last_owner.is_some() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "The hub that owns this alliance channel did not answer".to_string(),
        ));
    }
    Ok(None)
}

/// Keeps the last list a member gave, so its channels stay visible while it
/// is down. Best effort: a failure here only loses that memory.
async fn remember_channels(
    state: &AppState,
    alliance_id: &str,
    hub_public_key: &str,
    channels: &[SharedChannelResponse],
) {
    let Ok(json) = serde_json::to_string(channels) else {
        return;
    };
    let now = crate::auth::handlers::unix_timestamp();
    if let Err(e) = sqlx::query(
        "INSERT INTO alliance_peer_channels (alliance_id, hub_public_key, channels, fetched_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (alliance_id, hub_public_key) DO UPDATE SET channels = $3, fetched_at = $4",
    )
    .bind(alliance_id)
    .bind(hub_public_key)
    .bind(json)
    .bind(now)
    .execute(&state.db)
    .await
    {
        tracing::warn!("could not remember an ally's channels: {e}");
    }
}

/// The last list a member that is still in the alliance gave, marked unreachable.
async fn last_known_channels(
    state: &AppState,
    alliance_id: &str,
    hub_public_key: &str,
) -> Vec<SharedChannelResponse> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT c.channels FROM alliance_peer_channels c
           JOIN alliance_members m ON m.alliance_id = c.alliance_id AND m.hub_public_key = c.hub_public_key
          WHERE c.alliance_id = $1 AND c.hub_public_key = $2",
    )
    .bind(alliance_id)
    .bind(hub_public_key)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten();
    let mut channels: Vec<SharedChannelResponse> = json
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    for c in &mut channels {
        c.unreachable = true;
    }
    channels
}

/// The member that last listed , if it is still in the alliance.
async fn last_known_owner(state: &AppState, alliance_id: &str, channel_id: &str) -> Option<String> {
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT c.hub_public_key, c.channels FROM alliance_peer_channels c
           JOIN alliance_members m ON m.alliance_id = c.alliance_id AND m.hub_public_key = c.hub_public_key
          WHERE c.alliance_id = $1",
    )
    .bind(alliance_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    rows.into_iter().find_map(|(key, json)| {
        let channels: Vec<SharedChannelResponse> = serde_json::from_str(&json).ok()?;
        channels
            .iter()
            .any(|c| c.channel_id == channel_id)
            .then_some(key)
    })
}

/// How many channels the members of `alliance_id` share into it: this hub's
/// own effective set plus each other member's, asked over federation. A
/// category is a container rather than a channel, so it is not counted; a
/// member that cannot be reached is left out of the sum.
pub(super) async fn shared_channel_count(
    state: &AppState,
    alliance_id: &str,
) -> Result<i64, (StatusCode, String)> {
    let channels = |rows: &[SharedChannelResponse]| rows.iter().filter(|c| !c.is_category).count();

    let local = effective_shared_channels(&state.db, alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let mut count = local.iter().filter(|c| !c.is_category).count();

    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for member in members {
        for retry in [false, true] {
            let Some(token) = crate::federation::peer_token(state, &member.hub_url).await else {
                break;
            };
            match state
                .federation_client
                .get_alliance_shared_channels(&member.hub_url, &token, alliance_id)
                .await
            {
                Ok(shared) => {
                    count += channels(&shared);
                    break;
                }
                Err(_) if !retry => {
                    crate::federation::forget_peer_token(state, &member.hub_url).await
                }
                Err(e) => {
                    tracing::warn!(
                        "Shared-channel count for alliance {alliance_id}: {} unreachable: {e}",
                        member.hub_url
                    );
                    break;
                }
            }
        }
    }
    Ok(count as i64)
}

pub(super) async fn effective_shared_channels(
    db: &sqlx::PgPool,
    alliance_id: &str,
) -> Result<Vec<EffectiveChannelRow>, sqlx::Error> {
    let mut rows = sqlx::query_as::<_, EffectiveChannelRow>(
        "WITH RECURSIVE shared_tree AS (
            SELECT c.id, c.name, c.channel_type, c.is_category, c.parent_id, c.display_order,
                   0 AS depth, asc_.include_descendants AS include_descendants
            FROM alliance_shared_channels asc_
            JOIN channels c ON c.id = asc_.channel_id
            WHERE asc_.alliance_id = $1
            UNION ALL
            SELECT c.id, c.name, c.channel_type, c.is_category, c.parent_id, c.display_order,
                   t.depth + 1, t.include_descendants
            FROM channels c
            JOIN shared_tree t ON c.parent_id = t.id
            WHERE t.include_descendants AND t.depth < 32
        )
        SELECT id, name, channel_type, is_category, parent_id
        FROM (
            SELECT DISTINCT ON (id) id, name, channel_type, is_category, parent_id, display_order, depth
            FROM shared_tree
            ORDER BY id, depth
        ) ranked
        ORDER BY depth, display_order",
    )
    .bind(alliance_id)
    .fetch_all(db)
    .await?;

    let ids: std::collections::HashSet<String> = rows.iter().map(|r| r.id.clone()).collect();
    for row in rows.iter_mut() {
        if let Some(pid) = &row.parent_id {
            if !ids.contains(pid) {
                row.parent_id = None;
            }
        }
    }

    Ok(rows)
}

pub async fn share_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Json(req): Json<ShareChannelRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // Both halves, and the second one is the point (decisions.md, "Alliance
    // permissions"): sharing a channel is also a channel act, so managing one
    // federation link must not let someone expose a private channel they
    // cannot even read.
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;
    permissions::channel_permissions(&state.db, &user.public_key, &req.channel_id)
        .await?
        .require(permissions::CHANNELS_MANAGE)?;

    // Verify alliance exists
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM alliances WHERE id = $1")
        .bind(&alliance_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }

    // Verify channel exists. Any space type is shareable -- no channel_type
    // restriction here; sharing a category is what enables `include_descendants`.
    let ch_exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(&req.channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if ch_exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    let now = crate::auth::handlers::unix_timestamp();

    let inserted = sqlx::query(
        "INSERT INTO alliance_shared_channels (alliance_id, channel_id, shared_at, include_descendants)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (alliance_id, channel_id)
         DO UPDATE SET include_descendants = EXCLUDED.include_descendants
         WHERE alliance_shared_channels.include_descendants IS DISTINCT FROM EXCLUDED.include_descendants",
    )
    .bind(&alliance_id)
    .bind(&req.channel_id)
    .bind(now)
    .bind(req.include_descendants)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .rows_affected();

    // What the old per-share policies defaulted to, as ordinary permissions of
    // the base role: read, write and join voice. Only when the channel has
    // nothing set for the alliance yet, so a share that is added again never
    // undoes what its owner chose.
    if inserted > 0 {
        let base = permissions::alliance_base_role_id(&alliance_id);
        let defaults = vec![
            permissions::MESSAGES_READ.to_string(),
            permissions::MESSAGES_SEND.to_string(),
            permissions::VOICE_JOIN.to_string(),
            permissions::EVENTS_CREATE.to_string(),
            permissions::STICKERS_EXTERNAL.to_string(),
        ];
        sqlx::query(
            "INSERT INTO channel_alliance_overwrites
                 (channel_id, alliance_id, role_id, permission, allow, created_at)
             SELECT $1, $2, $3, p, TRUE, $5 FROM unnest($4::text[]) AS p
             WHERE NOT EXISTS (SELECT 1 FROM channel_alliance_overwrites
                               WHERE channel_id = $1 AND role_id = $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(&req.channel_id)
        .bind(&alliance_id)
        .bind(&base)
        .bind(&defaults)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    Ok(StatusCode::OK)
}

pub async fn unshare_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // Same pair as sharing: unsharing is the same channel act in reverse, and
    // an asymmetric check would let a delegate undo a decision they could not
    // have made.
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;
    permissions::channel_permissions(&state.db, &user.public_key, &channel_id)
        .await?
        .require(permissions::CHANNELS_MANAGE)?;

    sqlx::query("DELETE FROM alliance_shared_channels WHERE alliance_id = $1 AND channel_id = $2")
        .bind(&alliance_id)
        .bind(&channel_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

/// Query params accepted by `GET /alliances/:id/channels`.
#[derive(Deserialize, Default)]
pub struct ListSharedChannelsQuery {
    /// Set by `FederationClient::get_alliance_shared_channels` when this
    /// request is itself a federation hop resolving another hub's members.
    /// Without this, an alliance with mutually-aware members would have
    /// each hub's remote-merge step call the other's, which calls back into
    /// the first, and so on -- an unbounded A<->B<->... cycle. Real
    /// (browser) clients never set this, so they still get the full merged
    /// view across every member hub.
    #[serde(default)]
    pub local_only: bool,
}

pub async fn list_shared_channels(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Query(q): Query<ListSharedChannelsQuery>,
) -> Result<Json<Vec<SharedChannelResponse>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // A stale member list loses content silently, and this is the read that
    // depends on it. Local callers only: a peer answers `local_only` and must
    // not start a second conversation about who is here.
    if !q.local_only && !models::caller_is_peer(&state, &user.public_key).await? {
        super::membership::reconcile_members(&state, &alliance_id).await;
    }
    let hub_key = state.hub_identity.public_key_hex();

    // 1) Locally shared channels -- the effective set (explicit shares plus
    // live-expanded descendants of any include_descendants=true share).
    let rows = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let local_hub_name = crate::routes::hub::current_hub_name(&state).await;
    let mut out: Vec<SharedChannelResponse> = rows
        .into_iter()
        .map(|r| SharedChannelResponse {
            channel_id: r.id,
            channel_name: r.name,
            hub_public_key: hub_key.clone(),
            hub_name: local_hub_name.clone(),
            channel_type: r.channel_type,
            parent_id: r.parent_id,
            is_category: r.is_category,
            unreachable: false,
        })
        .collect();

    if q.local_only {
        return Ok(Json(out));
    }

    // 2) Remote members' shared channels via federation. Skip ourselves; if a
    //    peer is unreachable or auth fails, drop them silently — the user gets
    //    a partial view rather than a hard error.
    let members = sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(&alliance_id)
    .bind(&hub_key)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for member in members {
        let Some(token) = crate::federation::peer_token(&state, &member.hub_url).await else {
            tracing::warn!(
                "Alliance peer {} unreachable: auth failed",
                &member.hub_public_key[..16.min(member.hub_public_key.len())]
            );
            out.extend(last_known_channels(&state, &alliance_id, &member.hub_public_key).await);
            continue;
        };

        match state
            .federation_client
            .get_alliance_shared_channels(&member.hub_url, &token, &alliance_id)
            .await
        {
            Ok(remote) => {
                remember_channels(&state, &alliance_id, &member.hub_public_key, &remote).await;
                // The peer fills in its own hub_public_key/hub_name; trust that.
                out.extend(remote);
            }
            Err(e) => {
                tracing::warn!(
                    "Alliance peer {} unreachable: fetch failed: {e}",
                    &member.hub_public_key[..16.min(member.hub_public_key.len())]
                );
                out.extend(last_known_channels(&state, &alliance_id, &member.hub_public_key).await);
                // Re-authenticate on the next request rather than reuse a
                // token the peer may have stopped honouring.
                crate::federation::forget_peer_token(&state, &member.hub_url).await;
            }
        }
    }

    Ok(Json(out))
}

/// Send a message to an alliance channel. If the channel is locally owned
/// we just delegate to the normal send path; otherwise we federate to the
/// peer that owns it. The peer sees the message as coming from THIS hub
/// (federation auth uses the hub identity, not the user's). That's a
/// known tradeoff -- proper user-as-sender across hubs would require
/// peer hubs to recognize foreign user identities, which is its own
/// feature. For now, content goes through, sender attribution doesn't.
pub async fn post_alliance_channel_message(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Json(req): Json<crate::routes::chat_models::SendMessageRequest>,
) -> Result<
    (
        StatusCode,
        Json<crate::routes::chat_models::MessageResponse>,
    ),
    (StatusCode, String),
> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // A peer hub holds no role here: it posts on the strength of the alliance
    // share, capped by what `everyone` may do in that channel (below).
    let peer = models::caller_is_peer(&state, &user.public_key).await?;
    if !peer {
        let perms = crate::permissions::user_permissions(&state.db, &user.public_key).await?;
        perms.require(crate::permissions::MESSAGES_SEND)?;
    }

    // Locally-owned alliance channel (explicit share, or a descendant of an
    // include_descendants share)? Reuse the regular send path.
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if let Some(local) = effective.iter().find(|c| c.id == channel_id) {
        if local.is_category || !matches!(local.channel_type.as_str(), "text" | "voice" | "forum") {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "channel type '{}' does not accept alliance messages",
                    if local.is_category {
                        "category"
                    } else {
                        local.channel_type.as_str()
                    }
                ),
            ));
        }
        if peer {
            let perms = crate::permissions::visitor_channel_permissions(
                &state.db,
                &alliance_id,
                &super::vouched_roles(&headers),
                &channel_id,
            )
            .await?;
            return crate::routes::messages::send_message_with(
                State(state),
                user,
                channel_id,
                req,
                perms,
            )
            .await;
        }
        return crate::routes::messages::send_message(
            State(state),
            user,
            Path(channel_id),
            Json(req),
        )
        .await;
    }

    // A peer asking about a channel this hub does not own gets no further: it
    // must not turn this hub into a relay that walks the alliance for it.
    if peer {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }

    // Otherwise, find the peer that owns this channel and proxy.
    // The owning hub sees neither this hub's mutes nor its rate limits, so
    // they are applied here, before the hop.
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let prefixed = format!(
        "{}{}",
        relay_label(&state, &user.public_key).await,
        req.content
    );

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .send_message(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            req.id.as_deref(),
            &prefixed,
            // Uploaded through this hub to the owning hub already
            // (`upload_alliance_attachment`): these are its ids.
            &req.attachment_ids,
            // Held by the owning hub already (`ensure_alliance_sticker`).
            req.sticker_id.as_deref(),
        )
        .await
        .map(|mut m| {
            for a in m.attachments.iter_mut() {
                a.via_alliance(&alliance_id);
            }
            if let Some(s) = m.sticker.as_mut() {
                sticker_via_alliance(s, &alliance_id, &member);
            }
            (StatusCode::CREATED, Json(m))
        })
        .map_err(|e| relay_error(e, "Failed to deliver message to peer"))
}

/// Delete a message in an alliance channel. A member of the owning hub deletes
/// as they would at home; a visitor, relayed by their own hub, may delete
/// someone else's message only if the channel grants `messages.manage` to the
/// base role or to a role their hub vouched for.
pub async fn delete_alliance_message(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id, message_id)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let peer = models::caller_is_peer(&state, &user.public_key).await?;

    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == channel_id) {
        if !peer {
            return crate::routes::messages::delete_message(
                State(state),
                user,
                Path((channel_id, message_id)),
            )
            .await;
        }
        let perms = crate::permissions::visitor_channel_permissions(
            &state.db,
            &alliance_id,
            &super::vouched_roles(&headers),
            &channel_id,
        )
        .await?;
        crate::routes::messages::delete_message_as(
            &state,
            "",
            &channel_id,
            &message_id,
            perms.has(crate::permissions::MESSAGES_MANAGE),
        )
        .await?;
        crate::apps::events::publish_hub_event_from(
            &state,
            "message.deleted_by_visitor",
            None,
            None,
            Some(&channel_id),
            Some(&user.public_key),
            serde_json::json!({ "message_id": message_id, "alliance_id": alliance_id }),
        )
        .await;
        return Ok(StatusCode::NO_CONTENT);
    }
    if peer {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }

    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .delete_message(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &message_id,
        )
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| relay_error(e, "Failed to delete message on peer"))
}

/// List posts in an alliance-shared forum channel: read-through proxy to
/// the owning hub, same pattern as `get_alliance_channel_messages`. A
/// locally-owned channel delegates straight to the local forum handler
/// (which enforces the `channel_type == 'forum'` gate itself); a
/// peer-owned channel is resolved by walking alliance members and proxied
/// over federation. See forum.md section 9 -- read-only first slice, no
/// replication, owning hub stays authoritative.
pub async fn get_alliance_forum_posts(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Query(params): Query<PostListParams>,
) -> Result<Json<Vec<PostSummary>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;

    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if effective.iter().any(|c| c.id == channel_id) {
        let perms = shared_channel_read_permissions(
            &state,
            &user.public_key,
            &channel_id,
            &alliance_id,
            &headers,
        )
        .await?;
        let reader = reader_of(&state, user, &headers).await?;
        return crate::routes::posts::list_posts_with(state, reader, channel_id, params, perms)
            .await;
    }
    if models::caller_is_peer(&state, &user.public_key).await? {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }

    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .get_forum_posts(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            params.cursor.as_deref(),
            params.limit,
            params.tag.as_deref(),
        )
        .await
        .map(|mut posts| {
            for a in posts.iter_mut().flat_map(|p| p.attachments.iter_mut()) {
                a.via_alliance(&alliance_id);
            }
            Json(posts)
        })
        .map_err(|e| relay_error(e, "Failed to fetch forum posts from peer"))
}

/// Get one post (with its reply page) from an alliance-shared forum
/// channel. Same owner-resolution + proxy shape as
/// [`get_alliance_forum_posts`].
pub async fn get_alliance_forum_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id, post_id)): Path<(String, String, String)>,
    Query(params): Query<ReplyListParams>,
) -> Result<Json<PostDetail>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;

    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if effective.iter().any(|c| c.id == channel_id) {
        let perms = shared_channel_read_permissions(
            &state,
            &user.public_key,
            &channel_id,
            &alliance_id,
            &headers,
        )
        .await?;
        let reader = reader_of(&state, user, &headers).await?;
        return crate::routes::posts::get_post_with(
            state, reader, channel_id, post_id, params, perms,
        )
        .await;
    }
    if models::caller_is_peer(&state, &user.public_key).await? {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }

    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .get_forum_post(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &post_id,
            params.after.as_deref(),
            params.limit,
        )
        .await
        .map(|mut post| {
            let own = post.summary.attachments.iter_mut();
            let replies = post
                .replies
                .iter_mut()
                .flat_map(|r| r.attachments.iter_mut());
            for a in own.chain(replies) {
                a.via_alliance(&alliance_id);
            }
            Json(post)
        })
        .map_err(|e| relay_error(e, "Failed to fetch forum post from peer"))
}

/// Create a post in an alliance-shared forum channel. Locally-owned
/// channels delegate straight to the local handler (the real calling user's
/// own `create_posts` permission applies, as usual). A peer-owned channel is
/// proxied to the owning hub's dedicated federation write endpoint, carrying
/// the calling user's own pubkey as the asserted author -- see forum.md §9
/// "Proxied writes" and `FederationClient::create_forum_post`.
pub async fn post_alliance_forum_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Json(req): Json<CreatePostRequest>,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == channel_id) {
        return crate::routes::posts::create_post(State(state), user, Path(channel_id), Json(req))
            .await;
    }

    // The owning hub sees neither this hub's mutes nor its rate limits, so
    // they are applied here, before the hop.
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .create_forum_post(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            req.id.as_deref(),
            &user.public_key,
            &req.title,
            &req.body,
        )
        .await
        .map(|d| (StatusCode::CREATED, Json(d)))
        .map_err(|e| relay_error(e, "Failed to create forum post on peer"))
}

/// Create a reply in an alliance-shared forum channel's post. Same
/// local-vs-proxy split as [`post_alliance_forum_post`].
pub async fn post_alliance_forum_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id)): Path<(String, String, String)>,
    Json(req): Json<CreateReplyRequest>,
) -> Result<(StatusCode, Json<ReplyView>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == channel_id) {
        return crate::routes::posts::create_reply(
            State(state),
            user,
            Path((channel_id, post_id)),
            Json(req),
        )
        .await;
    }

    // The owning hub sees neither this hub's mutes nor its rate limits, so
    // they are applied here, before the hop.
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .create_forum_reply(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &post_id,
            req.id.as_deref(),
            &user.public_key,
            &req.body,
            req.reply_to_id.as_deref(),
        )
        .await
        .map(|v| (StatusCode::CREATED, Json(v)))
        .map_err(|e| relay_error(e, "Failed to create forum reply on peer"))
}

/// React to a post in an alliance-shared forum channel. Same local-vs-proxy
/// split as [`post_alliance_forum_post`], as are the three below: removing a
/// post reaction, and adding or removing one on a reply.
pub async fn react_alliance_forum(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id)): Path<(String, String, String)>,
    Json(req): Json<ReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let target = ForumReaction {
        alliance_id,
        channel_id,
        post_id,
        reply_id: None,
        emoji: req.emoji,
        add: true,
    };
    relay_forum_reaction(state, user, target).await
}

pub async fn unreact_alliance_forum(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id, emoji)): Path<(String, String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let target = ForumReaction {
        alliance_id,
        channel_id,
        post_id,
        reply_id: None,
        emoji,
        add: false,
    };
    relay_forum_reaction(state, user, target).await
}

pub async fn react_alliance_forum_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id, reply_id)): Path<(String, String, String, String)>,
    Json(req): Json<ReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let target = ForumReaction {
        alliance_id,
        channel_id,
        post_id,
        reply_id: Some(reply_id),
        emoji: req.emoji,
        add: true,
    };
    relay_forum_reaction(state, user, target).await
}

pub async fn unreact_alliance_forum_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id, reply_id, emoji)): Path<(
        String,
        String,
        String,
        String,
        String,
    )>,
) -> Result<StatusCode, (StatusCode, String)> {
    let target = ForumReaction {
        alliance_id,
        channel_id,
        post_id,
        reply_id: Some(reply_id),
        emoji,
        add: false,
    };
    relay_forum_reaction(state, user, target).await
}

struct ForumReaction {
    alliance_id: String,
    channel_id: String,
    post_id: String,
    reply_id: Option<String>,
    emoji: String,
    add: bool,
}

async fn relay_forum_reaction(
    state: Arc<AppState>,
    user: AuthUser,
    r: ForumReaction,
) -> Result<StatusCode, (StatusCode, String)> {
    use crate::routes::posts;

    models::require_alliance_visibility(&state, &user.public_key, &r.alliance_id).await?;
    let effective = effective_shared_channels(&state.db, &r.alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == r.channel_id) {
        let (cid, pid) = (r.channel_id, r.post_id);
        let body = Json(ReactionRequest {
            emoji: r.emoji.clone(),
        });
        return match (r.reply_id, r.add) {
            (None, true) => {
                posts::add_post_reaction(State(state), user, Path((cid, pid)), body).await
            }
            (None, false) => {
                posts::remove_post_reaction(State(state), user, Path((cid, pid, r.emoji))).await
            }
            (Some(rid), true) => {
                posts::add_reply_reaction(State(state), user, Path((cid, pid, rid)), body).await
            }
            (Some(rid), false) => {
                posts::remove_reply_reaction(State(state), user, Path((cid, pid, rid, r.emoji)))
                    .await
            }
        };
    }

    // The owning hub sees neither this hub's mutes nor its rate limits, so
    // they are applied here, before the hop. Taking a reaction back is not
    // posting, so a muted member may still do it.
    if r.add {
        crate::routes::messages::require_may_post(&state, &user.public_key, &r.channel_id).await?;
    }
    let Some((member, token)) = owning_member(&state, &r.alliance_id, &r.channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &r.alliance_id, &user.public_key).await?;
    let resp = state
        .federation_client
        .forum_reaction(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &r.alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &r.channel_id,
            &r.post_id,
            r.reply_id.as_deref(),
            &user.public_key,
            &r.emoji,
            r.add,
        )
        .await
        .map_err(|e| relay_error(e, "Failed to relay forum reaction to peer"))?;

    if resp.status().is_success() {
        Ok(if r.add {
            StatusCode::CREATED
        } else {
            StatusCode::NO_CONTENT
        })
    } else {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        Err((
            StatusCode::from_u16(status.as_u16()).unwrap_or(StatusCode::BAD_GATEWAY),
            body,
        ))
    }
}

/// Retract (soft-delete) a post in an alliance-shared forum channel. Same
/// local-vs-proxy split as [`post_alliance_forum_post`]: a locally-owned
/// channel delegates straight to the local delete handler, which already
/// enforces "author or `manage_posts`". A peer-owned channel is proxied to
/// the owning hub's dedicated federation retraction endpoint (forum.md §9
/// "Origin-hub retraction"), carrying the calling user's own pubkey as the
/// asserted author -- the owning hub is the one that verifies the target
/// row actually belongs to this hub's user; retraction of someone else's
/// content is rejected there (403), never silently no-op'd here.
pub async fn delete_alliance_forum_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == channel_id) {
        return crate::routes::posts::delete_post(State(state), user, Path((channel_id, post_id)))
            .await;
    }

    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .delete_forum_post(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &post_id,
            &user.public_key,
        )
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| relay_error(e, "Failed to delete forum post on peer"))
}

/// Retract (soft-delete) a reply in an alliance-shared forum channel's post.
/// Same local-vs-proxy split as [`delete_alliance_forum_post`].
pub async fn delete_alliance_forum_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, post_id, reply_id)): Path<(String, String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if effective.iter().any(|c| c.id == channel_id) {
        return crate::routes::posts::delete_reply(
            State(state),
            user,
            Path((channel_id, post_id, reply_id)),
        )
        .await;
    }

    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .delete_forum_reply(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &post_id,
            &reply_id,
            &user.public_key,
        )
        .await
        .map(|_| StatusCode::NO_CONTENT)
        .map_err(|e| relay_error(e, "Failed to delete forum reply on peer"))
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/attachments
///
/// A file on its way into an alliance channel. In a channel this hub owns it
/// is stored like any upload: a member's under the channel's send permission,
/// a peer hub's under what the alliance share lets its visitors do. In a
/// channel another hub owns, a member's file goes straight on to that hub,
/// which keeps it as this hub's upload until the relayed message claims it;
/// nothing stays here. The answer points the client at this hub's
/// `/alliances/{alliance_id}/uploads/{id}` for a file held elsewhere.
pub async fn upload_alliance_attachment(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    mut multipart: axum::extract::Multipart,
) -> Result<(StatusCode, Json<crate::attachments::AttachmentRef>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let peer = models::caller_is_peer(&state, &user.public_key).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let owned = effective
        .iter()
        .any(|c| c.id == channel_id && !c.is_category && c.channel_type != "banner");
    if owned && !peer {
        return crate::routes::uploads::upload_file(
            State(state),
            user,
            Path(channel_id),
            multipart,
        )
        .await;
    }
    let max = crate::routes::hub::read_upload_cap(&state.db).await as usize;
    if owned {
        crate::permissions::visitor_channel_permissions(
            &state.db,
            &alliance_id,
            &super::vouched_roles(&headers),
            &channel_id,
        )
        .await?
        .require(crate::permissions::MESSAGES_SEND)?;
        let (bytes, name, as_file) =
            crate::routes::uploads::read_file(&mut multipart, max, false).await?;
        let stored = crate::attachments::ingest(
            &state.db,
            crate::attachments::Upload {
                channel_id,
                uploader: user.public_key,
                name,
                bytes,
                as_file,
                banner: false,
            },
        )
        .await?;
        return Ok((StatusCode::CREATED, Json(stored)));
    }
    // A peer must not turn this hub into a relay that walks the alliance.
    if peer {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }
    let perms = crate::permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(crate::permissions::MESSAGES_SEND)?;
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let (bytes, name, as_file) =
        crate::routes::uploads::read_file(&mut multipart, max, false).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    let mut stored = state
        .federation_client
        .upload_attachment(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &name,
            bytes,
            as_file,
        )
        .await
        .map_err(|e| relay_error(e, "Failed to deliver the file to peer"))?;
    stored.via_alliance(&alliance_id);
    Ok((StatusCode::CREATED, Json(stored)))
}

/// A sticker the owning hub holds, read through this hub
/// (`get_alliance_sticker`) like an attachment, so a reader never contacts a
/// hub they did not choose. A sticker with no origin is the owning hub's
/// own, so the owner is named as its origin: a reader who saves it must not
/// take this hub for one that holds it.
fn sticker_via_alliance(
    s: &mut crate::routes::stickers::StickerRef,
    alliance_id: &str,
    owner: &MemberRow,
) {
    if let Some(sha) = s.url.strip_prefix("/stickers/") {
        s.url = format!("/alliances/{alliance_id}/stickers/{sha}");
    }
    if s.origin_hub_url.is_none() {
        s.origin_hub_url = Some(owner.hub_url.clone());
        s.origin_hub_name = Some(owner.hub_name.clone());
    }
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/stickers
///
/// `POST /channels/{id}/stickers` for a shared channel: the hub that owns the
/// channel holds the sticker, fetching it from its origin, and answers its id
/// for the message that follows. A member's hub relays the call; the owning
/// hub weighs it with the visitor's permissions there.
pub async fn ensure_alliance_sticker(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Json(req): Json<crate::routes::stickers::EnsureRequest>,
) -> Result<(StatusCode, Json<crate::routes::stickers::StickerRef>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let peer = models::caller_is_peer(&state, &user.public_key).await?;
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let owned = effective
        .iter()
        .any(|c| c.id == channel_id && !c.is_category && c.channel_type != "banner");
    if owned {
        let perms = if peer {
            crate::permissions::visitor_channel_permissions(
                &state.db,
                &alliance_id,
                &super::vouched_roles(&headers),
                &channel_id,
            )
            .await?
        } else {
            crate::permissions::channel_permissions(&state.db, &user.public_key, &channel_id)
                .await?
        };
        return crate::routes::stickers::ensure_sticker_with(&state, &user.public_key, &perms, req)
            .await;
    }
    // A peer must not turn this hub into a relay that walks the alliance.
    if peer {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }
    crate::permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(crate::permissions::MESSAGES_SEND)?;
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    let mut held = state
        .federation_client
        .ensure_sticker(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &req,
        )
        .await
        .map_err(|e| relay_error(e, "Failed to ask peer for the sticker"))?;
    sticker_via_alliance(&mut held, &alliance_id, &member);
    Ok((StatusCode::CREATED, Json(held)))
}

/// GET /alliances/{alliance_id}/stickers/{sha256}
///
/// A sticker's bytes from whichever member hub holds them, as
/// [`get_alliance_upload`] does for files.
pub async fn get_alliance_sticker(
    State(state): State<Arc<AppState>>,
    Path((alliance_id, sha)): Path<(String, String)>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    if !crate::routes::stickers::valid_sha256(&sha) {
        return Err((StatusCode::NOT_FOUND, "Sticker not found".to_string()));
    }
    proxy_from_members(
        &state,
        &alliance_id,
        &format!("stickers/{sha}"),
        "Sticker not found",
    )
    .await
}

/// GET /alliances/{alliance_id}/uploads/{id}
///
/// Streams an attachment from whichever member hub holds it, so a reader of an
/// allied channel never contacts a hub it did not choose. Public like
/// `/uploads/{id}`: an `<img>` sends no token, and this adds nothing the
/// holding hub does not already serve. The reader's own headers are applied
/// whatever the holder sent, and only a re-encoded image stays inline.
/// Bounds one member hub's answer, body included.
const UPLOAD_PROXY_TIMEOUT_SECS: u64 = 60;

pub async fn get_alliance_upload(
    State(state): State<Arc<AppState>>,
    Path((alliance_id, id)): Path<(String, String)>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    if uuid::Uuid::parse_str(&id).is_err() {
        return Err((StatusCode::NOT_FOUND, "File not found".to_string()));
    }
    proxy_from_members(
        &state,
        &alliance_id,
        &format!("uploads/{id}"),
        "File not found",
    )
    .await
}

/// Streams `path` from the first other member hub of the alliance that serves
/// it, with this hub's own headers on the answer.
async fn proxy_from_members(
    state: &AppState,
    alliance_id: &str,
    path: &str,
    missing: &str,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use axum::http::{header, HeaderValue};
    let known: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM alliances WHERE id = $1)")
        .bind(alliance_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if !known {
        return Err((StatusCode::NOT_FOUND, missing.to_string()));
    }
    let members: Vec<String> = sqlx::query_scalar(
        "SELECT hub_url FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for hub_url in members {
        // Anonymous callers drive this fetch, and a member hub chooses what
        // its URL answers: every hop goes through the SSRF check.
        let url = format!("{}/{path}", hub_url.trim_end_matches('/'));
        let Ok(resp) = crate::routes::preview::fetch_checked(
            &url,
            state.allow_private_webhooks,
            std::time::Duration::from_secs(UPLOAD_PROXY_TIMEOUT_SECS),
        )
        .await
        else {
            continue;
        };
        let status = resp.status();
        if !status.is_success() && status != StatusCode::GONE {
            continue;
        }
        let header_of = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let ctype = header_of(header::CONTENT_TYPE).unwrap_or_default();
        let inline = matches!(ctype.as_str(), "image/webp" | "image/jpeg")
            && header_of(header::CONTENT_DISPOSITION).is_some_and(|d| d.starts_with("inline"));
        let disposition = if inline {
            "inline".to_string()
        } else {
            header_of(header::CONTENT_DISPOSITION)
                .filter(|d| d.starts_with("attachment"))
                .unwrap_or_else(|| "attachment".to_string())
        };
        let mut out =
            axum::response::Response::new(axum::body::Body::from_stream(resp.bytes_stream()));
        *out.status_mut() = status;
        let h = out.headers_mut();
        for (name, value) in [
            (header::CONTENT_TYPE, ctype),
            (header::CONTENT_DISPOSITION, disposition),
        ] {
            if let Ok(v) = HeaderValue::from_str(&value) {
                h.insert(name, v);
            }
        }
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=31536000, immutable"),
        );
        return Ok(out);
    }
    Err((StatusCode::NOT_FOUND, missing.to_string()))
}

/// [`shared_channel_permissions`] for a read. A visitor refused here gets a
/// stable code rather than the missing-permission text: their own hub relays
/// it unchanged, and their client has to tell "this channel is closed to you"
/// apart from a partner that is down. Voice says the same with
/// `voice_join_not_granted`.
/// Who a read of a shared forum is for. A peer relaying for one of its members
/// names the member, and `me` on reactions has to be theirs: their proxied
/// reactions are recorded under their key, never under the peer hub's.
/// Permissions are settled before this, against the peer and its vouch.
pub(super) async fn reader_of(
    state: &AppState,
    user: AuthUser,
    headers: &HeaderMap,
) -> Result<AuthUser, (StatusCode, String)> {
    match super::vouched_member(headers) {
        Some(member) if models::caller_is_peer(state, &user.public_key).await? => Ok(AuthUser {
            public_key: member,
            identity_id: None,
            ..user
        }),
        _ => Ok(user),
    }
}

pub(super) async fn shared_channel_read_permissions(
    state: &AppState,
    public_key: &str,
    channel_id: &str,
    alliance_id: &str,
    headers: &HeaderMap,
) -> Result<crate::permissions::UserPermissions, (StatusCode, String)> {
    let perms =
        shared_channel_permissions(state, public_key, channel_id, alliance_id, headers).await?;
    if perms.has(crate::permissions::MESSAGES_READ) {
        return Ok(perms);
    }
    if models::caller_is_peer(state, public_key).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "alliance_read_not_granted".to_string(),
        ));
    }
    perms.require(crate::permissions::MESSAGES_READ)?;
    Ok(perms)
}

/// What the caller may do in a channel this hub owns and shares: a member's
/// own channel permissions, or, for a federating peer relaying for one of its
/// members, what this channel grants the alliance's base role and the roles the
/// peer vouched for. `@everyone` plays no part.
async fn shared_channel_permissions(
    state: &AppState,
    public_key: &str,
    channel_id: &str,
    alliance_id: &str,
    headers: &HeaderMap,
) -> Result<crate::permissions::UserPermissions, (StatusCode, String)> {
    if models::caller_is_peer(state, public_key).await? {
        crate::permissions::visitor_channel_permissions(
            &state.db,
            alliance_id,
            &super::vouched_roles(headers),
            channel_id,
        )
        .await
    } else {
        crate::permissions::channel_permissions(&state.db, public_key, channel_id).await
    }
}

/// The head of what an allied hub posts for its member, so attribution
/// survives the hub-as-sender hop: "[alice via wavvon.example] ".
pub(crate) async fn relay_label(state: &AppState, member: &str) -> String {
    let name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
            .bind(member)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let hub = crate::routes::hub::current_hub_name(state).await;
    let who = name.unwrap_or_else(|| member.chars().take(16).collect());
    format!("[{who} via {hub}] ")
}

/// A label a peer hub sent, kept to one short line: it heads a card here.
pub(crate) fn peer_label(label: Option<String>) -> Option<String> {
    let line: String = label?
        .chars()
        .filter(|c| !c.is_control())
        .take(120)
        .collect();
    let line = line.trim();
    (!line.is_empty()).then(|| format!("{line} "))
}

/// A relayed call that failed: the owning hub's own refusal is passed on to the
/// person who asked (a permission it withheld is theirs to see), anything else
/// is a bad gateway.
pub(super) fn relay_error(e: anyhow::Error, what: &str) -> (StatusCode, String) {
    if let Some(r) = e.downcast_ref::<crate::federation::client::PeerRefused>() {
        if let Some(status) = StatusCode::from_u16(r.status)
            .ok()
            .filter(StatusCode::is_client_error)
        {
            return (status, r.body.clone());
        }
    }
    (StatusCode::BAD_GATEWAY, format!("{what}: {e}"))
}

/// The alliances `peer` belongs to that share `channel_id`, directly or
/// through a shared ancestor with its subtree included.
pub(crate) async fn alliances_sharing(
    db: &sqlx::PgPool,
    channel_id: &str,
    peer: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let chain = permissions::ancestor_chain(db, channel_id).await?;
    sqlx::query_scalar(
        "SELECT DISTINCT s.alliance_id FROM alliance_shared_channels s
         JOIN alliance_members am
           ON am.alliance_id = s.alliance_id AND am.hub_public_key = $2
         WHERE s.channel_id = ANY($1) AND (s.channel_id = $3 OR s.include_descendants)",
    )
    .bind(&chain)
    .bind(peer)
    .bind(channel_id)
    .fetch_all(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

pub async fn get_alliance_channel_messages(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Query(page): Query<crate::routes::paging::PageQuery>,
) -> Result<Json<Vec<crate::routes::chat_models::MessageResponse>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // Same page size as a local channel's history (messages.rs), newest first.
    let limit = page.limit.unwrap_or(50).clamp(1, 100);

    // Locally-owned alliance channel (explicit share, or a descendant of an
    // include_descendants share)? Just read directly.
    let effective = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let local_entry = effective.iter().find(|c| c.id == channel_id);

    if let Some(local) = local_entry {
        // Non-message spaces (categories, banners, spawners) don't have a
        // message history to read -- an empty list is simpler for clients
        // than special-casing every alliance-channel view.
        if local.is_category || !matches!(local.channel_type.as_str(), "text" | "voice" | "forum") {
            return Ok(Json(Vec::new()));
        }
        shared_channel_read_permissions(
            &state,
            &user.public_key,
            &channel_id,
            &alliance_id,
            &headers,
        )
        .await?;

        let rows = sqlx::query_as::<_, LocalMessageRow>(
            "SELECT m.id, m.channel_id, m.sender, u.display_name as sender_name,
                    m.content, m.created_at, m.edited_at, m.embeds, m.game,
                    m.masquerade, m.reply_to, m.sticker_id, m.poll_id
             FROM messages m LEFT JOIN users u ON m.sender = u.public_key
             WHERE m.channel_id = $1
               AND m.visible_to_pubkey IS NULL
               AND ($2::text IS NULL OR (m.created_at, m.id) <
                    ((SELECT created_at FROM messages WHERE id = $2), $2))
             ORDER BY m.created_at DESC, m.id DESC LIMIT $3",
        )
        .bind(&channel_id)
        .bind(page.cursor())
        .bind(limit)
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        let mut out: Vec<crate::routes::chat_models::MessageResponse> =
            Vec::with_capacity(rows.len());
        let ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
        let mut attachments =
            crate::attachments::load(&state.db, crate::attachments::Owner::Message, &ids).await?;
        let reply_ids: Vec<String> = rows.iter().filter_map(|r| r.reply_to.clone()).collect();
        let replies =
            crate::routes::messages::batch_load_reply_contexts(&state.db, &reply_ids).await?;
        let sticker_ids: Vec<String> = rows.iter().filter_map(|r| r.sticker_id.clone()).collect();
        let stickers = crate::routes::stickers::load_refs(&state.db, &sticker_ids).await?;
        for r in rows {
            let reactions =
                crate::routes::messages::load_reactions(&state.db, &r.id, &user.public_key).await?;
            let attachments = attachments.remove(&r.id).unwrap_or_default();
            out.push(crate::routes::chat_models::MessageResponse {
                id: r.id,
                channel_id: r.channel_id,
                sender: r.sender,
                sender_name: r.sender_name,
                content: r.content,
                created_at: r.created_at,
                edited_at: r.edited_at,
                attachments,
                reactions,
                reply_to: r
                    .reply_to
                    .as_deref()
                    .and_then(|id| replies.get(id).cloned()),
                visible_to_pubkey: None,
                reply_count: 0,
                embeds: r
                    .embeds
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|s| serde_json::from_str(s).ok()),
                game: r
                    .game
                    .as_deref()
                    .filter(|s| !s.is_empty())
                    .and_then(|s| serde_json::from_str(s).ok()),
                masquerade: crate::routes::messages::parse_json(r.masquerade),
                sticker: r
                    .sticker_id
                    .as_deref()
                    .and_then(|id| stickers.get(id).cloned()),
                // Like reply context: shown on the owning hub, where a click
                // has an app to reach.
                components: None,
                poll_id: r.poll_id,
            });
        }
        return Ok(Json(out));
    }

    // A peer asking about a channel this hub does not own gets no further: it
    // must not turn this hub into a relay that walks the alliance for it.
    if models::caller_is_peer(&state, &user.public_key).await? {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }

    // Otherwise the channel must belong to a peer member of this alliance.
    // Walk members and ask each one if they own this channel.
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found on any member hub".to_string(),
        ));
    };

    // The peer owns it -- federate the message read.
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .get_messages(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            limit,
            page.cursor(),
        )
        .await
        .map(|mut messages| {
            for a in messages.iter_mut().flat_map(|m| m.attachments.iter_mut()) {
                a.via_alliance(&alliance_id);
            }
            for s in messages.iter_mut().filter_map(|m| m.sticker.as_mut()) {
                sticker_via_alliance(s, &alliance_id, &member);
            }
            Json(messages)
        })
        .map_err(|e| relay_error(e, "Failed to fetch messages from peer"))
}
