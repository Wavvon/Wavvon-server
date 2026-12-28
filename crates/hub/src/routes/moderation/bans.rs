use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;

use crate::auth::middleware::AuthUser;
use crate::permissions::{
    self, MODERATION_BAN_PERMANENT, MODERATION_BAN_TEMPORARY, MODERATION_KICK, MODERATION_MUTE,
    MODERATION_TIMEOUT,
};
use crate::routes::moderation_models::*;
use crate::routes::paging::PageQuery;
use crate::state::AppState;

use super::exit::{end_membership, Exit};
use super::models::{require_can_moderate, require_moderator, BanRow, MuteRow};

// --- Ban ---

/// Whether the target already carries a sanction with no end in `table`
/// (`bans` or `mutes`). Replacing one with a timed sanction lifts it, so it
/// needs the permission that sets the permanent kind, not the weaker one.
async fn is_permanent(
    state: &AppState,
    table: &str,
    target: &str,
) -> Result<bool, (StatusCode, String)> {
    let found: Option<i64> = sqlx::query_scalar(&format!(
        "SELECT 1::BIGINT FROM {table} WHERE target_public_key = $1 AND expires_at IS NULL"
    ))
    .bind(target)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(found.is_some())
}

pub async fn ban_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<BanRequest>,
) -> Result<(StatusCode, Json<BanResponse>), (StatusCode, String)> {
    // Which permission this needs is decided by the request, not the route:
    // the split is by irreversibility, and a caller who may cool someone off
    // for an hour is not thereby allowed to end their membership for good.
    let needed = match req.duration_seconds {
        Some(_) => MODERATION_BAN_TEMPORARY,
        None => MODERATION_BAN_PERMANENT,
    };
    require_moderator(&state, &user.public_key, needed).await?;
    let target = req.target_public_key.to_ascii_lowercase();
    crate::routes::input::require_known_user(&state.db, &target).await?;
    require_can_moderate(&state, &user.public_key, &target, needed).await?;
    if needed == MODERATION_BAN_TEMPORARY && is_permanent(&state, "bans", &target).await? {
        require_can_moderate(&state, &user.public_key, &target, MODERATION_BAN_PERMANENT).await?;
    }

    let now = crate::auth::handlers::unix_timestamp();
    let expires_at = match req.duration_seconds {
        // A zero-length ban is a request the caller did not mean: it would
        // read as permanent everywhere downstream, which is the opposite of
        // what they asked for.
        Some(0) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "duration_seconds must be greater than zero".to_string(),
            ))
        }
        Some(secs) => Some(now + secs as i64),
        None => None,
    };

    ban_member(
        &state,
        &user.public_key,
        &target,
        req.reason.as_deref(),
        expires_at,
        now,
        serde_json::json!({}),
    )
    .await?;

    Ok((
        StatusCode::CREATED,
        Json(BanResponse {
            target_public_key: target,
            banned_by: user.public_key,
            reason: req.reason,
            expires_at,
            created_at: now,
        }),
    ))
}

/// Bans `target` once the caller has checked `actor` may: the ban row, the
/// ban-evasion flag, the end of the membership and the `member.banned`
/// event. Every way of banning someone comes through here, so a ban reads the
/// same in the audit log whichever page it was given from. `extra` is merged
/// into the event payload.
pub(crate) async fn ban_member(
    state: &Arc<AppState>,
    actor: &str,
    target: &str,
    reason: Option<&str>,
    expires_at: Option<i64>,
    now: i64,
    extra: serde_json::Value,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO bans (target_public_key, banned_by, reason, expires_at, created_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (target_public_key) DO UPDATE SET banned_by = excluded.banned_by, reason = excluded.reason, expires_at = excluded.expires_at, created_at = excluded.created_at",
    )
    .bind(target)
    .bind(actor)
    .bind(reason)
    .bind(expires_at)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    crate::ban_evasion::flag_banned(&state.db, target, expires_at, now)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    end_membership(state, target, Exit::Banned, Some(actor)).await?;

    tracing::info!("Banned user: {}", target.get(..16).unwrap_or(target));

    let mut payload = serde_json::json!({ "reason": reason, "expires_at": expires_at });
    if let (Some(into), serde_json::Value::Object(more)) = (payload.as_object_mut(), extra) {
        into.extend(more);
    }
    crate::apps::events::publish_hub_event(
        state,
        "member.banned",
        Some(actor),
        Some(target),
        None,
        payload,
    )
    .await;
    Ok(())
}

/// The `ban_user` action of a report review: a permanent ban of the reported
/// message's author, on the same terms as `POST /moderation/bans`. Reviewing
/// reports is not by itself the right to end someone's membership for good,
/// nor to do it to someone who outranks you.
pub(crate) async fn ban_from_report(
    state: &Arc<AppState>,
    actor: &str,
    target: &str,
    report_id: &str,
) -> Result<(), (StatusCode, String)> {
    require_can_moderate(state, actor, target, MODERATION_BAN_PERMANENT).await?;
    ban_member(
        state,
        actor,
        target,
        Some("Report action"),
        None,
        crate::auth::handlers::unix_timestamp(),
        serde_json::json!({ "report_id": report_id }),
    )
    .await
}

pub async fn unban_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(target_key): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_BAN_PERMANENT)?;

    let lifted = sqlx::query("DELETE FROM bans WHERE target_public_key = $1")
        .bind(&target_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .rows_affected()
        > 0;
    crate::ban_evasion::unflag(&state.db, &target_key)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if lifted && crate::allied::members::is_visitor(&state, &target_key).await? {
        crate::allied::guest::channels_changed(&state);
    }

    // Unbanning someone who was not banned changed nothing, so it records nothing.
    if lifted {
        crate::apps::events::publish_hub_event(
            &state,
            "member.unbanned",
            Some(&user.public_key),
            Some(&target_key),
            None,
            serde_json::json!({}),
        )
        .await;
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_bans(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<BanResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_BAN_PERMANENT)?;

    let rows = sqlx::query_as::<_, BanRow>(
        "SELECT target_public_key, banned_by, reason, expires_at, created_at FROM bans
         WHERE ($1::text IS NULL OR (created_at, target_public_key) <
                ((SELECT created_at FROM bans WHERE target_public_key = $1), $1))
         ORDER BY created_at DESC, target_public_key DESC
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| BanResponse {
                target_public_key: r.target_public_key,
                banned_by: r.banned_by,
                reason: r.reason,
                expires_at: r.expires_at,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

// --- Mute ---

pub async fn mute_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<MuteRequest>,
) -> Result<(StatusCode, Json<MuteResponse>), (StatusCode, String)> {
    require_moderator(&state, &user.public_key, MODERATION_MUTE).await?;
    let target = req.target_public_key.to_ascii_lowercase();
    crate::routes::input::require_known_user(&state.db, &target).await?;
    require_can_moderate(&state, &user.public_key, &target, MODERATION_MUTE).await?;

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO mutes (target_public_key, muted_by, reason, expires_at, created_at) VALUES ($1, $2, $3, NULL, $4)
         ON CONFLICT (target_public_key) DO UPDATE SET muted_by = excluded.muted_by, reason = excluded.reason, expires_at = excluded.expires_at, created_at = excluded.created_at",
    )
    .bind(&target)
    .bind(&user.public_key)
    .bind(&req.reason)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    tracing::info!("Muted user: {}", target.get(..16).unwrap_or(&target));

    Ok((
        StatusCode::CREATED,
        Json(MuteResponse {
            target_public_key: target,
            muted_by: user.public_key,
            reason: req.reason,
            expires_at: None,
            created_at: now,
        }),
    ))
}

pub async fn unmute_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(target_key): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_MUTE)?;

    sqlx::query("DELETE FROM mutes WHERE target_public_key = $1")
        .bind(&target_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_mutes(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<MuteResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_MUTE)?;

    let rows = sqlx::query_as::<_, MuteRow>(
        "SELECT target_public_key, muted_by, reason, expires_at, created_at FROM mutes
         WHERE ($1::text IS NULL OR (created_at, target_public_key) <
                ((SELECT created_at FROM mutes WHERE target_public_key = $1), $1))
         ORDER BY created_at DESC, target_public_key DESC
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| MuteResponse {
                target_public_key: r.target_public_key,
                muted_by: r.muted_by,
                reason: r.reason,
                expires_at: r.expires_at,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

// --- Timeout ---

pub async fn timeout_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<TimeoutRequest>,
) -> Result<(StatusCode, Json<MuteResponse>), (StatusCode, String)> {
    let target = req.target_public_key.to_ascii_lowercase();
    require_can_moderate(&state, &user.public_key, &target, MODERATION_TIMEOUT).await?;
    if is_permanent(&state, "mutes", &target).await? {
        require_can_moderate(&state, &user.public_key, &target, MODERATION_MUTE).await?;
    }

    let now = crate::auth::handlers::unix_timestamp();
    let expires_at = now + req.duration_seconds as i64;

    sqlx::query(
        "INSERT INTO mutes (target_public_key, muted_by, reason, expires_at, created_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (target_public_key) DO UPDATE SET muted_by = excluded.muted_by, reason = excluded.reason, expires_at = excluded.expires_at, created_at = excluded.created_at",
    )
    .bind(&target)
    .bind(&user.public_key)
    .bind(&req.reason)
    .bind(expires_at)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    tracing::info!(
        "Timed out user: {} for {}s",
        target.get(..16).unwrap_or(&target),
        req.duration_seconds
    );

    Ok((
        StatusCode::CREATED,
        Json(MuteResponse {
            target_public_key: target,
            muted_by: user.public_key,
            reason: req.reason,
            expires_at: Some(expires_at),
            created_at: now,
        }),
    ))
}

// --- Kick ---

pub async fn kick_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<KickRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let target = req.target_public_key.to_ascii_lowercase();
    require_can_moderate(&state, &user.public_key, &target, MODERATION_KICK).await?;

    // There is no membership to end, and their own hub keeps showing them the
    // channel: only a ban keeps a visitor out.
    if crate::allied::members::is_visitor(&state, &target).await? {
        return Err((StatusCode::CONFLICT, "member_of_allied_hub".to_string()));
    }

    // A hub kick is a ban that lasts no time: the same cleanup, no ban row.
    // Coming back is a fresh join through the front door.
    end_membership(&state, &target, Exit::Kicked, Some(&user.public_key)).await?;

    tracing::info!("Kicked user: {}", target.get(..16).unwrap_or(&target));

    // Publish member.kicked audit event.
    {
        let state_c = state.clone();
        let actor = user.public_key.clone();
        let target = target.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "member.kicked",
                Some(&actor),
                Some(&target),
                None,
                serde_json::json!({}),
            )
            .await;
        });
    }

    Ok(StatusCode::OK)
}
