use axum::http::StatusCode;

use crate::permissions;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// DB row types
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
pub(super) struct BanRow {
    pub target_public_key: String,
    pub banned_by: String,
    pub reason: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
pub(super) struct MuteRow {
    pub target_public_key: String,
    pub muted_by: String,
    pub reason: Option<String>,
    pub expires_at: Option<i64>,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
pub(super) struct ChannelBanRow {
    pub channel_id: String,
    pub target_public_key: String,
    pub banned_by: String,
    pub reason: Option<String>,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
pub(super) struct VoiceMuteRow {
    pub target_public_key: String,
    pub muted_by: String,
    pub reason: Option<String>,
    pub created_at: i64,
}

// ---------------------------------------------------------------------------
// Shared helper
// ---------------------------------------------------------------------------

/// Checks the caller's own permission before anything is looked up about the
/// target, so a member who may not moderate learns nothing about which keys
/// the hub knows.
pub(super) async fn require_moderator(
    state: &AppState,
    actor_key: &str,
    permission: &str,
) -> Result<(), (StatusCode, String)> {
    permissions::user_permissions(&state.db, actor_key)
        .await?
        .require(permission)?;
    Ok(())
}

pub(super) async fn require_can_moderate(
    state: &AppState,
    actor_key: &str,
    target_key: &str,
    permission: &str,
) -> Result<(), (StatusCode, String)> {
    let actor_perms = permissions::user_permissions(&state.db, actor_key).await?;
    actor_perms.require(permission)?;

    let target_perms = permissions::user_permissions(&state.db, target_key).await?;
    if target_perms.max_priority >= actor_perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot moderate a user with equal or higher priority".to_string(),
        ));
    }
    Ok(())
}

/// The visit behind `user`, when they are a visitor from an allied hub, after
/// checking they are acting in the one room they were admitted to. `None` for
/// an ordinary member, who is judged on their own roles instead.
pub(super) async fn acting_visitor(
    state: &AppState,
    user: &crate::auth::middleware::AuthUser,
    channel_id: &str,
) -> Result<Option<crate::routes::alliances::VisitorContext>, (StatusCode, String)> {
    if user.scope != "alliance_voice" {
        return Ok(None);
    }
    let ctx = crate::routes::alliances::visitor_context(&state.db, &user.public_key)
        .await
        .ok_or((StatusCode::FORBIDDEN, "no live visit".to_string()))?;
    if ctx.channel_id != channel_id {
        return Err((
            StatusCode::FORBIDDEN,
            "This visit is scoped to one channel.".to_string(),
        ));
    }
    Ok(Some(ctx))
}

/// A visitor may do to `target` what their room's grants to their roles say.
/// Rank does not apply, a visitor having none here; the owner is the one
/// person nobody from outside can touch.
pub(super) async fn require_visitor_can(
    state: &AppState,
    ctx: &crate::routes::alliances::VisitorContext,
    permission: &str,
    target_key: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    ctx.permissions(&state.db).await?.require(permission)?;
    if let Some(target) = target_key {
        if permissions::user_permissions(&state.db, target)
            .await?
            .is_owner
        {
            return Err((
                StatusCode::FORBIDDEN,
                "Cannot moderate the hub owner".to_string(),
            ));
        }
    }
    Ok(())
}
