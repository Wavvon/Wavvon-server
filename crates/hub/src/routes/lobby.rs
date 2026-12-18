use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_SETTINGS};
use crate::routes::hub::{read_setting, upsert_setting};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Response types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct LobbyStatusResponse {
    pub status: String,
    pub required_level: u32,
    pub current_level: u32,
    pub entered_at: Option<i64>,
    pub welcome_md: Option<String>,
}

#[derive(Serialize)]
pub struct SubmitPowResponse {
    pub promoted: bool,
    pub new_level: u32,
}

#[derive(Serialize)]
pub struct LobbyWelcomeResponse {
    pub welcome_md: String,
    pub hub_name: String,
    pub required_level: u32,
}

// ---------------------------------------------------------------------------
// Request types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct SubmitPowRequest {
    pub pow_proof: String,
}

#[derive(Deserialize)]
pub struct UpdateLobbySettingsRequest {
    #[serde(default)]
    pub lobby_enabled: Option<bool>,
    #[serde(default)]
    pub welcome_md: Option<String>,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// The one definition of "promoted": every lobby-confined session of the
/// identity becomes a member session, and the user row records that the
/// requirement was cleared. `lobby_status` is a client-facing display flag;
/// `sessions.scope` is what the AuthUser extractor enforces, so it must flip
/// too or the user stays confined until their next full /auth/verify. All
/// sessions are promoted, not just this request's, since a device that
/// finished the requirement should unlock every session the identity holds.
async fn promote_out_of_lobby(
    state: &AppState,
    public_key: &str,
) -> Result<(), (StatusCode, String)> {
    let db_err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    let mut tx = state.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE sessions SET scope = 'member' WHERE public_key = $1 AND scope = 'lobby'")
        .bind(public_key)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "UPDATE users SET pow_cleared = TRUE, lobby_status = 'promoted' WHERE public_key = $1",
    )
    .bind(public_key)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// GET /lobby/status
pub async fn get_status(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<LobbyStatusResponse>, (StatusCode, String)> {
    let min_level: u32 = read_setting(&state.db, "min_security_level")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let welcome_md = read_setting(&state.db, "lobby_welcome_md").await;

    let row: Option<(String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT lobby_status, lobby_entered_at, pow_level FROM users WHERE public_key = $1",
    )
    .bind(&user.public_key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (lobby_status, entered_at, pow_level) =
        row.unwrap_or_else(|| ("none".to_string(), None, 0));
    let current_level = pow_level as u32;

    // The status follows the session's scope, which is what the extractor
    // enforces: answering "member" while `/channels` still 403s as
    // `lobby_scope_confined` strands the client. A confined session whose
    // requirement has since dropped (the admin lowered the floor) is
    // released here, in place, the way `submit_pow` releases it.
    let in_lobby = user.scope == "lobby";
    let requirement_met =
        lobby_status == "promoted" || min_level == 0 || current_level >= min_level;
    if in_lobby && requirement_met {
        promote_out_of_lobby(&state, &user.public_key).await?;
    }
    let effective_status = if in_lobby && !requirement_met {
        "lobby"
    } else {
        "member"
    }
    .to_string();

    Ok(Json(LobbyStatusResponse {
        status: effective_status,
        required_level: min_level,
        current_level,
        entered_at,
        welcome_md,
    }))
}

/// POST /lobby/submit-pow
pub async fn submit_pow(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<SubmitPowRequest>,
) -> Result<Json<SubmitPowResponse>, (StatusCode, String)> {
    let min_level: u32 = read_setting(&state.db, "min_security_level")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    // Parse pow_proof as "nonce:level" — matches existing PoW convention used elsewhere.
    // The proof string is "<hex_nonce>:<claimed_level>".
    let parts: Vec<&str> = req.pow_proof.splitn(2, ':').collect();
    if parts.len() != 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Invalid pow_proof format; expected nonce:level".to_string(),
        ));
    }
    let nonce: u64 = parts[0]
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid nonce".to_string()))?;
    let claimed_level: u32 = parts[1]
        .parse()
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid level".to_string()))?;

    if !wavvon_identity::verify_security_level(&user.public_key, nonce, claimed_level) {
        return Err((StatusCode::BAD_REQUEST, "Invalid proof of work".to_string()));
    }

    // Update pow_level (only increase, never decrease)
    let current_pow: i64 = sqlx::query_scalar("SELECT pow_level FROM users WHERE public_key = $1")
        .bind(&user.public_key)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .unwrap_or(0);

    let new_level = (current_pow as u32).max(claimed_level);
    let promoted = new_level >= min_level && min_level > 0;
    let new_status = if promoted { "promoted" } else { "lobby" };

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "UPDATE users SET pow_level = $1, lobby_status = CASE WHEN lobby_status = 'none' THEN $2 ELSE $3 END, lobby_entered_at = COALESCE(lobby_entered_at, $4) WHERE public_key = $5",
    )
    .bind(new_level as i64)
    .bind(new_status)   // if transitioning from 'none'
    .bind(new_status)   // if already in lobby
    .bind(now)
    .bind(&user.public_key)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if promoted {
        promote_out_of_lobby(&state, &user.public_key).await?;
    }

    Ok(Json(SubmitPowResponse {
        promoted,
        new_level,
    }))
}

/// GET /lobby/welcome
pub async fn get_welcome(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Result<Json<LobbyWelcomeResponse>, (StatusCode, String)> {
    let welcome_md = read_setting(&state.db, "lobby_welcome_md")
        .await
        .unwrap_or_default();

    let hub_name = crate::routes::hub::current_hub_name(&state).await;

    let required_level: u32 = read_setting(&state.db, "min_security_level")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    Ok(Json(LobbyWelcomeResponse {
        welcome_md,
        hub_name,
        required_level,
    }))
}

/// PATCH /admin/settings/lobby
pub async fn update_lobby_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<UpdateLobbySettingsRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_SETTINGS)?;

    if let Some(enabled) = req.lobby_enabled {
        upsert_setting(&state.db, "lobby_enabled", if enabled { "1" } else { "0" }).await?;
    }

    if let Some(md) = req.welcome_md.as_deref() {
        upsert_setting(&state.db, "lobby_welcome_md", md).await?;
    }

    Ok(StatusCode::OK)
}
