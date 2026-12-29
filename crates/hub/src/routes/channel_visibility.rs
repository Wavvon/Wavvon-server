//! Channel browse (channel-browse.md): which channels a member sees in the
//! sidebar. The hub decides what a newcomer sees (`channels.default_shown`,
//! a channel inheriting its category's when null); each member keeps only the
//! exceptions (`channel_visibility`). This is a preference, never a
//! permission: every channel a member can read still reaches them, and hiding
//! one is the client's rendering.

use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::state::AppState;

type ApiError = (StatusCode, String);

fn db_err(e: sqlx::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// What a member sees, resolved for every channel of the hub at once.
pub(crate) struct Visibility {
    /// id -> (parent_id, own `default_shown`)
    channels: HashMap<String, (Option<String>, Option<bool>)>,
    /// The member's own rows: id -> shown.
    rows: HashMap<String, bool>,
}

impl Visibility {
    pub(crate) async fn load(db: &sqlx::PgPool, member: &str) -> Result<Self, sqlx::Error> {
        let channels: Vec<(String, Option<String>, Option<bool>)> =
            sqlx::query_as("SELECT id, parent_id, default_shown FROM channels")
                .fetch_all(db)
                .await?;
        let rows: Vec<(String, bool)> = sqlx::query_as(
            "SELECT channel_id, shown FROM channel_visibility WHERE user_public_key = $1
             UNION ALL
             SELECT channel_id, shown FROM allied_channel_visibility WHERE user_public_key = $1",
        )
        .bind(member)
        .fetch_all(db)
        .await?;
        Ok(Self {
            channels: channels
                .into_iter()
                .map(|(id, parent, default)| (id, (parent, default)))
                .collect(),
            rows: rows.into_iter().collect(),
        })
    }

    /// Shown on arrival: the channel's own value, else the nearest ancestor's,
    /// else shown. The walk is bounded so a malformed parent cycle ends.
    pub(crate) fn default_shown(&self, id: &str) -> bool {
        let mut current = Some(id.to_string());
        for _ in 0..=self.channels.len() {
            let Some(cid) = current else { break };
            let Some((parent, own)) = self.channels.get(&cid) else {
                break;
            };
            if let Some(v) = own {
                return *v;
            }
            current = parent.clone();
        }
        true
    }

    /// The member's row if they set one, else the default.
    pub(crate) fn shown(&self, id: &str) -> bool {
        self.rows
            .get(id)
            .copied()
            .unwrap_or_else(|| self.default_shown(id))
    }
}

/// Whether `member` shows `channel_id`, for one-off checks (a ping).
pub(crate) async fn is_shown(db: &sqlx::PgPool, member: &str, channel_id: &str) -> bool {
    match Visibility::load(db, member).await {
        Ok(v) => v.shown(channel_id),
        Err(e) => {
            tracing::warn!("channel visibility: could not resolve, treating as shown: {e}");
            true
        }
    }
}

#[derive(Deserialize)]
pub struct SetVisibilityRequest {
    pub shown: bool,
}

/// The channel must exist, be a channel rather than a category, and be
/// readable by the caller: no row is ever written for a channel they could
/// not see. A channel the caller cannot read answers 404, like one that does
/// not exist, so the route does not confirm its name.
async fn readable_channel(
    state: &AppState,
    member: &str,
    channel_id: &str,
) -> Result<(), ApiError> {
    if state.allied.knows(channel_id).await {
        let open = crate::allied::reach(state, member).await.open;
        return if open.contains(channel_id) {
            Ok(())
        } else {
            Err((StatusCode::NOT_FOUND, "Channel not found".to_string()))
        };
    }
    let is_category: Option<bool> =
        sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
            .bind(channel_id)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    let not_found = || (StatusCode::NOT_FOUND, "Channel not found".to_string());
    let Some(is_category) = is_category else {
        return Err(not_found());
    };
    let perms = permissions::channel_permissions(&state.db, member, channel_id).await?;
    if !perms.has(permissions::MESSAGES_READ) && !perms.has(permissions::VOICE_JOIN) {
        return Err(not_found());
    }
    if is_category {
        return Err((
            StatusCode::BAD_REQUEST,
            "A category is shown or hidden through its channels".to_string(),
        ));
    }
    Ok(())
}

/// PUT /channels/{id}/visibility -- the caller's own choice for one channel.
pub async fn set_visibility(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<SetVisibilityRequest>,
) -> Result<StatusCode, ApiError> {
    readable_channel(&state, &user.public_key, &channel_id).await?;
    if state.allied.knows(&channel_id).await {
        sqlx::query(
            "INSERT INTO allied_channel_visibility (user_public_key, channel_id, shown)
             VALUES ($1, $2, $3)
             ON CONFLICT (user_public_key, channel_id) DO UPDATE SET shown = EXCLUDED.shown",
        )
        .bind(&user.public_key)
        .bind(&channel_id)
        .bind(req.shown)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        return Ok(StatusCode::NO_CONTENT);
    }
    sqlx::query(
        "INSERT INTO channel_visibility (user_public_key, channel_id, shown, set_at, source)
         VALUES ($1, $2, $3, $4, 'member')
         ON CONFLICT (user_public_key, channel_id)
         DO UPDATE SET shown = EXCLUDED.shown, set_at = EXCLUDED.set_at, source = 'member'",
    )
    .bind(&user.public_key)
    .bind(&channel_id)
    .bind(req.shown)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /channels/{id}/visibility -- back to what the hub shows on arrival.
pub async fn reset_visibility(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<StatusCode, ApiError> {
    readable_channel(&state, &user.public_key, &channel_id).await?;
    for sql in [
        "DELETE FROM channel_visibility WHERE user_public_key = $1 AND channel_id = $2",
        "DELETE FROM allied_channel_visibility WHERE user_public_key = $1 AND channel_id = $2",
    ] {
        sqlx::query(sql)
            .bind(&user.public_key)
            .bind(&channel_id)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Replaces the survey-sourced rows of `member` with `channel_ids` (shown).
/// The member's own rows are never touched: a channel they chose themselves
/// keeps their choice. Rows are written whether or not the channel is
/// readable yet, so a channel a survey role opens later is shown when it is.
pub(crate) async fn apply_survey_channels(
    conn: &mut sqlx::PgConnection,
    member: &str,
    channel_ids: &[String],
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM channel_visibility WHERE user_public_key = $1 AND source = 'survey'")
        .bind(member)
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO channel_visibility (user_public_key, channel_id, shown, set_at, source)
         SELECT $1, c.id, TRUE, $3, 'survey' FROM channels c
         WHERE c.id = ANY($2) AND NOT c.is_category
         ON CONFLICT (user_public_key, channel_id) DO NOTHING",
    )
    .bind(member)
    .bind(channel_ids)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(())
}
