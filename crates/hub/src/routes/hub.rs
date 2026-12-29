use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_ADMISSION, HUB_SETTINGS, MEMBERS_READ};
use crate::routes::paging::PageQuery;
use crate::routes::role_models::RoleResponse;
use crate::state::AppState;

/// Update the hub's branding: name, description, icon (all optional).
/// Requires `hub.settings`.
pub async fn update_hub(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(body): Json<serde_json::Value>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_SETTINGS)?;

    let req: UpdateHubRequest = serde_json::from_value(body.clone())
        .map_err(|e| (StatusCode::UNPROCESSABLE_ENTITY, e.to_string()))?;
    let before = settings_digest(&state.db).await?;

    if let Some(name) = req.name.as_deref() {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err((StatusCode::BAD_REQUEST, "Name cannot be empty".to_string()));
        }
        upsert_setting(&state.db, "hub_name", trimmed).await?;
        // This hub's own row in each alliance is what a hub joining later
        // copies as its name (Wavvon-server#730).
        sqlx::query("UPDATE alliance_members SET hub_name = $1 WHERE hub_public_key = $2")
            .bind(trimmed)
            .bind(state.hub_identity.public_key_hex())
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(description) = req.description.as_deref() {
        upsert_setting(&state.db, "hub_description", description).await?;
    }
    if let Some(icon) = req.icon.as_deref() {
        // Accept any string here — caller sends a base64 data URL or empty to clear.
        upsert_setting(&state.db, "hub_icon", icon).await?;
    }
    if let Some(flag) = req.require_approval {
        upsert_setting(
            &state.db,
            "require_approval",
            if flag { "true" } else { "false" },
        )
        .await?;
    }
    if let Some(level) = req.min_security_level {
        upsert_setting(&state.db, "min_security_level", &level.to_string()).await?;
    }
    if let Some(d) = req.max_channel_depth {
        upsert_setting(&state.db, "max_channel_depth", &d.to_string()).await?;
    }
    if let Some(role_id) = req.default_invite_role_id.as_deref() {
        if role_id.is_empty() {
            // Empty string clears the setting, matching the convention used
            // by `icon` above.
            upsert_setting(&state.db, "default_invite_role_id", "").await?;
        } else {
            let role_priority: i64 = sqlx::query_scalar("SELECT priority FROM roles WHERE id = $1")
                .bind(role_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "default_invite_role_id does not reference an existing role".to_string(),
                ))?;
            // The default role is handed to everyone who joins, so choosing it
            // is assigning it: the same escalation ceiling as assign_role and
            // a role-granting invite. Without it, `hub.settings` alone could
            // make a moderation role the default and join a second account
            // into it.
            if role_priority >= perms.max_priority {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Cannot make a role at or above your own priority the default invite role"
                        .to_string(),
                ));
            }
            let carried: Vec<String> =
                sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
                    .bind(role_id)
                    .fetch_all(&state.db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            perms.require_can_grant(carried.iter().map(String::as_str))?;
            if crate::routes::invites::role_is_a_takeover_token(&state.db, role_id).await? {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "default_invite_role_id cannot carry the admin permission — a default that \
                     silently hands out admin is not allowed"
                        .to_string(),
                ));
            }
            upsert_setting(&state.db, "default_invite_role_id", role_id).await?;
        }
    }
    if let Some(langs) = req.spoken_languages.as_ref() {
        if !valid_language_codes(langs) {
            return Err((
                StatusCode::BAD_REQUEST,
                "spoken_languages holds up to 5 language codes".to_string(),
            ));
        }
        upsert_setting(&state.db, "spoken_languages", &langs.join(",")).await?;
    }
    if let Some(text) = req.recovery_admin_text.as_deref() {
        let text = text.trim();
        if text.chars().count() > MAX_RECOVERY_ADMIN_TEXT {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "recovery_admin_text must be {MAX_RECOVERY_ADMIN_TEXT} characters or fewer"
                ),
            ));
        }
        upsert_setting(&state.db, RECOVERY_ADMIN_TEXT, text).await?;
    }
    if let Some(tz) = req.timezone.as_deref() {
        validate_timezone(tz)?;
        upsert_setting(&state.db, "hub_timezone", tz).await?;
    }
    if let Some(flag) = req.birthdays_enabled {
        upsert_setting(
            &state.db,
            "birthdays_enabled",
            if flag { "true" } else { "false" },
        )
        .await?;
    }
    if let Some(channel_id) = req.afk_channel_id.as_deref() {
        if channel_id.is_empty() {
            // Empty string clears the setting, matching the convention used
            // by `icon` and `default_invite_role_id` above.
            upsert_setting(&state.db, "afk_channel_id", "").await?;
        } else {
            let exists: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1 AND channel_type = 'voice')",
            )
            .bind(channel_id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if !exists {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "afk_channel_id must reference a voice channel".to_string(),
                ));
            }
            upsert_setting(&state.db, "afk_channel_id", channel_id).await?;
        }
    }
    if let Some(secs) = req.afk_timeout_secs {
        if secs < 60 {
            return Err((
                StatusCode::BAD_REQUEST,
                "afk_timeout_secs must be at least 60".to_string(),
            ));
        }
        upsert_setting(&state.db, "afk_timeout_secs", &secs.to_string()).await?;
    }
    if let Some(image) = req.landing_image.as_deref() {
        set_landing_image(&state.db, image).await?;
    }
    if let Some(colors) = req.landing_colors {
        let valid = |c: &String| {
            c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|d| d.is_ascii_hexdigit())
        };
        if !(colors.is_empty() || colors.len() == 2 && colors.iter().all(valid)) {
            return Err((
                StatusCode::BAD_REQUEST,
                "landing_colors must be two #rrggbb colours, or empty to clear".to_string(),
            ));
        }
        upsert_setting(&state.db, "landing_colors", &colors.join(",")).await?;
    }
    if let Some(limits) = req.stream_limits {
        for (key, value) in limits.keyed() {
            upsert_setting(
                &state.db,
                key,
                &value.map(|v| v.to_string()).unwrap_or_default(),
            )
            .await?;
        }
    }
    if let Some(bytes) = req.max_attachment_bytes {
        if !(MIN_MAX_ATTACHMENT_BYTES..=MAX_MAX_ATTACHMENT_BYTES).contains(&bytes) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "max_attachment_bytes must be between {} and {} bytes",
                    MIN_MAX_ATTACHMENT_BYTES, MAX_MAX_ATTACHMENT_BYTES
                ),
            ));
        }
        upsert_setting(&state.db, "max_attachment_bytes", &bytes.to_string()).await?;
    }
    if let Some(bytes) = req.max_preview_image_bytes {
        if !(MIN_MAX_PREVIEW_IMAGE_BYTES..=MAX_MAX_PREVIEW_IMAGE_BYTES).contains(&bytes) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "max_preview_image_bytes must be between {} and {} bytes",
                    MIN_MAX_PREVIEW_IMAGE_BYTES, MAX_MAX_PREVIEW_IMAGE_BYTES
                ),
            ));
        }
        upsert_setting(&state.db, "max_preview_image_bytes", &bytes.to_string()).await?;
    }
    if let Some(bytes) = req.max_upload_bytes {
        if !(MIN_MAX_UPLOAD_BYTES..=MAX_MAX_UPLOAD_BYTES).contains(&bytes) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "max_upload_bytes must be between {} and {} bytes",
                    MIN_MAX_UPLOAD_BYTES, MAX_MAX_UPLOAD_BYTES
                ),
            ));
        }
        upsert_setting(&state.db, "max_upload_bytes", &bytes.to_string()).await?;
    }
    if let Some(mode) = req.name_color_mode.as_deref() {
        if !crate::routes::users::NAME_COLOR_MODES.contains(&mode) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!(
                    "name_color_mode must be one of: {}",
                    crate::routes::users::NAME_COLOR_MODES.join(", ")
                ),
            ));
        }
        upsert_setting(&state.db, "name_color_mode", mode).await?;
    }

    req.stickers.apply(&state.db).await?;
    req.attachments.apply(&state.db).await?;

    let fields = changed_fields(&body, &before, &settings_digest(&state.db).await?);
    if !fields.is_empty() {
        crate::apps::events::publish_hub_event(
            &state,
            "hub.updated",
            Some(&user.public_key),
            None,
            None,
            serde_json::json!({ "fields": fields }),
        )
        .await;
    }

    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(&crate::routes::chat_models::WsServerMessage::HubUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state
        .chat_tx
        .send((crate::routes::chat_models::ChatEvent::HubUpdated, json));

    Ok(StatusCode::OK)
}

/// A hash of every stored setting, to tell afterwards which ones a request
/// actually changed: a settings page saves its whole form, and recording every
/// field it sent would say "changed eleven things" about one.
async fn settings_digest(
    db: &sqlx::PgPool,
) -> Result<HashMap<String, Option<String>>, (StatusCode, String)> {
    let rows: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT key, md5(value) FROM hub_settings")
            .fetch_all(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(rows.into_iter().collect())
}

/// The `PATCH /hub` fields whose stored value differs between the two
/// digests, sorted. Limited to the fields `body` named, so a setting another
/// route wrote meanwhile is not put down to this request.
fn changed_fields(
    body: &serde_json::Value,
    before: &HashMap<String, Option<String>>,
    after: &HashMap<String, Option<String>>,
) -> Vec<String> {
    let Some(sent) = body.as_object() else {
        return Vec::new();
    };
    let field_of = |key: &str| -> String {
        match key {
            "hub_name" => "name",
            "hub_description" => "description",
            "hub_icon" => "icon",
            "hub_timezone" => "timezone",
            "landing_image_mime" => "landing_image",
            k if k.starts_with("stream_max_") => "stream_limits",
            k => k,
        }
        .to_string()
    };
    let changed: std::collections::BTreeSet<String> = after
        .iter()
        .filter(|(key, value)| before.get(*key) != Some(*value))
        .map(|(key, _)| field_of(key))
        .filter(|field| sent.contains_key(field))
        .collect();
    changed.into_iter().collect()
}

const RECOVERY_ADMIN_TEXT: &str = "recovery_admin_text";
const MAX_RECOVERY_ADMIN_TEXT: usize = 1000;

/// The admins' own words on how they decide as a recovery guardian, if set.
pub async fn read_recovery_admin_text(db: &sqlx::PgPool) -> Option<String> {
    read_setting(db, RECOVERY_ADMIN_TEXT)
        .await
        .filter(|v| !v.is_empty())
}

/// Validates the operator-supplied hub timezone (an IANA timezone name, e.g.
/// "Europe/Rome"). No timezone database dependency here — this only checks
/// shape, not that the name actually exists in tzdata. Empty string clears
/// the setting.
fn validate_timezone(tz: &str) -> Result<(), (StatusCode, String)> {
    if tz.len() > 64 {
        return Err((
            StatusCode::BAD_REQUEST,
            "timezone must be 64 characters or fewer".to_string(),
        ));
    }
    if !tz
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '+' | '/' | '-'))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            "timezone contains invalid characters".to_string(),
        ));
    }
    Ok(())
}

/// List all users awaiting admin approval.
pub async fn list_pending(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<PendingUser>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_ADMISSION)?;

    // Oldest first — the queue is worked from the front, so the cursor moves
    // forward rather than back like the newest-first lists.
    let rows = sqlx::query_as::<_, PendingUserRow>(
        "SELECT u.public_key, u.display_name, u.first_seen_at, f.matched_pubkey,
                a.id IS NOT NULL AS has_application
         FROM users u LEFT JOIN admission_flags f ON f.public_key = u.public_key
         LEFT JOIN LATERAL (
             SELECT sr.id, sr.rejected FROM survey_responses sr
             JOIN surveys s ON s.id = sr.survey_id AND s.purpose = 'application'
             WHERE sr.pubkey = u.public_key
             ORDER BY sr.submitted_at DESC LIMIT 1
         ) a ON TRUE
         WHERE u.approval_status = 'pending'
           AND a.rejected IS NOT TRUE
           AND NOT EXISTS (SELECT 1 FROM admission_rejections r
                           WHERE r.pubkey = u.public_key AND r.decided_at > $3)
           AND ($1::text IS NULL OR (u.first_seen_at, u.public_key) >
                ((SELECT first_seen_at FROM users WHERE public_key = $1), $1))
         ORDER BY u.first_seen_at, u.public_key
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .bind(
        crate::auth::handlers::unix_timestamp() - crate::routes::application::REAPPLY_COOLDOWN_SECS,
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| PendingUser {
                public_key: r.public_key,
                display_name: r.display_name,
                first_seen_at: r.first_seen_at,
                ban_evasion_match: r.matched_pubkey,
                has_application: r.has_application,
            })
            .collect(),
    ))
}

/// Approve a pending user so they can start using the hub.
pub async fn approve_user(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    axum::extract::Path(target_key): axum::extract::Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_ADMISSION)?;

    sqlx::query("UPDATE users SET approval_status = 'approved' WHERE public_key = $1")
        .bind(&target_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::routes::application::mark_approved(
        &state.db,
        &target_key,
        crate::auth::handlers::unix_timestamp(),
    )
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // The moderator has seen the flag and decided; it has done its job.
    sqlx::query("DELETE FROM admission_flags WHERE public_key = $1")
        .bind(&target_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::OK)
}

/// Read-only admin view of hub-wide settings for the Overview tab.
pub async fn get_hub_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<HubSettings>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_SETTINGS)?;

    let require_approval: bool = read_setting(&state.db, "require_approval")
        .await
        .map(|v| v == "true")
        .unwrap_or(false);
    let invite_only: bool = read_setting(&state.db, "invite_only")
        .await
        .map(|v| v == "true")
        .unwrap_or(false);

    let min_security_level: u32 = read_setting(&state.db, "min_security_level")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let max_channel_depth: u32 = read_setting(&state.db, "max_channel_depth")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(0);

    let default_invite_role_id: Option<String> = read_setting(&state.db, "default_invite_role_id")
        .await
        .filter(|v| !v.is_empty());

    let timezone: Option<String> = read_setting(&state.db, "hub_timezone")
        .await
        .filter(|v| !v.is_empty());
    let recovery_admin_text = read_recovery_admin_text(&state.db).await;

    let birthdays_enabled: bool = read_setting(&state.db, "birthdays_enabled")
        .await
        .map(|v| v == "true")
        .unwrap_or(true);

    let afk_channel_id: Option<String> = read_setting(&state.db, "afk_channel_id")
        .await
        .filter(|v| !v.is_empty());

    let afk_timeout_secs: u32 = read_setting(&state.db, "afk_timeout_secs")
        .await
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_AFK_TIMEOUT_SECS);

    let max_attachment_bytes = read_attachment_cap(&state.db).await;
    let max_upload_bytes = read_upload_cap(&state.db).await;
    let max_preview_image_bytes = read_preview_image_cap(&state.db).await;

    let name_color_mode = crate::routes::users::name_color_mode(&state.db).await;

    // Same parsing and defaults as the readers that enforce them
    // (auth::handlers for the lobby, routes::challenge for the difficulty).
    let lobby_enabled: bool = read_setting(&state.db, "lobby_enabled")
        .await
        .map(|v| v == "1")
        .unwrap_or(true);
    let challenge_difficulty: String = read_setting(&state.db, "challenge_difficulty")
        .await
        .unwrap_or_else(|| "easy".to_string());

    Ok(Json(HubSettings {
        require_approval,
        invite_only,
        min_security_level,
        max_channel_depth,
        default_invite_role_id,
        timezone,
        recovery_admin_text,
        birthdays_enabled,
        afk_channel_id,
        afk_timeout_secs,
        name_color_mode,
        lobby_enabled,
        challenge_difficulty,
        max_attachment_bytes,
        max_upload_bytes,
        max_preview_image_bytes,
        stream_limits: read_stream_limits(&state.db).await,
        landing: read_landing(&state.db).await,
        stickers: crate::routes::stickers::read_settings(&state.db).await,
        attachments: crate::attachments::read_settings(&state.db).await,
        attachments_usage: crate::attachments::usage(&state.db).await,
    }))
}

/// File uploads (`POST /channels/{id}/upload`) are stored on disk, not inline,
/// so their cap is about disk and abuse rather than row size. An operator may
/// lower it; the ceiling is the route's body limit (`uploads::UPLOAD_BODY_LIMIT`
/// is derived from it), which a reverse proxy in front has to admit too.
pub const DEFAULT_MAX_UPLOAD_BYTES: u64 = MAX_MAX_UPLOAD_BYTES;
pub const MIN_MAX_UPLOAD_BYTES: u64 = 1024 * 1024;
pub const MAX_MAX_UPLOAD_BYTES: u64 = 25 * 1024 * 1024;

/// The configured upload cap, falling back to the default when unset or out
/// of bounds. Read per request, like the attachment cap.
pub async fn read_upload_cap(db: &sqlx::PgPool) -> u64 {
    read_setting(db, "max_upload_bytes")
        .await
        .and_then(|v| v.parse().ok())
        .filter(|b| *b >= MIN_MAX_UPLOAD_BYTES && *b <= MAX_MAX_UPLOAD_BYTES)
        .unwrap_or(DEFAULT_MAX_UPLOAD_BYTES)
}

/// Largest image a link preview will fetch and re-serve (an `og:image` or a
/// direct image link); the default is above the old 1 MB so ordinary GIFs fit.
pub const DEFAULT_MAX_PREVIEW_IMAGE_BYTES: u64 = 4 * 1024 * 1024;
pub const MIN_MAX_PREVIEW_IMAGE_BYTES: u64 = 256 * 1024;
pub const MAX_MAX_PREVIEW_IMAGE_BYTES: u64 = 16 * 1024 * 1024;

pub async fn read_preview_image_cap(db: &sqlx::PgPool) -> u64 {
    read_setting(db, "max_preview_image_bytes")
        .await
        .and_then(|v| v.parse().ok())
        .filter(|b| *b >= MIN_MAX_PREVIEW_IMAGE_BYTES && *b <= MAX_MAX_PREVIEW_IMAGE_BYTES)
        .unwrap_or(DEFAULT_MAX_PREVIEW_IMAGE_BYTES)
}

/// Default attachment cap: the value that used to be the compile-time
/// constant, so an existing hub behaves identically until an operator changes
/// it.
pub const DEFAULT_MAX_ATTACHMENT_BYTES: u64 = 3 * 1024 * 1024;

/// Floor. Below this, ordinary screenshots stop working and the setting looks
/// broken rather than strict.
pub const MIN_MAX_ATTACHMENT_BYTES: u64 = 64 * 1024;

/// Ceiling, and it is not arbitrary. Attachments are stored **inline** — the
/// `attachments` column is TEXT holding base64 — so the cap is really a cap on
/// how large a single message row may get, and base64 inflates by a third
/// on top. It also bounds `MESSAGE_BODY_LIMIT`, which a reverse proxy in
/// front has to admit (hosting.md's nginx vhost is sized for it); a higher
/// cap would produce uploads that fail at the proxy with no explanation from
/// the hub.
pub const MAX_MAX_ATTACHMENT_BYTES: u64 = 8 * 1024 * 1024;

/// Body limit for the routes that carry attachments: the ceiling plus room
/// for the rest of the message, so a body just past the cap is refused by the
/// cap check, with its message, rather than by axum's 2 MB default.
pub const MESSAGE_BODY_LIMIT: usize = MAX_MAX_ATTACHMENT_BYTES as usize + 2 * 1024 * 1024;

/// The configured attachment cap, falling back to the default when unset or
/// unparseable. Read per request: an operator raising the limit should not
/// need to restart the hub.
pub async fn read_attachment_cap(db: &sqlx::PgPool) -> u64 {
    read_setting(db, "max_attachment_bytes")
        .await
        .and_then(|v| v.parse().ok())
        .filter(|b| *b >= MIN_MAX_ATTACHMENT_BYTES && *b <= MAX_MAX_ATTACHMENT_BYTES)
        .unwrap_or(DEFAULT_MAX_ATTACHMENT_BYTES)
}

/// The most a screen share or camera may declare (#278). Each limit is unset
/// by default, meaning no cap; a hub on a small machine sets them so a few
/// 4K/120 fps shares cannot saturate it, since it relays every stream to
/// every viewer who opened it.
#[derive(Serialize, Deserialize, Default, Clone, Copy, Debug, PartialEq)]
pub struct StreamLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_width: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_height: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_fps: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_kbps: Option<u32>,
}

impl StreamLimits {
    fn keyed(self) -> [(&'static str, Option<u32>); 4] {
        [
            ("stream_max_width", self.max_width),
            ("stream_max_height", self.max_height),
            ("stream_max_fps", self.max_fps),
            ("stream_max_kbps", self.max_kbps),
        ]
    }

    /// The first limit a declared stream exceeds, by name. A value the
    /// client did not declare is not checked: older clients declare none.
    pub fn exceeded_by(
        &self,
        width: Option<u32>,
        height: Option<u32>,
        fps: Option<u32>,
        kbps: Option<u32>,
    ) -> Option<&'static str> {
        let over =
            |v: Option<u32>, max: Option<u32>| matches!((v, max), (Some(v), Some(m)) if v > m);
        [
            ("width", over(width, self.max_width)),
            ("height", over(height, self.max_height)),
            ("frame rate", over(fps, self.max_fps)),
            ("bitrate", over(kbps, self.max_kbps)),
        ]
        .into_iter()
        .find_map(|(name, over)| over.then_some(name))
    }
}

/// Read per share, like the other caps, so changing one needs no restart.
/// Largest landing image accepted, before re-encoding. Its base64 has to fit
/// the JSON body limit of `PATCH /hub`.
pub const LANDING_MAX_BYTES: usize = 1024 * 1024;
pub const LANDING_IMAGE_PATH: &str = "/hub/landing-image";

/// How the invite landing looks: readable without membership.
#[derive(Serialize, Deserialize, Default)]
pub struct Landing {
    /// Path of the image on this hub, when one is set.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub colors: Option<[String; 2]>,
}

pub async fn read_landing(db: &sqlx::PgPool) -> Landing {
    let image = read_setting(db, "landing_image_mime")
        .await
        .filter(|m| !m.is_empty())
        .map(|_| LANDING_IMAGE_PATH.to_string());
    let colors = read_setting(db, "landing_colors").await.and_then(|v| {
        let (a, b) = v.split_once(',')?;
        Some([a.to_string(), b.to_string()])
    });
    Landing { image, colors }
}

async fn set_landing_image(db: &sqlx::PgPool, data_url: &str) -> Result<(), (StatusCode, String)> {
    use base64::Engine;
    if data_url.is_empty() {
        upsert_setting(db, "landing_image_mime", "").await?;
        return upsert_setting(db, "landing_image", "").await;
    }
    let bad = || {
        (
            StatusCode::BAD_REQUEST,
            "landing_image must be a base64 data: URL".to_string(),
        )
    };
    let (head, body) = data_url.split_once(',').ok_or_else(bad)?;
    if !(head.starts_with("data:") && head.ends_with(";base64")) {
        return Err(bad());
    }
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| bad())?;
    let image = crate::sticker_image::canonicalize_with(
        bytes,
        LANDING_MAX_BYTES,
        crate::sticker_image::LANDING,
    )
    .await
    .map_err(|e| match e {
        crate::sticker_image::IngestError::TooLarge(m) => (StatusCode::PAYLOAD_TOO_LARGE, m),
        crate::sticker_image::IngestError::NotAnImage(m) => (StatusCode::BAD_REQUEST, m),
    })?;
    upsert_setting(
        db,
        "landing_image",
        &base64::engine::general_purpose::STANDARD.encode(&image.bytes),
    )
    .await?;
    upsert_setting(db, "landing_image_mime", image.mime).await
}

/// GET /hub/landing-image. Public: the invite landing shows it before joining.
pub async fn landing_image(
    State(state): State<Arc<AppState>>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use axum::http::header;
    use base64::Engine;
    let not_found = || (StatusCode::NOT_FOUND, "No landing image".to_string());
    let mime = read_setting(&state.db, "landing_image_mime")
        .await
        .filter(|m| !m.is_empty())
        .ok_or_else(not_found)?;
    let bytes = read_setting(&state.db, "landing_image")
        .await
        .and_then(|b| base64::engine::general_purpose::STANDARD.decode(b).ok())
        .ok_or_else(not_found)?;
    axum::response::Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "public, max-age=300")
        .body(axum::body::Body::from(bytes))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

pub async fn read_stream_limits(db: &sqlx::PgPool) -> StreamLimits {
    let read = |key: &'static str| async move {
        read_setting(db, key)
            .await
            .and_then(|v| v.parse::<u32>().ok())
            .filter(|v| *v > 0)
    };
    StreamLimits {
        max_width: read("stream_max_width").await,
        max_height: read("stream_max_height").await,
        max_fps: read("stream_max_fps").await,
        max_kbps: read("stream_max_kbps").await,
    }
}

/// Default idle threshold for the AFK sweep when a channel is configured but
/// the timeout was never set explicitly (matches Discord's 5-minute default).
pub const DEFAULT_AFK_TIMEOUT_SECS: u32 = 300;

#[derive(Serialize, Deserialize)]
pub struct HubSettings {
    pub require_approval: bool,
    pub invite_only: bool,
    pub min_security_level: u32,
    pub max_channel_depth: u32,
    /// Role automatically granted to a new user who joins via an invite that
    /// doesn't itself carry an explicit `grant_role_id` (invite role
    /// policies, hub-level default). `null` when unset.
    #[serde(default)]
    pub default_invite_role_id: Option<String>,
    /// IANA timezone name (e.g. "Europe/Rome"). `null` when unset.
    #[serde(default)]
    pub timezone: Option<String>,
    /// How this hub's admins decide as a recovery guardian, in their words.
    /// `null` when unset.
    #[serde(default)]
    pub recovery_admin_text: Option<String>,
    /// Whether member birthdays are shown/settable at all. Defaults to true
    /// when never set.
    #[serde(default = "default_true")]
    pub birthdays_enabled: bool,
    /// AFK channel idle voice participants are auto-moved into. `null` when
    /// unset (sweep disabled).
    #[serde(default)]
    pub afk_channel_id: Option<String>,
    /// Idle threshold for the AFK sweep, in seconds.
    #[serde(default = "default_afk_timeout")]
    pub afk_timeout_secs: u32,
    /// Priority order deciding which color wins when both a role color and a
    /// user's own `name_color` profile field are set (member name colors
    /// feature). One of: "user_over_role", "role_over_user", "role_only",
    /// "user_only", "none". Defaults to "role_over_user" when unset.
    #[serde(default = "default_name_color_mode")]
    pub name_color_mode: String,
    /// Waiting-room switch (`PATCH /admin/settings/lobby`). Defaults to true.
    #[serde(default = "default_true")]
    pub lobby_enabled: bool,
    /// Anti-spam challenge difficulty, "easy" or "medium"
    /// (`PATCH /admin/settings/challenge`). Defaults to "easy".
    #[serde(default = "default_challenge_difficulty")]
    pub challenge_difficulty: String,
    /// Largest total attachment payload a single message may carry, in bytes.
    /// Was a compile-time constant, so an operator had no way to change it.
    #[serde(default = "default_attachment_cap")]
    pub max_attachment_bytes: u64,
    /// Largest file `POST /channels/{id}/upload` accepts, in bytes.
    #[serde(default = "default_upload_cap")]
    pub max_upload_bytes: u64,
    /// Largest image a link preview will fetch and re-serve, in bytes.
    #[serde(default = "default_preview_image_cap")]
    pub max_preview_image_bytes: u64,
    /// Sticker packs, copies and their disk budgets (sticker-storage.md §4).
    #[serde(flatten)]
    pub stickers: crate::routes::stickers::StickerSettings,
    /// Attachment limits and retention (attachments.md §5).
    #[serde(flatten)]
    pub attachments: crate::attachments::AttachmentSettings,
    /// Caps on a stream's declared quality; an absent field is no cap.
    #[serde(default)]
    pub stream_limits: StreamLimits,
    #[serde(default)]
    pub landing: Landing,
    /// Disk used against the cap, and the warning the admin page shows.
    #[serde(default)]
    pub attachments_usage: crate::attachments::Usage,
}

fn default_preview_image_cap() -> u64 {
    DEFAULT_MAX_PREVIEW_IMAGE_BYTES
}

fn default_upload_cap() -> u64 {
    DEFAULT_MAX_UPLOAD_BYTES
}

fn default_attachment_cap() -> u64 {
    DEFAULT_MAX_ATTACHMENT_BYTES
}

fn default_afk_timeout() -> u32 {
    DEFAULT_AFK_TIMEOUT_SECS
}

fn default_name_color_mode() -> String {
    "role_over_user".to_string()
}

fn default_challenge_difficulty() -> String {
    "easy".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Serialize)]
pub struct PendingUser {
    pub public_key: String,
    pub display_name: Option<String>,
    pub first_seen_at: i64,
    /// The banned identity whose last address this joiner arrived from, when
    /// that is why they are waiting (ban_evasion.rs). A hint, not a verdict.
    pub ban_evasion_match: Option<String>,
    /// Whether they filled the hub's join application; its answers are at
    /// `GET /admin/application/responses/{pubkey}`.
    pub has_application: bool,
}

#[derive(sqlx::FromRow)]
struct PendingUserRow {
    public_key: String,
    display_name: Option<String>,
    first_seen_at: i64,
    matched_pubkey: Option<String>,
    has_application: bool,
}

pub async fn upsert_setting(
    db: &sqlx::PgPool,
    key: &str,
    value: &str,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ($1, $2)
         ON CONFLICT(key) DO UPDATE SET value = $3",
    )
    .bind(key)
    .bind(value)
    .bind(value)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(())
}

#[derive(Deserialize)]
pub struct UpdateHubRequest {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub require_approval: Option<bool>,
    #[serde(default)]
    pub min_security_level: Option<u32>,
    #[serde(default)]
    pub max_channel_depth: Option<u32>,
    /// Languages spoken on the hub, at most 5 codes such as "it" or "pt-BR".
    #[serde(default)]
    pub spoken_languages: Option<Vec<String>>,
    /// Hub-level invite role policy default (invite role policies). Role to
    /// grant a new user who joins via an invite that doesn't itself carry an
    /// explicit `grant_role_id`. Must reference an existing role that does
    /// not be a takeover role (owner, or one carrying `roles.manage`). Empty string clears the setting.
    #[serde(default)]
    pub default_invite_role_id: Option<String>,
    /// IANA timezone name (e.g. "Europe/Rome") used for hub-local birthday
    /// reminders etc. Max 64 chars, charset `[A-Za-z0-9_+/-]`. Empty string
    /// clears the setting.
    #[serde(default)]
    pub timezone: Option<String>,
    /// How this hub's admins decide as a recovery guardian, shown to a user
    /// picking them (identity-control-ux.md §3). At most 1000 characters;
    /// empty clears it.
    #[serde(default)]
    pub recovery_admin_text: Option<String>,
    /// Whether member birthdays are shown to other members at all. Setting a
    /// birthday via PATCH /me is rejected while this is false.
    #[serde(default)]
    pub birthdays_enabled: Option<bool>,
    /// AFK channel (afk-channel): voice participants idle past
    /// `afk_timeout_secs` are auto-moved here by `afk_worker`. Must reference
    /// an existing non-category channel. Empty string clears the setting
    /// (disabling the sweep).
    #[serde(default)]
    pub afk_channel_id: Option<String>,
    /// Idle threshold for the AFK sweep, in seconds. Minimum 60.
    #[serde(default)]
    pub afk_timeout_secs: Option<u32>,
    /// Largest total attachment payload per message, in bytes. Clamped to
    /// [`MIN_MAX_ATTACHMENT_BYTES`, `MAX_MAX_ATTACHMENT_BYTES`] — see those
    /// constants for why there is a ceiling at all.
    #[serde(default)]
    pub max_attachment_bytes: Option<u64>,
    /// Replaces all four stream limits; a field left out, or 0, clears that
    /// limit.
    #[serde(default)]
    pub stream_limits: Option<StreamLimits>,
    /// Invite landing image as a `data:` URL; re-encoded and capped at
    /// `LANDING_MAX_BYTES`. Empty string clears it.
    #[serde(default)]
    pub landing_image: Option<String>,
    /// Two `#rrggbb` colours for the invite landing; empty clears them.
    #[serde(default)]
    pub landing_colors: Option<Vec<String>>,
    /// Largest file upload, in bytes. Clamped to [`MIN_MAX_UPLOAD_BYTES`,
    /// `MAX_MAX_UPLOAD_BYTES`].
    #[serde(default)]
    pub max_upload_bytes: Option<u64>,
    /// Largest link-preview image, in bytes. Must be within
    /// [`MIN_MAX_PREVIEW_IMAGE_BYTES`, `MAX_MAX_PREVIEW_IMAGE_BYTES`].
    #[serde(default)]
    pub max_preview_image_bytes: Option<u64>,
    /// Priority order for resolving a member's displayed name color (member
    /// name colors feature). Must be one of `NAME_COLOR_MODES`
    /// ("user_over_role", "role_over_user", "role_only", "user_only",
    /// "none").
    #[serde(default)]
    pub name_color_mode: Option<String>,
    /// The `stickers_*` limits and `stickers_export`; see
    /// [`crate::routes::stickers::StickerSettingsPatch`].
    #[serde(flatten)]
    pub stickers: crate::routes::stickers::StickerSettingsPatch,
    /// `max_attachments_per_message` and the `attachments_*` budget; see
    /// [`crate::attachments::AttachmentSettingsPatch`].
    #[serde(flatten)]
    pub attachments: crate::attachments::AttachmentSettingsPatch,
}

#[derive(Serialize, Deserialize)]
pub struct HubBranding {
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
}

/// Read all three branding fields with fallback to the value seeded in AppState.
pub async fn read_branding(state: &AppState) -> HubBranding {
    let name = current_hub_name(state).await;
    let description = read_setting(&state.db, "hub_description").await;
    let icon = read_setting(&state.db, "hub_icon").await;
    HubBranding {
        name,
        description,
        icon,
    }
}

/// Live hub name. The startup-time AppState.hub_name is only the fallback —
/// callers that want what an admin renamed the hub to (alliance member rows,
/// federated DM prefixes, etc.) should use this instead of state.hub_name.
pub async fn current_hub_name(state: &AppState) -> String {
    read_setting(&state.db, "hub_name")
        .await
        .unwrap_or_else(|| state.hub_name.clone())
}

/// Whether member birthdays are shown to other members / settable at all.
/// Defaults to true when never configured. Shared by `me.rs` (gates PATCH)
/// and `users.rs` (gates what's shown in profiles/listings).
pub async fn birthdays_enabled(db: &sqlx::PgPool) -> bool {
    read_setting(db, "birthdays_enabled")
        .await
        .map(|v| v == "true")
        .unwrap_or(true)
}

pub(crate) async fn read_setting(db: &sqlx::PgPool, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, String>("SELECT value FROM hub_settings WHERE key = $1")
        .bind(key)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
}

const SPOKEN_LANGUAGES_MAX: usize = 5;

/// Up to 5 codes of 2 to 8 letters, digits or hyphens: what the hub card holds
/// and what a directory listing may carry.
pub(crate) fn valid_language_codes(langs: &[String]) -> bool {
    langs.len() <= SPOKEN_LANGUAGES_MAX
        && langs.iter().all(|l| {
            (2..=8).contains(&l.len()) && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-')
        })
}

/// The languages spoken on the hub, as codes; empty when unset.
pub async fn spoken_languages(db: &sqlx::PgPool) -> Vec<String> {
    read_setting(db, "spoken_languages")
        .await
        .map(|v| {
            v.split(',')
                .filter(|l| !l.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// This hub's own public URL as the operator configured it; empty when unset.
pub(crate) async fn load_hub_url(state: &AppState) -> String {
    read_setting(&state.db, "hub_url").await.unwrap_or_default()
}

/// Admin-facing member listing with joined / last-seen / online + role summaries.
/// Members only: a key that authenticated but never joined (stopped at the
/// invite gate, an alliance visitor) has a  row too, and listed here it
/// showed up as a nameless member the sidebar never shows.
/// Paged like every list: `cursor` is the previous page's last `public_key`.
pub async fn list_members(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(page): Query<crate::routes::paging::PageQuery>,
) -> Result<Json<Vec<MemberAdminInfo>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MEMBERS_READ)?;

    let users = sqlx::query_as::<_, UserAdminRow>(
        "SELECT public_key, display_name, first_seen_at, last_seen_at, birthday
         FROM users
         WHERE is_member
           AND ($1::text IS NULL OR (first_seen_at, public_key) >
                ((SELECT first_seen_at FROM users WHERE public_key = $1), $1))
         ORDER BY first_seen_at, public_key
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let show_birthdays = birthdays_enabled(&state.db).await;

    if users.is_empty() {
        return Ok(Json(vec![]));
    }

    let user_keys: Vec<String> = users.iter().map(|u| u.public_key.clone()).collect();

    // One query for all user-role associations + role metadata.
    #[allow(clippy::type_complexity)]
    let user_role_rows: Vec<(
        String,
        String,
        String,
        i64,
        bool,
        bool,
        i64,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
    )> = sqlx::query_as(
        "SELECT ur.user_public_key, r.id, r.name, r.priority, r.display_separately, r.mentionable, r.created_at,
                r.color, r.icon, r.category_id, r.talk_power
         FROM member_roles ur
         INNER JOIN roles r ON r.id = ur.role_id
         WHERE ur.user_public_key = ANY($1)
         ORDER BY ur.user_public_key, r.priority DESC",
    )
    .bind(&user_keys[..])
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // One query for all permissions across all roles seen above.
    let distinct_role_ids: Vec<String> = user_role_rows
        .iter()
        .map(|(_, id, ..)| id.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    let perm_rows: Vec<(String, String)> = if distinct_role_ids.is_empty() {
        vec![]
    } else {
        sqlx::query_as("SELECT role_id, permission FROM role_permissions WHERE role_id = ANY($1)")
            .bind(&distinct_role_ids[..])
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    };

    let mut perms_by_role: HashMap<String, Vec<String>> = HashMap::new();
    for (role_id, perm) in perm_rows {
        perms_by_role.entry(role_id).or_default().push(perm);
    }

    let mut roles_by_user: HashMap<String, Vec<RoleResponse>> = HashMap::new();
    for (
        user_key,
        role_id,
        role_name,
        priority,
        display_separately,
        mentionable,
        created_at,
        color,
        icon,
        category_id,
        talk_power,
    ) in user_role_rows
    {
        let permissions = perms_by_role.get(&role_id).cloned().unwrap_or_default();
        roles_by_user
            .entry(user_key)
            .or_default()
            .push(RoleResponse {
                id: role_id,
                name: role_name,
                priority,
                display_separately,
                mentionable,
                created_at,
                permissions,
                color,
                icon,
                category_id,
                talk_power,
            });
    }

    let online = state.online_users.read().await;
    let result: Vec<MemberAdminInfo> = users
        .into_iter()
        .map(|u| {
            let roles = roles_by_user.remove(&u.public_key).unwrap_or_default();
            MemberAdminInfo {
                online: online.contains_key(&u.public_key),
                public_key: u.public_key,
                display_name: u.display_name,
                first_seen_at: u.first_seen_at,
                last_seen_at: u.last_seen_at,
                roles,
                birthday: if show_birthdays { u.birthday } else { None },
            }
        })
        .collect();

    Ok(Json(result))
}

#[derive(Serialize)]
pub struct MemberAdminInfo {
    pub public_key: String,
    pub display_name: Option<String>,
    pub online: bool,
    pub first_seen_at: i64,
    pub last_seen_at: i64,
    pub roles: Vec<RoleResponse>,
    /// "MM-DD", never a year. `null` when unset or when `birthdays_enabled`
    /// is false hub-wide.
    #[serde(default)]
    pub birthday: Option<String>,
}

#[derive(sqlx::FromRow)]
struct UserAdminRow {
    public_key: String,
    display_name: Option<String>,
    first_seen_at: i64,
    last_seen_at: i64,
    birthday: Option<String>,
}
