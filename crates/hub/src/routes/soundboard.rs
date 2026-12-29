//! Per-hub soundboard clip library (soundboard.md §1).
//!
//! Clips are short (10s by default, the operator's setting) Opus-in-Ogg files members can trigger in
//! voice. The clip is mixed client-side into the triggering user's own
//! outgoing stream -- the hub never touches the audio itself. `POST
//! /soundboard/:id/played` is attribution UX only: it broadcasts a
//! `soundboard_played` WS event so listeners see a "🔊 X played *name*"
//! chip, gated by the same channel-scoped `voice.soundboard.use` permission that
//! is the actual enforcement (see Decisions in the design doc).

use std::sync::Arc;

use axum::extract::{Multipart, Path, Query, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, VOICE_SOUNDBOARD_MANAGE, VOICE_SOUNDBOARD_USE};
use crate::routes::chat_models::{ChatEvent, WsServerMessage};
use crate::routes::paging::PageQuery;
use crate::state::AppState;

/// What keeps a clip a soundboard clip (soundboard.md §1 Decisions). How many
/// clips a hub holds is its operator's call, so there is no count cap, and so
/// is how long one may be: `soundboard_max_clip_secs`, with the byte cap
/// following it at the default's ratio (512 KB for 10 s).
pub const DEFAULT_CLIP_SECS: i64 = 10;
pub const MIN_CLIP_SECS: i64 = 1;
pub const MAX_CLIP_SECS: i64 = 60;
const DEFAULT_CLIP_BYTES: i64 = 512 * 1024;
const SETTING_KEY: &str = "soundboard_max_clip_secs";

/// The upload route's body limit: the byte cap at the longest allowed clip,
/// plus room for the multipart framing.
pub const BODY_LIMIT: usize = clip_bytes_for(MAX_CLIP_SECS) as usize + 64 * 1024;

const fn clip_bytes_for(secs: i64) -> i64 {
    secs * DEFAULT_CLIP_BYTES / DEFAULT_CLIP_SECS
}

#[derive(Serialize, Deserialize)]
pub struct SoundboardSettings {
    pub max_clip_secs: i64,
    pub max_clip_bytes: i64,
}

#[derive(Deserialize)]
pub struct SoundboardSettingsPatch {
    pub max_clip_secs: i64,
}

/// An out-of-range stored value falls back to the default, like the sticker
/// limits.
pub async fn read_settings(db: &sqlx::PgPool) -> SoundboardSettings {
    let secs = crate::routes::hub::read_setting(db, SETTING_KEY)
        .await
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| (MIN_CLIP_SECS..=MAX_CLIP_SECS).contains(v))
        .unwrap_or(DEFAULT_CLIP_SECS);
    SoundboardSettings {
        max_clip_secs: secs,
        max_clip_bytes: clip_bytes_for(secs),
    }
}

/// GET /soundboard/settings -- the limits an upload is held to, for a client
/// that trims a clip to fit. Any member may read.
pub async fn get_settings(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Json<SoundboardSettings> {
    Json(read_settings(&state.db).await)
}

/// PATCH /soundboard/settings -- `voice.soundboard.manage`. Clips already in
/// the library are left alone when the limit drops.
pub async fn update_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<SoundboardSettingsPatch>,
) -> Result<Json<SoundboardSettings>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(VOICE_SOUNDBOARD_MANAGE)?;
    if !(MIN_CLIP_SECS..=MAX_CLIP_SECS).contains(&req.max_clip_secs) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("max_clip_secs must be between {MIN_CLIP_SECS} and {MAX_CLIP_SECS}"),
        ));
    }
    crate::routes::hub::upsert_setting(&state.db, SETTING_KEY, &req.max_clip_secs.to_string())
        .await?;
    Ok(Json(read_settings(&state.db).await))
}

/// Audio bytes live under the same directory as attachment uploads
/// (`uploads.rs`), keyed by clip id rather than a random filename since the
/// `soundboard_clips` schema carries no filename column of its own.
fn soundboard_dir() -> String {
    std::env::var("WAVVON_UPLOADS_DIR").unwrap_or_else(|_| "./uploads/".to_string())
}

fn clip_audio_path(id: &str) -> String {
    format!(
        "{}/soundboard_{}.ogg",
        soundboard_dir().trim_end_matches('/'),
        id
    )
}

#[derive(Serialize, sqlx::FromRow)]
pub struct ClipInfo {
    pub id: String,
    pub name: String,
    pub emoji: Option<String>,
    pub uploader: String,
    pub size_bytes: i64,
    pub duration_ms: i64,
    pub created_at: i64,
}

/// GET /soundboard -- the hub's clip library by name, in the hub's list
/// dialect (`limit`, and `cursor` = the id of the last clip of the previous
/// page). Any authenticated member may list; playing one is gated separately
/// by `use_soundboard`.
pub async fn list_clips(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<ClipInfo>>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, ClipInfo>(
        "SELECT id, name, emoji, COALESCE(uploader, '') AS uploader, size_bytes, duration_ms, created_at
         FROM soundboard_clips
         WHERE $1::text IS NULL OR (name, id) >
               ((SELECT name FROM soundboard_clips WHERE id = $1), $1)
         ORDER BY name, id
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(rows))
}

/// GET /soundboard/:id/audio -- raw clip bytes, cacheable. Clip content is
/// immutable once uploaded (there is no edit-in-place; a re-upload gets a
/// new id), so the response is safe to cache indefinitely.
pub async fn get_clip_audio(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM soundboard_clips WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Clip not found".to_string()));
    }

    let bytes = tokio::fs::read(clip_audio_path(&id))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("FS error: {e}")))?;

    Ok((
        [
            (header::CONTENT_TYPE, "audio/ogg".to_string()),
            (
                header::CACHE_CONTROL,
                "public, max-age=31536000, immutable".to_string(),
            ),
        ],
        bytes,
    ))
}

/// POST /soundboard -- multipart upload: `name` (text), optional `emoji`
/// (text), `audio` (Opus-in-Ogg file). Requires `voice.soundboard.manage`.
pub async fn upload_clip(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    mut multipart: Multipart,
) -> Result<(StatusCode, Json<ClipInfo>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(VOICE_SOUNDBOARD_MANAGE)?;

    let limits = read_settings(&state.db).await;
    let mut name: Option<String> = None;
    let mut emoji: Option<String> = None;
    let mut audio_bytes: Option<Vec<u8>> = None;

    while let Some(field) = multipart
        .next_field()
        .await
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Multipart error: {e}")))?
    {
        let field_name = field.name().unwrap_or("").to_string();
        match field_name.as_str() {
            "name" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Read error: {e}")))?;
                name = Some(text);
            }
            "emoji" => {
                let text = field
                    .text()
                    .await
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Read error: {e}")))?;
                if !text.is_empty() {
                    emoji = Some(text);
                }
            }
            "audio" => {
                let data = field
                    .bytes()
                    .await
                    .map_err(|e| (StatusCode::BAD_REQUEST, format!("Read error: {e}")))?;
                if data.len() as i64 > limits.max_clip_bytes {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Clip exceeds {} KB limit", limits.max_clip_bytes / 1024),
                    ));
                }
                audio_bytes = Some(data.to_vec());
            }
            _ => {}
        }
    }

    let name = name
        .map(|n| n.trim().to_string())
        .filter(|n| !n.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "Missing 'name' field".to_string()))?;
    let bytes = audio_bytes.ok_or_else(|| {
        (
            StatusCode::BAD_REQUEST,
            "No 'audio' field in upload".to_string(),
        )
    })?;

    let duration_ms = validate_ogg_opus(&bytes).map_err(|msg| (StatusCode::BAD_REQUEST, msg))?;
    if duration_ms > limits.max_clip_secs * 1000 {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("Clip exceeds {}s duration limit", limits.max_clip_secs),
        ));
    }

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();
    let size = bytes.len() as i64;

    let dir = soundboard_dir();
    tokio::fs::create_dir_all(dir.trim_end_matches('/'))
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("FS error: {e}")))?;
    tokio::fs::write(clip_audio_path(&id), &bytes)
        .await
        .map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Write error: {e}"),
            )
        })?;

    sqlx::query(
        "INSERT INTO soundboard_clips (id, name, emoji, uploader, size_bytes, duration_ms, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&emoji)
    .bind(&user.public_key)
    .bind(size)
    .bind(duration_ms)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    {
        let state_c = state.clone();
        let actor = user.public_key.clone();
        let clip_id = id.clone();
        let clip_name = name.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "soundboard.clip_uploaded",
                Some(&actor),
                None,
                None,
                serde_json::json!({ "clip_id": clip_id, "name": clip_name }),
            )
            .await;
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(ClipInfo {
            id,
            name,
            emoji,
            uploader: user.public_key,
            size_bytes: size,
            duration_ms,
            created_at: now,
        }),
    ))
}

/// The clips a hub ships with (`assets/soundboard/`, made for the project,
/// see the README there): name, emoji, Opus-in-Ogg bytes.
const DEFAULT_CLIPS: &[(&str, &str, &[u8])] = &[
    (
        "Airhorn",
        "📯",
        include_bytes!("../../assets/soundboard/airhorn.ogg"),
    ),
    (
        "Applause",
        "👏",
        include_bytes!("../../assets/soundboard/applause.ogg"),
    ),
    (
        "Ding",
        "🔔",
        include_bytes!("../../assets/soundboard/ding.ogg"),
    ),
    (
        "Drum roll",
        "🥁",
        include_bytes!("../../assets/soundboard/drum-roll.ogg"),
    ),
    (
        "Sad trombone",
        "🎺",
        include_bytes!("../../assets/soundboard/sad-trombone.ogg"),
    ),
    (
        "Ta-da",
        "🎉",
        include_bytes!("../../assets/soundboard/tada.ogg"),
    ),
];

/// Gives a hub its default soundboard, once. A hub whose library already
/// has clips keeps it as it is; either way the `soundboard_defaults_seeded`
/// setting is written, so clips an admin deletes do not come back on the
/// next start.
pub async fn seed_default_clips(db: &sqlx::PgPool) -> Result<(), String> {
    let seeded: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM hub_settings WHERE key = 'soundboard_defaults_seeded')",
    )
    .fetch_one(db)
    .await
    .map_err(|e| format!("DB error: {e}"))?;
    if seeded {
        return Ok(());
    }
    let existing: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM soundboard_clips")
        .fetch_one(db)
        .await
        .map_err(|e| format!("DB error: {e}"))?;
    if existing == 0 {
        let dir = soundboard_dir();
        tokio::fs::create_dir_all(dir.trim_end_matches('/'))
            .await
            .map_err(|e| format!("FS error: {e}"))?;
        let now = crate::auth::handlers::unix_timestamp();
        for (name, emoji, bytes) in DEFAULT_CLIPS {
            let duration_ms = validate_ogg_opus(bytes)?;
            let id = Uuid::new_v4().to_string();
            tokio::fs::write(clip_audio_path(&id), bytes)
                .await
                .map_err(|e| format!("Write error: {e}"))?;
            sqlx::query(
                "INSERT INTO soundboard_clips (id, name, emoji, uploader, size_bytes, duration_ms, created_at)
                 VALUES ($1, $2, $3, NULL, $4, $5, $6)",
            )
            .bind(&id)
            .bind(name)
            .bind(emoji)
            .bind(bytes.len() as i64)
            .bind(duration_ms)
            .bind(now)
            .execute(db)
            .await
            .map_err(|e| format!("DB error: {e}"))?;
        }
    }
    sqlx::query("INSERT INTO hub_settings (key, value) VALUES ('soundboard_defaults_seeded', 'true') ON CONFLICT (key) DO NOTHING")
        .execute(db)
        .await
        .map_err(|e| format!("DB error: {e}"))?;
    Ok(())
}

#[derive(Deserialize)]
pub struct UpdateClipRequest {
    pub emoji: Option<String>,
}

/// PATCH /soundboard/:id -- changes the clip's icon; `null` or `""` clears it,
/// as an upload without one. Requires `voice.soundboard.manage`.
pub async fn update_clip(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateClipRequest>,
) -> Result<Json<ClipInfo>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(VOICE_SOUNDBOARD_MANAGE)?;

    let emoji = req.emoji.filter(|e| !e.is_empty());
    let clip = sqlx::query_as::<_, ClipInfo>(
        "UPDATE soundboard_clips SET emoji = $2 WHERE id = $1
         RETURNING id, name, emoji, COALESCE(uploader, '') AS uploader, size_bytes, duration_ms, created_at",
    )
    .bind(&id)
    .bind(&emoji)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "Clip not found".to_string()))?;

    {
        let state_c = state.clone();
        let actor = user.public_key.clone();
        let clip_id = id.clone();
        let emoji = clip.emoji.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "soundboard.clip_updated",
                Some(&actor),
                None,
                None,
                serde_json::json!({ "clip_id": clip_id, "emoji": emoji }),
            )
            .await;
        });
    }

    Ok(Json(clip))
}

/// DELETE /soundboard/:id -- requires `voice.soundboard.manage`.
pub async fn delete_clip(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(VOICE_SOUNDBOARD_MANAGE)?;

    let existing: Option<String> =
        sqlx::query_scalar("SELECT id FROM soundboard_clips WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if existing.is_none() {
        return Err((StatusCode::NOT_FOUND, "Clip not found".to_string()));
    }

    sqlx::query("DELETE FROM soundboard_clips WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Best-effort file cleanup: a stray file left on disk after the DB row
    // is gone is unreachable via the API and harmless.
    let _ = tokio::fs::remove_file(clip_audio_path(&id)).await;

    {
        let state_c = state.clone();
        let actor = user.public_key.clone();
        let clip_id = id.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "soundboard.clip_deleted",
                Some(&actor),
                None,
                None,
                serde_json::json!({ "clip_id": clip_id }),
            )
            .await;
        });
    }

    Ok(StatusCode::NO_CONTENT)
}

#[derive(Deserialize)]
pub struct PlayedRequest {
    pub channel_id: String,
}

/// POST /soundboard/:id/played -- attribution event only (soundboard.md §1
/// Decisions). `use_soundboard` is resolved channel-scoped, exactly like
/// `read_messages`, so a channel-level deny (e.g. a serious-meeting channel
/// denying it on @everyone) is respected. The server does not, and cannot,
/// verify the clip was actually mixed into the caller's outgoing audio --
/// the permission check is the enforcement; the WS broadcast is purely UX.
pub async fn mark_played(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<PlayedRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let allied = state.allied.knows(&req.channel_id).await;
    if !allied {
        permissions::channel_permissions(&state.db, &user.public_key, &req.channel_id)
            .await?
            .require(VOICE_SOUNDBOARD_USE)?;
    }

    let clip: Option<(String, Option<String>)> =
        sqlx::query_as("SELECT name, emoji FROM soundboard_clips WHERE id = $1")
            .bind(&id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let (clip_name, emoji) =
        clip.ok_or_else(|| (StatusCode::NOT_FOUND, "Clip not found".to_string()))?;

    if allied {
        crate::allied::soundboard(
            &state,
            &user.public_key,
            &req.channel_id,
            id,
            clip_name,
            emoji,
        )
        .await?;
    } else {
        announce_played(
            &state,
            req.channel_id,
            id,
            clip_name,
            emoji,
            user.public_key,
        );
    }
    Ok(StatusCode::NO_CONTENT)
}

pub(crate) fn announce_played(
    state: &AppState,
    channel_id: String,
    clip_id: String,
    clip_name: String,
    emoji: Option<String>,
    public_key: String,
) {
    let ws_msg = WsServerMessage::SoundboardPlayed {
        channel_id: channel_id.clone(),
        clip_id,
        clip_name,
        emoji,
        public_key,
    };
    let json: Arc<str> = Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state
        .chat_tx
        .send((ChatEvent::Soundboard { channel_id }, json));
}

// ---------------------------------------------------------------------------
// Opus-in-Ogg validation
// ---------------------------------------------------------------------------

/// Validates the container/codec shape and returns the clip duration in
/// milliseconds, derived from the last page's granule position (RFC 7845
/// §4: an Ogg Opus granule position counts PCM samples at a fixed 48 kHz
/// rate). This is a structural check, not a full decode: it verifies the
/// file is a well-formed sequence of Ogg pages whose first page carries an
/// `OpusHead` identification header, but does not validate the Opus packets
/// themselves.
fn validate_ogg_opus(bytes: &[u8]) -> Result<i64, String> {
    if bytes.len() < 4 || &bytes[0..4] != b"OggS" {
        return Err("Not a valid Ogg container".to_string());
    }

    let mut pos = 0usize;
    let mut last_granule: i64 = 0;
    let mut found_opus_head = false;
    let mut page_count = 0u32;

    while pos + 27 <= bytes.len() {
        if &bytes[pos..pos + 4] != b"OggS" {
            break;
        }
        let granule_position = i64::from_le_bytes(
            bytes[pos + 6..pos + 14]
                .try_into()
                .map_err(|_| "Malformed Ogg page header".to_string())?,
        );
        let num_segments = bytes[pos + 26] as usize;
        let seg_table_start = pos + 27;
        if seg_table_start + num_segments > bytes.len() {
            return Err("Truncated Ogg page".to_string());
        }
        let segment_table = &bytes[seg_table_start..seg_table_start + num_segments];
        let payload_len: usize = segment_table.iter().map(|&b| b as usize).sum();
        let payload_start = seg_table_start + num_segments;
        let payload_end = payload_start + payload_len;
        if payload_end > bytes.len() {
            return Err("Truncated Ogg page payload".to_string());
        }

        if page_count == 0 {
            let payload = &bytes[payload_start..payload_end];
            if payload.len() >= 8 && &payload[0..8] == b"OpusHead" {
                found_opus_head = true;
            }
        }

        if granule_position >= 0 {
            last_granule = granule_position;
        }

        page_count += 1;
        pos = payload_end;
    }

    if !found_opus_head {
        return Err("Not a valid Opus stream (missing OpusHead)".to_string());
    }
    if page_count < 2 {
        return Err("Ogg file has no audio pages".to_string());
    }

    Ok((last_granule.max(0) * 1000) / 48_000)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_non_ogg() {
        assert!(validate_ogg_opus(b"not ogg data at all").is_err());
    }

    #[test]
    fn rejects_truncated_ogg() {
        assert!(validate_ogg_opus(b"OggS").is_err());
    }
}
