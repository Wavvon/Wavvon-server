use std::collections::BTreeMap;
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use unicode_segmentation::UnicodeSegmentation;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_APPEARANCE};
use crate::state::AppState;

/// Reserved tag words that imply third-party attestation.
/// These are blocked as self-tags because badges (Part 2) provide that
/// cryptographically; allowing self-assertion would create obvious confusion.
const RESERVED_TAGS: &[&str] = &["verified", "certified", "official", "partner", "admin"];

/// Max self-tags per hub (listing-stuffing cap from the design doc).
const MAX_TAGS: usize = 12;

#[derive(Serialize)]
pub struct TagsResponse {
    pub tags: Vec<String>,
    pub nsfw: bool,
    /// Optional emoji per tag, for the hub card only; keyed by tag.
    pub emoji: BTreeMap<String, String>,
}

#[derive(Deserialize)]
pub struct PatchTagsRequest {
    pub tags: Vec<String>,
    #[serde(default)]
    pub nsfw: Option<bool>,
    /// When present, replaces the emoji map: every key must be one of
    /// `tags`, and an empty value clears that tag's emoji. When absent, the
    /// emoji of every tag that stays is kept.
    #[serde(default)]
    pub emoji: Option<BTreeMap<String, String>>,
}

/// Whether `c` is a pictographic emoji base (an approximation of
/// Extended_Pictographic, plus regional indicators inside the SMP range).
fn is_pictographic(c: char) -> bool {
    matches!(c as u32,
        0x00A9 | 0x00AE | 0x203C | 0x2049 | 0x2122 | 0x2139
        | 0x2194..=0x2199 | 0x21A9..=0x21AA | 0x231A..=0x231B | 0x2328 | 0x23CF
        | 0x23E9..=0x23F3 | 0x23F8..=0x23FA | 0x24C2 | 0x25AA..=0x25AB | 0x25B6
        | 0x25C0 | 0x25FB..=0x25FE | 0x2600..=0x27BF | 0x2934..=0x2935
        | 0x2B05..=0x2B07 | 0x2B1B..=0x2B1C | 0x2B50 | 0x2B55 | 0x3030 | 0x303D
        | 0x3297 | 0x3299 | 0x1F000..=0x1FAFF | 0x1FC00..=0x1FFFD)
}

/// Accept exactly one emoji: a single grapheme cluster made only of emoji
/// code points (bases, ZWJ, variation selector, skin tones, keycap, tag
/// sequence), with at least one pictographic base or a keycap.
fn valid_tag_emoji(raw: &str) -> bool {
    if raw.is_empty() || raw.len() > 64 || raw.graphemes(true).count() != 1 {
        return false;
    }
    let keycap = raw.contains('\u{20E3}');
    let mut has_base = false;
    for c in raw.chars() {
        match c as u32 {
            0x200D | 0xFE0F | 0x1F3FB..=0x1F3FF | 0xE0020..=0xE007F | 0x20E3 => {}
            0x30..=0x39 | 0x23 | 0x2A if keycap => has_base = true,
            _ if is_pictographic(c) => has_base = true,
            _ => return false,
        }
    }
    has_base
}

/// Normalise a single tag: lowercase + trim. Returns an error string
/// when the tag violates the character/length/reserved rules.
fn normalise_tag(raw: &str) -> Result<String, String> {
    let t = raw.trim().to_lowercase();
    if t.is_empty() || t.len() > 32 {
        return Err(format!("Tag '{}' must be 1–32 characters", raw.trim()));
    }
    // After normalisation only [a-z0-9-] are allowed.
    if !t.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
        return Err(format!(
            "Tag '{}' may only contain a–z, 0–9, and hyphens",
            t
        ));
    }
    if RESERVED_TAGS.contains(&t.as_str()) {
        return Err(format!(
            "Tag '{}' is reserved and cannot be used as a self-tag",
            t
        ));
    }
    Ok(t)
}

/// GET /admin/settings/tags
pub async fn get_tags(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<TagsResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_APPEARANCE)?;

    let tags = load_tags(&state).await?;
    let nsfw = load_nsfw(&state).await;
    let emoji = load_tag_emoji(&state, &tags).await;
    Ok(Json(TagsResponse { tags, nsfw, emoji }))
}

/// PATCH /admin/settings/tags
pub async fn patch_tags(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<PatchTagsRequest>,
) -> Result<Json<TagsResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_APPEARANCE)?;

    if req.tags.len() > MAX_TAGS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("A hub may have at most {MAX_TAGS} self-tags"),
        ));
    }

    let mut normalised = Vec::with_capacity(req.tags.len());
    for raw in &req.tags {
        let t = normalise_tag(raw).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
        normalised.push(t);
    }

    // Deduplicate while preserving order.
    let mut seen = std::collections::HashSet::new();
    normalised.retain(|t| seen.insert(t.clone()));

    let emoji = match req.emoji {
        Some(map) => {
            let mut out = BTreeMap::new();
            for (raw_tag, value) in map {
                let tag = normalise_tag(&raw_tag).map_err(|e| (StatusCode::BAD_REQUEST, e))?;
                if !normalised.contains(&tag) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("Emoji given for '{tag}', which is not one of the tags"),
                    ));
                }
                let value = value.trim();
                if value.is_empty() {
                    continue;
                }
                if !valid_tag_emoji(value) {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        format!("The emoji for '{tag}' must be a single emoji"),
                    ));
                }
                out.insert(tag, value.to_string());
            }
            out
        }
        None => load_tag_emoji(&state, &normalised).await,
    };

    let json_val = serde_json::to_string(&normalised).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Serialise error: {e}"),
        )
    })?;

    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('hub_tags', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(&json_val)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(nsfw_val) = req.nsfw {
        sqlx::query(
            "INSERT INTO hub_settings (key, value) VALUES ('hub_nsfw', $1)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        )
        .bind(if nsfw_val { "true" } else { "false" })
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let emoji_json = serde_json::to_string(&emoji).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Serialise error: {e}"),
        )
    })?;
    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('hub_tag_emoji', $1)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    )
    .bind(&emoji_json)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let nsfw = req.nsfw.unwrap_or(false);
    Ok(Json(TagsResponse {
        tags: normalised,
        nsfw,
        emoji,
    }))
}

/// Load the current self-tags from hub_settings. Returns an empty vec if
/// the row is absent (fresh DB before the seed runs) or malformed JSON.
pub async fn load_tags(state: &AppState) -> Result<Vec<String>, (StatusCode, String)> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM hub_settings WHERE key = 'hub_tags'")
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default())
}

/// Load the per-tag emoji, keeping only entries for tags in `tags`. An
/// absent or malformed row reads as no emoji.
pub async fn load_tag_emoji(state: &AppState, tags: &[String]) -> BTreeMap<String, String> {
    let raw: Option<String> =
        sqlx::query_scalar("SELECT value FROM hub_settings WHERE key = 'hub_tag_emoji'")
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let mut map: BTreeMap<String, String> = raw
        .as_deref()
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();
    map.retain(|tag, _| tags.contains(tag));
    map
}

/// Load the current nsfw flag from hub_settings.
pub async fn load_nsfw(state: &AppState) -> bool {
    sqlx::query_scalar::<_, String>("SELECT value FROM hub_settings WHERE key = 'hub_nsfw'")
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .map(|v| v == "true")
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::valid_tag_emoji;

    #[test]
    fn accepts_single_emoji() {
        for e in ["🎲", "❤️", "👍🏽", "👩‍💻", "🇮🇹", "1️⃣", "🏴󠁧󠁢󠁳󠁣󠁴󠁿", "☕"]
        {
            assert!(valid_tag_emoji(e), "{e} should be accepted");
        }
    }

    #[test]
    fn rejects_text_and_several_emoji() {
        for e in [
            "a", "ab", "1", "#", "🎲🎲", "🎲a", "\u{FE0F}", "\u{200D}", "é", "中",
        ] {
            assert!(!valid_tag_emoji(e), "{e:?} should be rejected");
        }
    }
}
