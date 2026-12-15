use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::handlers::civil_from_unix;
use crate::auth::middleware::AuthUser;
use crate::permissions::{self, DIRECTORY_PUBLISH};
use crate::state::AppState;

/// Build the canonical nonce: current UTC time rounded down to the minute,
/// formatted as ISO-8601 without seconds, e.g. "2026-05-10T20:15Z".
///
/// No chrono dependency — computed directly from the UNIX timestamp.
fn current_nonce() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    nonce_at(secs)
}

fn nonce_at(secs: u64) -> String {
    // Round down to the nearest minute.
    let secs = (secs / 60) * 60;

    let (y, mo, d, h, mi, _) = civil_from_unix(secs);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}Z")
}

/// Build the canonical JSON payload exactly as the discovery API expects.
///
/// Keys are in alphabetical order: bio, hub_url, [invite_code,] languages,
/// nonce, tags[, theme_preview_url]. Tags and languages are sorted
/// alphabetically for determinism. The invite is signed when present so nobody else can rewrite a
/// listing's invite link; the theme preview (themes.md §4) when the hub has a
/// theme with one.
fn build_canonical_payload(
    bio: &str,
    hub_url: &str,
    invite_code: Option<&str>,
    languages: &[String],
    nonce: &str,
    tags: &[String],
    theme_preview_url: Option<&str>,
) -> String {
    let mut sorted_tags = tags.to_vec();
    sorted_tags.sort();
    let mut sorted_languages = languages.to_vec();
    sorted_languages.sort();

    // Build JSON with manually ordered keys to guarantee alphabetical order
    // regardless of serde_json's internal map ordering.
    let tags_json: Vec<serde_json::Value> = sorted_tags
        .iter()
        .map(|t| serde_json::Value::String(t.clone()))
        .collect();

    let mut obj = serde_json::json!({
        "bio": bio,
        "hub_url": hub_url,
        "languages": sorted_languages,
        "nonce": nonce,
        "tags": tags_json,
    });
    if let Some(code) = invite_code.filter(|c| !c.is_empty()) {
        obj["invite_code"] = serde_json::Value::String(code.to_string());
    }
    if let Some(url) = theme_preview_url {
        obj["theme_preview_url"] = serde_json::Value::String(url.to_string());
    }

    // serde_json::json! uses an IndexMap-backed object when the
    // "preserve_order" feature is enabled, but the default Map uses BTreeMap
    // which sorts keys alphabetically. Either way, the keys above are already
    // in alphabetical order. Serialize to compact JSON.
    serde_json::to_string(&obj).expect("canonical payload serialization is infallible")
}

#[derive(Deserialize)]
pub struct DirectorySignRequest {
    pub hub_url: String,
    pub tags: Vec<String>,
    pub languages: Vec<String>,
    pub bio: String,
    #[serde(default)]
    pub invite_code: Option<String>,
}

#[derive(Serialize)]
pub struct DirectorySignResponse {
    pub canonical_payload: String,
    pub hub_pubkey: String,
    pub signature: String,
}

/// POST /admin/directory-sign
///
/// Builds the canonical listing payload, signs it with the hub's own
/// Ed25519 private key, and returns the payload + pubkey + signature so
/// the Tauri client can forward them to the directory API.
///
/// Requires `directory.publish`.
pub async fn sign_for_directory(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<DirectorySignRequest>,
) -> Result<Json<DirectorySignResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(DIRECTORY_PUBLISH)?;
    if !crate::routes::hub::valid_language_codes(&req.languages) {
        return Err((
            StatusCode::BAD_REQUEST,
            "languages holds up to 5 language codes".to_string(),
        ));
    }

    let nonce = current_nonce();
    let theme_preview_url = crate::routes::hub_theme::read_theme_info(&state.db)
        .await
        .filter(|t| t.has_preview)
        .map(|t| {
            format!(
                "{}/hub/theme/{}/preview",
                req.hub_url.trim_end_matches('/'),
                t.sha256
            )
        });
    let canonical_payload = build_canonical_payload(
        &req.bio,
        &req.hub_url,
        req.invite_code.as_deref(),
        &req.languages,
        &nonce,
        &req.tags,
        theme_preview_url.as_deref(),
    );

    let signature = state.hub_identity.sign(canonical_payload.as_bytes());
    let hub_pubkey = state.hub_identity.public_key_hex();
    let signature_hex = hex::encode(signature.to_bytes());

    Ok(Json(DirectorySignResponse {
        canonical_payload,
        hub_pubkey,
        signature: signature_hex,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn langs(l: &[&str]) -> Vec<String> {
        l.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn nonce_at_pins_format() {
        let cases: [(u64, &str); 7] = [
            (0, "1970-01-01T00:00Z"),
            (86_399, "1970-01-01T23:59Z"),
            (951_868_800, "2000-03-01T00:00Z"),
            (1_700_000_000, "2023-11-14T22:13Z"),
            (1_709_251_199, "2024-02-29T23:59Z"),
            (1_709_251_200, "2024-03-01T00:00Z"),
            (4_107_542_400, "2100-03-01T00:00Z"),
        ];
        for (secs, want) in cases {
            assert_eq!(nonce_at(secs), want, "secs={secs}");
        }
    }

    #[test]
    fn canonical_payload_key_order_and_tag_sort() {
        let payload = build_canonical_payload(
            "A community hub",
            "https://hub.example.com",
            None,
            &langs(&["it", "en"]),
            "2026-05-10T20:15Z",
            &["rust".to_string(), "gaming".to_string(), "art".to_string()],
            None,
        );

        // Must deserialize to a Value so we can inspect field order.
        let v: serde_json::Value = serde_json::from_str(&payload).unwrap();
        let obj = v.as_object().unwrap();

        // Keys in the serialized JSON must be alphabetical.
        let keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        assert_eq!(keys, vec!["bio", "hub_url", "languages", "nonce", "tags"]);

        // Tags must be sorted.
        let tags: Vec<&str> = obj["tags"]
            .as_array()
            .unwrap()
            .iter()
            .map(|t| t.as_str().unwrap())
            .collect();
        assert_eq!(tags, vec!["art", "gaming", "rust"]);
    }

    #[test]
    fn canonical_payload_signs_the_invite_when_present() {
        let with = build_canonical_payload(
            "",
            "https://h",
            Some("abc"),
            &langs(&["en"]),
            "n",
            &[],
            None,
        );
        assert_eq!(
            with,
            r#"{"bio":"","hub_url":"https://h","invite_code":"abc","languages":["en"],"nonce":"n","tags":[]}"#
        );
        assert_eq!(
            build_canonical_payload("", "https://h", Some(""), &langs(&["en"]), "n", &[], None),
            build_canonical_payload("", "https://h", None, &langs(&["en"]), "n", &[], None),
        );
    }

    #[test]
    fn canonical_payload_signs_the_theme_preview_last() {
        assert_eq!(
            build_canonical_payload(
                "",
                "https://h",
                None,
                &langs(&["en"]),
                "n",
                &[],
                Some("https://h/p")
            ),
            r#"{"bio":"","hub_url":"https://h","languages":["en"],"nonce":"n","tags":[],"theme_preview_url":"https://h/p"}"#
        );
    }

    #[test]
    fn nonce_format_matches_iso8601_minute() {
        let nonce = current_nonce();
        // e.g. "2026-05-10T20:15Z"
        // 17 chars: YYYY-MM-DDTHH:MMZ
        assert_eq!(nonce.len(), 17, "nonce={}", nonce);
        assert!(nonce.ends_with('Z'), "nonce={}", nonce);
        assert_eq!(&nonce[10..11], "T", "nonce={}", nonce);
        assert_eq!(&nonce[13..14], ":", "nonce={}", nonce);
        // No seconds component.
        assert_eq!(&nonce[16..17], "Z", "nonce={}", nonce);
    }
}
