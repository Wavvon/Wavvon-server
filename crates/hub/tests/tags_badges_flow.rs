use std::sync::Arc;

use serde_json::{json, Value};
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

use crate::common;

async fn setup() -> (common::TestHarness, Identity) {
    let (db, guard) = self::common::create_test_db().await;

    let hub_identity = Identity::generate();

    let state = Arc::new(AppState {
        hub_name: "Test Hub".to_string(),
        hub_identity,
        ..common::base_state(db)
    });

    let app = server::create_router(state);
    let server = common::TestHarness::new(TestServer::new(app), guard);
    let owner = Identity::generate();
    (server, owner)
}

async fn authenticate(server: &TestServer, identity: &Identity) -> String {
    let pub_key = identity.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();

    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .await;
    let verify: VerifyResponse = resp.json();
    verify.token
}

// ---------------------------------------------------------------------------
// Task #12 — Self-tags
// ---------------------------------------------------------------------------

#[tokio::test]
async fn get_tags_returns_empty_by_default() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let resp = server
        .get("/admin/settings/tags")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();

    let body: Value = resp.json();
    let tags = body["tags"].as_array().unwrap();
    assert!(tags.is_empty(), "fresh hub should have no tags");
}

#[tokio::test]
async fn patch_tags_happy_path() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let resp = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["gaming", "english", "18plus"] }))
        .await;
    resp.assert_status_ok();

    let body: Value = resp.json();
    let tags: Vec<&str> = body["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["gaming", "english", "18plus"]);
}

#[tokio::test]
async fn patch_tags_normalises_case() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let resp = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["RUST", "Gaming"] }))
        .await;
    resp.assert_status_ok();

    let body: Value = resp.json();
    let tags: Vec<&str> = body["tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(tags, vec!["rust", "gaming"]);
}

#[tokio::test]
async fn patch_tags_rejects_reserved_words() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    for reserved in &["verified", "certified", "official", "partner", "admin"] {
        let resp = server
            .patch("/admin/settings/tags")
            .authorization_bearer(&token)
            .json(&json!({ "tags": [reserved] }))
            .await;
        resp.assert_status_bad_request();
    }
}

#[tokio::test]
async fn patch_tags_rejects_too_many() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let tags: Vec<String> = (1..=13).map(|i| format!("tag{i}")).collect();
    let resp = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": tags }))
        .await;
    resp.assert_status_bad_request();
}

#[tokio::test]
async fn patch_tags_rejects_invalid_chars() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let resp = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["has space"] }))
        .await;
    resp.assert_status_bad_request();
}

#[tokio::test]
async fn tag_emoji_set_kept_and_cleared() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let body: Value = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["boardgames", "rust"], "emoji": { "BoardGames": "🎲" } }))
        .await
        .json();
    assert_eq!(body["tags"], json!(["boardgames", "rust"]));
    assert_eq!(body["emoji"], json!({ "boardgames": "🎲" }));

    let info: Value = server.get("/info").await.json();
    assert_eq!(info["self_tags"], json!(["boardgames", "rust"]));
    assert_eq!(info["self_tag_emoji"], json!({ "boardgames": "🎲" }));

    // A PATCH without `emoji` keeps the emoji of the tags that stay.
    let body: Value = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["boardgames"] }))
        .await
        .json();
    assert_eq!(body["emoji"], json!({ "boardgames": "🎲" }));

    // Dropping a tag drops its emoji.
    server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["rust"] }))
        .await
        .assert_status_ok();
    let body: Value = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["rust", "boardgames"] }))
        .await
        .json();
    assert_eq!(body["emoji"], json!({}));

    // An empty value clears it.
    server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["rust"], "emoji": { "rust": "🦀" } }))
        .await
        .assert_status_ok();
    let body: Value = server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["rust"], "emoji": { "rust": "" } }))
        .await
        .json();
    assert_eq!(body["emoji"], json!({}));
    let info: Value = server.get("/info").await.json();
    assert_eq!(info["self_tag_emoji"], json!({}));
}

#[tokio::test]
async fn tag_emoji_rejects_text_and_unknown_tags() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    for bad in ["x", "🎲🎲", "ok 🎲"] {
        server
            .patch("/admin/settings/tags")
            .authorization_bearer(&token)
            .json(&json!({ "tags": ["games"], "emoji": { "games": bad } }))
            .await
            .assert_status_bad_request();
    }
    server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["games"], "emoji": { "other": "🎲" } }))
        .await
        .assert_status_bad_request();
}

#[tokio::test]
async fn tags_appear_in_info() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    server
        .patch("/admin/settings/tags")
        .authorization_bearer(&token)
        .json(&json!({ "tags": ["music", "chill"] }))
        .await
        .assert_status_ok();

    let info: Value = server.get("/info").await.json();
    let self_tags: Vec<&str> = info["self_tags"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(self_tags, vec!["music", "chill"]);
}

#[tokio::test]
async fn tags_endpoint_rejects_unauthenticated() {
    let (server, _owner) = setup().await;

    server
        .get("/admin/settings/tags")
        .await
        .assert_status_unauthorized();

    server
        .patch("/admin/settings/tags")
        .json(&json!({ "tags": [] }))
        .await
        .assert_status_unauthorized();
}

// ---------------------------------------------------------------------------
// Task #13 — Badge federation
// ---------------------------------------------------------------------------

/// Build a signed badge offer payload for `subject_pubkey` using
/// `issuer_identity` as the issuer. Returns (payload_json, sig_hex).
fn build_badge_offer(
    issuer: &Identity,
    issuer_url: &str,
    subject_pubkey: &str,
    label: &str,
) -> (String, String) {
    let payload = json!({
        "issuer_pubkey": issuer.public_key_hex(),
        "issuer_url": issuer_url,
        "subject_pubkey": subject_pubkey,
        "label": label,
        "issued_at": "2026-05-29T12:00:00Z",
        "expires_at": null,
    });
    let payload_json = serde_json::to_string(&payload).unwrap();
    let sig = issuer.sign(payload_json.as_bytes());
    let sig_hex = hex::encode(sig.to_bytes());
    (payload_json, sig_hex)
}

#[tokio::test]
async fn badge_offer_happy_path() {
    let (server, owner) = setup().await;
    // Authenticate owner so we know the hub's pubkey.
    let token = authenticate(&server, &owner).await;

    // Discover the hub's public key from /info.
    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();

    // Build a badge offer from an external issuer identity.
    let issuer = Identity::generate();
    let (payload_json, sig_hex) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &hub_pubkey,
        "alliance-member",
    );

    let resp = server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "from_hub_name": "Tavola Rotonda",
            "label": "alliance-member",
            "note": "Welcome to the alliance",
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);

    // Now admin should see it in /badges/pending.
    let resp = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let pending: Value = resp.json();
    let arr = pending.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["label"], "alliance-member");
    assert_eq!(arr[0]["from_hub_url"], "https://issuer.example.com");
    assert_eq!(arr[0]["from_hub_name"], "Tavola Rotonda");
}

#[tokio::test]
async fn badge_offer_rejects_bad_signature() {
    let (server, _owner) = setup().await;

    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();

    let issuer = Identity::generate();
    let (payload_json, _) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &hub_pubkey,
        "test-badge",
    );
    // Deliberately corrupt the signature.
    let bad_sig = hex::encode([0u8; 64]);

    let resp = server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "label": "test-badge",
            "note": null,
            "payload": payload_json,
            "signature": bad_sig,
        }))
        .await;
    resp.assert_status_unauthorized();
}

#[tokio::test]
async fn badge_offer_rejects_wrong_subject() {
    let (server, _owner) = setup().await;

    let issuer = Identity::generate();
    let wrong_subject = Identity::generate().public_key_hex();
    let (payload_json, sig_hex) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &wrong_subject, // not this hub's pubkey
        "test-badge",
    );

    let resp = server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "label": "test-badge",
            "note": null,
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await;
    resp.assert_status_bad_request();
}

#[tokio::test]
async fn accept_badge_moves_to_held() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();

    let issuer = Identity::generate();
    let (payload_json, sig_hex) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &hub_pubkey,
        "raid-certified",
    );

    server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "from_hub_name": "Orbita 7",
            "label": "raid-certified",
            "note": null,
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Get the offer id.
    let pending: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    let offer_id = pending.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // Accept it.
    server
        .post(&format!("/badges/pending/{offer_id}/accept"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // Pending should now be empty.
    let pending_after: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    assert!(pending_after.as_array().unwrap().is_empty());

    // Held badges should show one.
    let held: Value = server
        .get("/badges")
        .authorization_bearer(&token)
        .await
        .json();
    let held_arr = held.as_array().unwrap();
    assert_eq!(held_arr.len(), 1);
    assert_eq!(held_arr[0]["label"], "raid-certified");
    assert_eq!(held_arr[0]["issuer_name"], "Orbita 7");

    // Badge should appear in /info.
    let info_after: Value = server.get("/info").await.json();
    let badges = info_after["badges"].as_array().unwrap();
    assert_eq!(badges.len(), 1);
    assert_eq!(badges[0]["payload"]["label"], "raid-certified");
}

#[tokio::test]
async fn decline_badge_removes_offer() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();

    let issuer = Identity::generate();
    let (payload_json, sig_hex) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &hub_pubkey,
        "unwanted-badge",
    );

    server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "label": "unwanted-badge",
            "note": null,
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    let pending: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    let offer_id = pending.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    server
        .post(&format!("/badges/pending/{offer_id}/decline"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let pending_after: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    assert!(pending_after.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn delete_held_badge() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;

    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();

    let issuer = Identity::generate();
    let (payload_json, sig_hex) = build_badge_offer(
        &issuer,
        "https://issuer.example.com",
        &hub_pubkey,
        "removable-badge",
    );

    server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "label": "removable-badge",
            "note": null,
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    let pending: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    let offer_id = pending.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    server
        .post(&format!("/badges/pending/{offer_id}/accept"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let held: Value = server
        .get("/badges")
        .authorization_bearer(&token)
        .await
        .json();
    let badge_id = held.as_array().unwrap()[0]["id"]
        .as_str()
        .unwrap()
        .to_string();

    server
        .delete(&format!("/badges/{badge_id}"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // Badge must be gone from held and /info.
    let held_after: Value = server
        .get("/badges")
        .authorization_bearer(&token)
        .await
        .json();
    assert!(held_after.as_array().unwrap().is_empty());

    let info_after: Value = server.get("/info").await.json();
    assert!(info_after["badges"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn badge_admin_routes_require_auth() {
    let (server, _owner) = setup().await;

    server
        .get("/badges/pending")
        .await
        .assert_status_unauthorized();

    server.get("/badges").await.assert_status_unauthorized();

    server
        .post("/badges/pending/fake-id/accept")
        .await
        .assert_status_unauthorized();

    server
        .post("/badges/pending/fake-id/decline")
        .await
        .assert_status_unauthorized();

    server
        .delete("/badges/fake-id")
        .await
        .assert_status_unauthorized();
}

/// #536: an offer from an issuer that predates the name lists it as null, and
/// a name past the bound is refused.
#[tokio::test]
async fn badge_offer_issuer_name_is_optional_and_bounded() {
    let (server, owner) = setup().await;
    let token = authenticate(&server, &owner).await;
    let info: Value = server.get("/info").await.json();
    let hub_pubkey = info["public_key"].as_str().unwrap().to_string();
    let issuer = Identity::generate();

    let (payload_json, sig_hex) =
        build_badge_offer(&issuer, "https://issuer.example.com", &hub_pubkey, "long");
    server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "from_hub_name": "x".repeat(201),
            "label": "long",
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await
        .assert_status(axum::http::StatusCode::BAD_REQUEST);

    let (payload_json, sig_hex) =
        build_badge_offer(&issuer, "https://issuer.example.com", &hub_pubkey, "old");
    server
        .post("/federation/badge-offer")
        .json(&json!({
            "from_hub_pubkey": issuer.public_key_hex(),
            "from_hub_url": "https://issuer.example.com",
            "label": "old",
            "payload": payload_json,
            "signature": sig_hex,
        }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    let pending: Value = server
        .get("/badges/pending")
        .authorization_bearer(&token)
        .await
        .json();
    let arr = pending.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert!(arr[0]["from_hub_name"].is_null());
    let offer_id = arr[0]["id"].as_str().unwrap().to_string();
    server
        .post(&format!("/badges/pending/{offer_id}/accept"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let held: Value = server
        .get("/badges")
        .authorization_bearer(&token)
        .await
        .json();
    assert!(held.as_array().unwrap()[0]["issuer_name"].is_null());
}
