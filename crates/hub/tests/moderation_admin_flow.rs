//! Integration tests for ME1 (federated ban list admin routes).

use std::sync::Arc;

use serde_json::json;
use wavvon_hub::routes::banlist::{
    BanOverrideResponse, BanSourceResponse, BanlistSettingsResponse, FederatedBanEntryResponse,
};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

// ---------------------------------------------------------------------------
// ME1 — Federated ban list admin routes
// ---------------------------------------------------------------------------

// GET /admin/banlist/sources — empty list on a fresh hub
#[tokio::test]
async fn list_sources_empty_on_fresh_hub() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let sources: Vec<BanSourceResponse> = resp.json();
    assert!(sources.is_empty());
}

// POST /admin/banlist/sources — happy path
#[tokio::test]
async fn add_source_creates_row() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({
            "url": "https://peer.example.com",
            "policy": "soft-flag"
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let source: BanSourceResponse = resp.json();
    assert_eq!(source.url, "https://peer.example.com");
    assert_eq!(source.policy, "soft-flag");

    // Should now appear in the list.
    let resp = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let sources: Vec<BanSourceResponse> = resp.json();
    assert_eq!(sources.len(), 1);
    assert_eq!(sources[0].url, "https://peer.example.com");
    assert_eq!(sources[0].policy, "soft-flag");
}

// POST /admin/banlist/sources — rejected without ADMIN permission
#[tokio::test]
async fn add_source_rejected_without_admin() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let _owner_token = common::authenticate(&server, &owner).await;

    let user = Identity::generate();
    let user_token = common::authenticate(&server, &user).await;

    let resp = server
        .post("/admin/banlist/sources")
        .authorization_bearer(&user_token)
        .json(&json!({ "url": "https://peer.example.com" }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

// POST /admin/banlist/sources — rejects invalid policy
#[tokio::test]
async fn add_source_rejects_invalid_policy() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({
            "url": "https://peer.example.com",
            "policy": "ban-them-all"
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

// PATCH /admin/banlist/sources — update policy
#[tokio::test]
async fn update_source_policy() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Add first.
    server
        .post("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://peer.example.com", "policy": "hard-reject" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Update policy.
    let resp = server
        .patch("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://peer.example.com", "policy": "soft-flag" }))
        .await;
    resp.assert_status_ok();

    // Verify.
    let resp = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&token)
        .await;
    let sources: Vec<BanSourceResponse> = resp.json();
    assert_eq!(sources[0].policy, "soft-flag");
}

// PATCH /admin/banlist/sources — 404 when source does not exist
#[tokio::test]
async fn update_source_returns_404_when_missing() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .patch("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://no-such-peer.example.com", "policy": "soft-flag" }))
        .await;
    resp.assert_status(axum::http::StatusCode::NOT_FOUND);
}

// DELETE /admin/banlist/sources — removes source and its federated_bans rows
#[tokio::test]
async fn delete_source_removes_rows() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Add source.
    server
        .post("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://peer.example.com", "policy": "hard-reject" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Remove source.
    let resp = server
        .delete("/admin/banlist/sources")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://peer.example.com" }))
        .await;
    resp.assert_status(axum::http::StatusCode::NO_CONTENT);

    // Should be gone.
    let resp = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&token)
        .await;
    let sources: Vec<BanSourceResponse> = resp.json();
    assert!(sources.is_empty());
}

// GET /admin/banlist/entries — list federated ban entries
#[tokio::test]
async fn list_entries_returns_synced_bans() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    // Insert a federated_bans row directly (simulating what banlist_worker does).
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO federated_bans (source_hub_pubkey, target_master_pubkey, reason, added_at, synced_at)
         VALUES ('hub-abc', 'user-pubkey-xyz', 'spam', $1, $2)",
    )
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    let resp = client
        .get(format!("{hub_url}/admin/banlist/entries"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 200);
    let entries: Vec<FederatedBanEntryResponse> = resp.json().await.unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].source_hub_pubkey, "hub-abc");
    assert_eq!(entries[0].target_master_pubkey, "user-pubkey-xyz");

    // Filter by source.
    let resp = client
        .get(format!("{hub_url}/admin/banlist/entries?source=hub-abc"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    let filtered: Vec<FederatedBanEntryResponse> = resp.json().await.unwrap();
    assert_eq!(filtered.len(), 1);

    // Non-matching filter.
    let resp = client
        .get(format!(
            "{hub_url}/admin/banlist/entries?source=different-hub"
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    let none_found: Vec<FederatedBanEntryResponse> = resp.json().await.unwrap();
    assert!(none_found.is_empty());
}

// POST /admin/banlist/overrides — add whitelist entry
#[tokio::test]
async fn add_whitelist_override() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let target = Identity::generate().public_key_hex();

    let resp = server
        .post("/admin/banlist/overrides")
        .authorization_bearer(&token)
        .json(&json!({
            "target_pubkey": target,
            "override_type": "whitelist",
            "reason": "trusted community member"
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let ov: BanOverrideResponse = resp.json();
    assert_eq!(ov.target_pubkey, target);
    assert_eq!(ov.override_type, "whitelist");
    assert_eq!(ov.reason.as_deref(), Some("trusted community member"));

    // Should appear in list.
    let resp = server
        .get("/admin/banlist/overrides")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let overrides: Vec<BanOverrideResponse> = resp.json();
    assert_eq!(overrides.len(), 1);
}

// POST /admin/banlist/overrides — rejects invalid override_type
#[tokio::test]
async fn add_override_rejects_invalid_type() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/admin/banlist/overrides")
        .authorization_bearer(&token)
        .json(&json!({
            "target_pubkey": "some-pubkey",
            "override_type": "superallow"
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

// DELETE /admin/banlist/overrides/:pubkey — removes override
#[tokio::test]
async fn delete_override_removes_it() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let target = Identity::generate().public_key_hex();

    server
        .post("/admin/banlist/overrides")
        .authorization_bearer(&token)
        .json(&json!({ "target_pubkey": target, "override_type": "blacklist" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    server
        .delete(&format!("/admin/banlist/overrides/{target}"))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get("/admin/banlist/overrides")
        .authorization_bearer(&token)
        .await;
    let overrides: Vec<BanOverrideResponse> = resp.json();
    assert!(overrides.is_empty());
}

// GET/PATCH /admin/settings/banlist — publish toggle
#[tokio::test]
async fn banlist_publish_toggle() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Starts false.
    let resp = server
        .get("/admin/settings/banlist")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let settings: BanlistSettingsResponse = resp.json();
    assert!(!settings.publish_banlist);
    // Off means off: who this hub banned is nobody else's business yet.
    server
        .get("/federation/banlist")
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);

    // Enable.
    server
        .patch("/admin/settings/banlist")
        .authorization_bearer(&token)
        .json(&json!({ "publish_banlist": true }))
        .await
        .assert_status_ok();

    let resp = server
        .get("/admin/settings/banlist")
        .authorization_bearer(&token)
        .await;
    let settings: BanlistSettingsResponse = resp.json();
    assert!(settings.publish_banlist);
    server.get("/federation/banlist").await.assert_status_ok();
}

// Whitelist override admits user even when they're in federated_bans
#[tokio::test]
async fn whitelist_override_admits_federated_banned_user() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let user = Identity::generate();
    let user_token = http_authenticate(&hub_url, &user).await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Add the user to federated_bans AND add a source with hard-reject policy
    // so the normal path would deny them.
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at, issuer_pubkey)
         VALUES ('https://peer.example.com', 'hard-reject', $1, 'hub-source-pk')",
    )
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO federated_bans (source_hub_pubkey, target_master_pubkey, reason, added_at, synced_at)
         VALUES ('hub-source-pk', $1, 'test', $2, $2)",
    )
    .bind(user.public_key_hex())
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    // Whitelist the user.
    let resp = client
        .post(format!("{hub_url}/admin/banlist/overrides"))
        .bearer_auth(&owner_token)
        .json(&json!({
            "target_pubkey": user.public_key_hex(),
            "override_type": "whitelist",
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);

    // The channel must be created before we can post.
    let channel_resp: serde_json::Value = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "general" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let channel_id = channel_resp["id"].as_str().unwrap();

    // Whitelisted user can still post even though they're in federated_bans.
    let post_resp = client
        .post(format!("{hub_url}/channels/{channel_id}/messages"))
        .bearer_auth(&user_token)
        .json(&json!({ "content": "hello from whitelisted user", "attachments": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_resp.status().as_u16(),
        201,
        "whitelisted user must be admitted despite being in federated_bans"
    );
}

// Blacklist override denies user even when NOT in federated_bans
#[tokio::test]
async fn blacklist_override_denies_user_at_auth() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    http_authenticate(&hub_url, &owner).await;
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let user = Identity::generate();
    // User authenticates once to get a session (before blacklist is applied).
    let user_token = http_authenticate(&hub_url, &user).await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Apply blacklist override.
    sqlx::query(
        "INSERT INTO federated_ban_overrides (target_pubkey, override_type, reason, created_at)
         VALUES ($1, 'blacklist', 'bad actor', $2)",
    )
    .bind(user.public_key_hex())
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    // Create a channel.
    let channel_resp: serde_json::Value = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "main" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let channel_id = channel_resp["id"].as_str().unwrap();

    // The blacklisted user's existing session must be blocked at the message endpoint.
    let post_resp = client
        .post(format!("{hub_url}/channels/{channel_id}/messages"))
        .bearer_auth(&user_token)
        .json(&json!({ "content": "should be blocked", "attachments": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_resp.status().as_u16(),
        403,
        "blacklisted user must be denied"
    );
}

async fn spawn_real_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;
    let state = Arc::new(common::base_state(db));
    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://127.0.0.1:{port}"), state, guard)
}

async fn http_authenticate(hub_url: &str, identity: &Identity) -> String {
    use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
    let client = reqwest::Client::new();
    let pub_key = identity.public_key_hex();
    let challenge: ChallengeResponse = client
        .post(format!("{hub_url}/auth/challenge"))
        .json(&json!({ "public_key": pub_key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let signature = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let verify: VerifyResponse = client
        .post(format!("{hub_url}/auth/verify"))
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    verify.token
}

// ---------------------------------------------------------------------------
// soft-flag: admitted, but with a record a moderator can actually see
// ---------------------------------------------------------------------------

/// `soft-flag` has been selectable since federated ban lists shipped, and the
/// admission check correctly ignores it — but nothing could answer "does this
/// member have history?", and the entries list did not say which policy an
/// entry came from. Choosing it was therefore indistinguishable from not
/// subscribing to that source at all.
#[tokio::test]
async fn a_soft_flagged_member_is_admitted_and_their_history_is_readable() {
    let (hub_url, state, _guard) = spawn_real_hub().await;

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let flagged = Identity::generate();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at, issuer_pubkey)
         VALUES ('https://peer.example.com', 'soft-flag', $1, 'peer-hub-pk')",
    )
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO federated_bans (source_hub_pubkey, target_master_pubkey, reason, added_at, synced_at)
         VALUES ('peer-hub-pk', $1, 'raiding', $2, $2)",
    )
    .bind(flagged.public_key_hex())
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    // Admitted: soft-flag records, it does not block.
    let token = http_authenticate(&hub_url, &flagged).await;
    assert!(
        !token.is_empty(),
        "a soft-flag entry must not deny admission"
    );

    let history: serde_json::Value = reqwest::Client::new()
        .get(format!(
            "{hub_url}/moderation/history/{}",
            flagged.public_key_hex()
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let entries = history["entries"].as_array().expect("entries array");
    assert_eq!(entries.len(), 1, "the moderator must be able to see it");
    assert_eq!(entries[0]["policy"], "soft-flag");
    assert_eq!(entries[0]["source_hub_pubkey"], "peer-hub-pk");
    assert_eq!(
        entries[0]["reason"], "raiding",
        "the reason is the whole point — a bare flag tells a moderator nothing"
    );
}

/// A member nobody has said anything about reads as a clean record, not an
/// error — the endpoint is asked about ordinary people constantly.
#[tokio::test]
async fn a_member_with_no_history_returns_an_empty_list() {
    let (hub_url, _state, _guard) = spawn_real_hub().await;
    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let stranger = Identity::generate();
    let res = reqwest::Client::new()
        .get(format!(
            "{hub_url}/moderation/history/{}",
            stranger.public_key_hex()
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 200);
    let body: serde_json::Value = res.json().await.unwrap();
    assert_eq!(body["entries"].as_array().unwrap().len(), 0);
}

/// Another hub's ban is another hub's decision; who may read it is this hub's.
#[tokio::test]
async fn reading_a_members_history_needs_ban_permission() {
    let (hub_url, _state, _guard) = spawn_real_hub().await;
    let _owner = http_authenticate(&hub_url, &Identity::generate()).await;

    let plain = Identity::generate();
    let plain_token = http_authenticate(&hub_url, &plain).await;

    let res = reqwest::Client::new()
        .get(format!(
            "{hub_url}/moderation/history/{}",
            plain.public_key_hex()
        ))
        .bearer_auth(&plain_token)
        .send()
        .await
        .unwrap();

    assert_eq!(res.status(), 403);
}
