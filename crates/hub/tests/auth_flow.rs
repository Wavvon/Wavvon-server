use serde_json::json;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::me::MeResponse;
use wavvon_identity::Identity;

use crate::common;

#[tokio::test]
async fn full_auth_flow() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let pub_key = identity.public_key_hex();

    // 1. Request challenge
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    resp.assert_status_ok();
    let challenge: ChallengeResponse = resp.json();

    // 2. Sign the challenge
    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());
    let signature_hex = hex::encode(signature.to_bytes());

    // 3. Verify (get token)
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": signature_hex,
        }))
        .await;
    resp.assert_status_ok();
    let verify: VerifyResponse = resp.json();
    assert!(!verify.token.is_empty());

    // 4. Use token to access /me
    let resp = server.get("/me").authorization_bearer(&verify.token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.public_key, pub_key);
}

#[tokio::test]
async fn concurrent_challenges_for_same_key_do_not_stomp() {
    // Regression: pending challenges used to be keyed by pubkey, so a second
    // challenge request overwrote the first and the earlier auth flow died
    // with "No pending challenge" — e.g. two simultaneous federated DM
    // deliveries to the same peer hub. Both outstanding challenges must now
    // be independently verifiable.
    let server = common::setup().await;
    let identity = Identity::generate();
    let pub_key = identity.public_key_hex();

    let first: ChallengeResponse = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await
        .json();
    let second: ChallengeResponse = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await
        .json();
    assert_ne!(first.challenge, second.challenge);

    // Verify the FIRST challenge (issued before the second overwrote it in
    // the old scheme) — must still succeed.
    for challenge in [&first, &second] {
        let signature = identity.sign(
            &wavvon_identity::auth_challenge_signing_bytes(
                &hex::decode(&challenge.challenge).unwrap(),
            )
            .unwrap(),
        );
        let resp = server
            .post("/auth/verify")
            .json(&json!({
                "public_key": pub_key,
                "challenge": challenge.challenge,
                "signature": hex::encode(signature.to_bytes()),
            }))
            .await;
        resp.assert_status_ok();
        let verify: VerifyResponse = resp.json();
        assert!(!verify.token.is_empty());
    }
}

#[tokio::test]
async fn challenge_cannot_be_verified_by_a_different_key() {
    // A challenge is bound to the pubkey it was issued to; another identity
    // must not be able to consume it, even with a valid signature of its own.
    let server = common::setup().await;
    let alice = Identity::generate();
    let mallory = Identity::generate();

    let challenge: ChallengeResponse = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": alice.public_key_hex() }))
        .await
        .json();

    let signature = mallory.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": mallory.public_key_hex(),
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .await;
    resp.assert_status_unauthorized();
}

#[tokio::test]
async fn me_rejects_no_token() {
    let server = common::setup().await;
    let resp = server.get("/me").await;
    resp.assert_status_unauthorized();
}

#[tokio::test]
async fn me_bio_and_pronouns_round_trip_through_patch_and_profile() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let pub_key = owner.public_key_hex();
    let token = common::authenticate(&server, &owner).await;

    // Happy path: PATCH bio + pronouns.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "bio": "Loves synths and long walks.", "pronouns": "she/her" }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.bio.as_deref(), Some("Loves synths and long walks."));
    assert_eq!(me.pronouns.as_deref(), Some("she/her"));

    // Read back via GET /me.
    let resp = server.get("/me").authorization_bearer(&token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.bio.as_deref(), Some("Loves synths and long walks."));
    assert_eq!(me.pronouns.as_deref(), Some("she/her"));

    // Read back via the public profile endpoint.
    let resp = server
        .get(&format!("/users/{pub_key}/profile"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let profile: serde_json::Value = resp.json();
    assert_eq!(profile["bio"], "Loves synths and long walks.");
    assert_eq!(profile["pronouns"], "she/her");
}

#[tokio::test]
async fn me_rejects_oversized_bio_and_pronouns() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // 501 chars: over the 500-char bio limit.
    let long_bio = "a".repeat(501);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "bio": long_bio }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // 41 chars: over the 40-char pronouns limit.
    let long_pronouns = "a".repeat(41);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "pronouns": long_pronouns }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn me_clears_bio_and_pronouns_with_empty_string() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Set them first.
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "bio": "temporary bio", "pronouns": "they/them" }))
        .await
        .assert_status_ok();

    // Empty string clears both to null.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "bio": "", "pronouns": "" }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.bio, None);
    assert_eq!(me.pronouns, None);
}

#[tokio::test]
async fn me_status_activities_accent_color_and_cover_round_trip_through_patch_and_profile() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let pub_key = owner.public_key_hex();
    let token = common::authenticate(&server, &owner).await;

    // Happy path: PATCH status_message + activities + accent_color + cover.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({
            "status_message": "grinding Helldivers 2",
            "activities": "Looking for a co-op group. Also into puzzle games and retro FPS.",
            "accent_color": "#7c5cff",
            "cover": "data:image/png;base64,aGVsbG8=",
        }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.status_message.as_deref(), Some("grinding Helldivers 2"));
    assert_eq!(
        me.activities.as_deref(),
        Some("Looking for a co-op group. Also into puzzle games and retro FPS.")
    );
    assert_eq!(me.accent_color.as_deref(), Some("#7c5cff"));
    assert_eq!(me.cover.as_deref(), Some("data:image/png;base64,aGVsbG8="));

    // Read back via GET /me.
    let resp = server.get("/me").authorization_bearer(&token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.status_message.as_deref(), Some("grinding Helldivers 2"));
    assert_eq!(me.accent_color.as_deref(), Some("#7c5cff"));
    assert_eq!(me.cover.as_deref(), Some("data:image/png;base64,aGVsbG8="));

    // Read back via the public profile endpoint.
    let resp = server
        .get(&format!("/users/{pub_key}/profile"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let profile: serde_json::Value = resp.json();
    assert_eq!(profile["status_message"], "grinding Helldivers 2");
    assert_eq!(
        profile["activities"],
        "Looking for a co-op group. Also into puzzle games and retro FPS."
    );
    assert_eq!(profile["accent_color"], "#7c5cff");
    assert_eq!(profile["cover"], "data:image/png;base64,aGVsbG8=");
}

#[tokio::test]
async fn me_rejects_oversized_status_activities_accent_color_and_cover() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // 141-char status_message: over the 140-char cap.
    let long_status = "a".repeat(141);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "status_message": long_status }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // 501-char activities: over the 500-char cap.
    let long_activities = "a".repeat(501);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "activities": long_activities }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Malformed accent_color.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "accent_color": "not-a-color" }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Over-long cover.
    let long_cover = "a".repeat(400_001);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "cover": long_cover }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn me_clears_status_activities_accent_color_and_cover_with_empty_values() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Set them first.
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({
            "status_message": "hello",
            "activities": "playing something",
            "accent_color": "#123abc",
            "cover": "data:image/png;base64,aGVsbG8=",
        }))
        .await
        .assert_status_ok();

    // Empty strings clear all four to null.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "status_message": "", "activities": "", "accent_color": "", "cover": "" }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.status_message, None);
    assert_eq!(me.activities, None);
    assert_eq!(me.accent_color, None);
    assert_eq!(me.cover, None);
}

#[tokio::test]
async fn me_favorite_hubs_and_show_hubs_round_trip_through_patch_and_profile() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let pub_key = owner.public_key_hex();
    let token = common::authenticate(&server, &owner).await;

    // Happy path: PATCH favorite_hubs (2 entries) + show_hubs=true.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({
            "favorite_hubs": [
                { "url": "https://hub-a.example.com", "name": "Hub A", "icon": null },
                { "url": "https://hub-b.example.com", "name": "Hub B", "icon": "data:image/png;base64,aGk=" },
            ],
            "show_hubs": true,
        }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert!(me.show_hubs);
    assert_eq!(me.favorite_hubs.len(), 2);
    assert_eq!(me.favorite_hubs[0].url, "https://hub-a.example.com");
    assert_eq!(me.favorite_hubs[0].name, "Hub A");
    assert_eq!(me.favorite_hubs[0].icon, None);
    assert_eq!(me.favorite_hubs[1].url, "https://hub-b.example.com");
    assert_eq!(me.favorite_hubs[1].name, "Hub B");
    assert_eq!(
        me.favorite_hubs[1].icon.as_deref(),
        Some("data:image/png;base64,aGk=")
    );

    // Read back via GET /me.
    let resp = server.get("/me").authorization_bearer(&token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert!(me.show_hubs);
    assert_eq!(me.favorite_hubs.len(), 2);

    // Read back via the public profile endpoint (owner and, separately, a
    // different authenticated member both see the list since show_hubs=true).
    let resp = server
        .get(&format!("/users/{pub_key}/profile"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let profile: serde_json::Value = resp.json();
    assert_eq!(profile["show_hubs"], true);
    assert_eq!(profile["favorite_hubs"].as_array().unwrap().len(), 2);
    assert_eq!(
        profile["favorite_hubs"][0]["url"],
        "https://hub-a.example.com"
    );
    assert_eq!(profile["favorite_hubs"][0]["name"], "Hub A");
}

#[tokio::test]
async fn me_favorite_hubs_privacy_gate_hides_from_other_members_but_not_owner() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let pub_key = owner.public_key_hex();
    let token = common::authenticate(&server, &owner).await;
    let other = Identity::generate();
    let other_token = common::authenticate(&server, &other).await;

    // Set favorite_hubs with show_hubs left false (default).
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({
            "favorite_hubs": [
                { "url": "https://hub-a.example.com", "name": "Hub A" },
            ],
        }))
        .await
        .assert_status_ok();

    // GET /me for the owner still shows the real list regardless of show_hubs.
    let resp = server.get("/me").authorization_bearer(&token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert!(!me.show_hubs);
    assert_eq!(me.favorite_hubs.len(), 1);

    // The owner viewing their OWN profile via /users/:pubkey/profile still
    // sees the real list (the web editor relies on this), even though
    // show_hubs is false.
    let resp = server
        .get(&format!("/users/{pub_key}/profile"))
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
    let profile: serde_json::Value = resp.json();
    assert_eq!(profile["show_hubs"], false);
    assert_eq!(profile["favorite_hubs"].as_array().unwrap().len(), 1);

    // A different authenticated member gets the gated (empty) list.
    let resp = server
        .get(&format!("/users/{pub_key}/profile"))
        .authorization_bearer(&other_token)
        .await;
    resp.assert_status_ok();
    let profile: serde_json::Value = resp.json();
    assert_eq!(profile["show_hubs"], false);
    assert_eq!(profile["favorite_hubs"].as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn me_rejects_invalid_favorite_hubs() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // 31 entries: over the 30-entry cap.
    let too_many: Vec<serde_json::Value> = (0..31)
        .map(|i| json!({ "url": format!("https://hub-{i}.example.com"), "name": format!("Hub {i}") }))
        .collect();
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "favorite_hubs": too_many }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Empty name after trim.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "favorite_hubs": [{ "url": "https://hub.example.com", "name": "   " }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Empty url after trim.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "favorite_hubs": [{ "url": "  ", "name": "Hub" }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Over-long name: 101 chars.
    let long_name = "a".repeat(101);
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(
            &json!({ "favorite_hubs": [{ "url": "https://hub.example.com", "name": long_name }] }),
        )
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);

    // Over-long url: 513 chars.
    let long_url = format!("https://{}.example.com", "a".repeat(510));
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "favorite_hubs": [{ "url": long_url, "name": "Hub" }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn me_clears_favorite_hubs_with_empty_array() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // Set favorite_hubs first.
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({
            "favorite_hubs": [{ "url": "https://hub.example.com", "name": "Hub" }],
        }))
        .await
        .assert_status_ok();

    // Empty array clears it.
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "favorite_hubs": [] }))
        .await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.favorite_hubs.len(), 0);

    // Confirmed via GET /me too.
    let resp = server.get("/me").authorization_bearer(&token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.favorite_hubs.len(), 0);
}

#[tokio::test]
async fn pending_members_are_blocked_until_approved() {
    let server = common::setup().await;

    // Owner signs up first — auto-approved since they're the hub creator.
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    // Owner turns on require_approval.
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "require_approval": true }))
        .await
        .assert_status_ok();

    // New member joins — they get a token but start pending.
    let newbie = Identity::generate();
    let newbie_token = common::authenticate(&server, &newbie).await;

    // Can see their own status
    let resp = server.get("/me").authorization_bearer(&newbie_token).await;
    resp.assert_status_ok();
    let me: MeResponse = resp.json();
    assert_eq!(me.approval_status, "pending");

    // Cannot see channels or anything else
    server
        .get("/channels")
        .authorization_bearer(&newbie_token)
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    // Owner sees them in the pending queue
    let resp = server
        .get("/hub/pending")
        .authorization_bearer(&owner_token)
        .await;
    resp.assert_status_ok();
    let pending: serde_json::Value = resp.json();
    assert_eq!(pending.as_array().unwrap().len(), 1);

    // Owner approves
    server
        .post(&format!("/hub/pending/{}/approve", newbie.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    // Newbie can now access channels
    server
        .get("/channels")
        .authorization_bearer(&newbie_token)
        .await
        .assert_status_ok();
}

/// Only the tagged answer (Wavvon-server#111) is accepted. A raw signature
/// over the challenge is refused: signing hub-chosen bytes bare is the oracle
/// the tag closes. A tagged signature over some other challenge is refused too.
#[tokio::test]
async fn auth_accepts_only_the_tagged_answer() {
    let server = common::setup().await;
    for tagged in [true, false] {
        let id = Identity::generate();
        let pk = id.public_key_hex();
        let ch: serde_json::Value = server
            .post("/auth/challenge")
            .json(&json!({ "public_key": pk }))
            .await
            .json();
        assert_eq!(ch["scheme"], wavvon_identity::BOUND_AUTH_CHALLENGE_SCHEME);
        let bytes = hex::decode(ch["challenge"].as_str().unwrap()).unwrap();
        let msg = if tagged {
            wavvon_identity::auth_challenge_signing_bytes(&bytes).unwrap()
        } else {
            bytes.clone()
        };
        let resp = server
            .post("/auth/verify")
            .json(&json!({
                "public_key": pk,
                "challenge": ch["challenge"],
                "signature": hex::encode(id.sign(&msg).to_bytes()),
            }))
            .await;
        if tagged {
            resp.assert_status_ok();
        } else {
            resp.assert_status_unauthorized();
        }
    }

    let id = Identity::generate();
    let pk = id.public_key_hex();
    let ch: serde_json::Value = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pk }))
        .await
        .json();
    let wrong = wavvon_identity::auth_challenge_signing_bytes(&[7u8; 32]).unwrap();
    server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pk,
            "challenge": ch["challenge"],
            "signature": hex::encode(id.sign(&wrong).to_bytes()),
        }))
        .await
        .assert_status_unauthorized();
}

/// A running hub (no legacy acceptance) takes only an answer that names it:
/// one bound to another server's key, or the unbound v1 form, is exactly what
/// a hostile hub could collect from a user and relay here.
#[tokio::test]
async fn a_running_hub_accepts_only_an_answer_bound_to_itself() {
    let (db, _guard) = common::create_test_db().await;
    let state = std::sync::Arc::new(wavvon_hub::state::AppState {
        accept_unbound_auth: false,
        ..common::base_state(db)
    });
    let hub_key = state.hub_identity.public_key_hex();
    let server =
        wavvon_test_server::TestServer::new(wavvon_hub::server::create_router(state.clone()));
    let other_hub = Identity::generate().public_key_hex();

    for (answer, ok) in [
        ("bound_here", true),
        ("bound_elsewhere", false),
        ("unbound", false),
    ] {
        let id = Identity::generate();
        let pk = id.public_key_hex();
        let ch: serde_json::Value = server
            .post("/auth/challenge")
            .json(&json!({ "public_key": pk }))
            .await
            .json();
        let bytes = hex::decode(ch["challenge"].as_str().unwrap()).unwrap();
        let msg = match answer {
            "bound_here" => wavvon_identity::bound_auth_challenge_signing_bytes(&hub_key, &bytes),
            "bound_elsewhere" => {
                wavvon_identity::bound_auth_challenge_signing_bytes(&other_hub, &bytes)
            }
            _ => wavvon_identity::auth_challenge_signing_bytes(&bytes),
        }
        .unwrap();
        let resp = server
            .post("/auth/verify")
            .json(&json!({
                "public_key": pk,
                "challenge": ch["challenge"],
                "signature": hex::encode(id.sign(&msg).to_bytes()),
            }))
            .await;
        if ok {
            resp.assert_status_ok();
        } else {
            resp.assert_status_unauthorized();
        }
    }
}

/// A session expires a month after its last use: a fresh one carries an
/// expiry, an expired one is refused, and one past half its life is pushed
/// a full period out by being used.
#[tokio::test]
async fn sessions_expire_unless_used() {
    let ttl = wavvon_hub::auth::handlers::SESSION_TTL_SECS;
    let (h, token) = common::setup_with_owner().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    let exp: i64 = sqlx::query_scalar("SELECT expires_at FROM sessions WHERE token = $1")
        .bind(&token)
        .fetch_one(&h.state().db)
        .await
        .unwrap();
    assert!(
        (exp - (now + ttl)).abs() < 60,
        "fresh session expires in {}",
        exp - now
    );

    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token = $2")
        .bind(now + 60)
        .bind(&token)
        .execute(&h.state().db)
        .await
        .unwrap();
    h.get("/me")
        .authorization_bearer(&token)
        .await
        .assert_status_ok();
    let renewed: i64 = sqlx::query_scalar("SELECT expires_at FROM sessions WHERE token = $1")
        .bind(&token)
        .fetch_one(&h.state().db)
        .await
        .unwrap();
    assert!(
        renewed > now + ttl / 2,
        "using it should slide the expiry out"
    );

    sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token = $2")
        .bind(now - 1)
        .bind(&token)
        .execute(&h.state().db)
        .await
        .unwrap();
    h.get("/me")
        .authorization_bearer(&token)
        .await
        .assert_status_unauthorized();
}

#[tokio::test]
async fn a_sign_in_this_hub_cannot_read_says_to_update() {
    let server = common::setup().await;
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": "ab".repeat(32),
            "challenge": "00",
            "signature": "00",
            "subkey_cert": { "master_pubkey": "ab".repeat(32) },
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.text(),
        "This version of the app is too old for this hub. Update it, then try again."
    );
}
