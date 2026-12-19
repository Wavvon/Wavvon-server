//! Leaving, a hub kick and a ban end membership the same way (#488,
//! decisions.md "Leaving a hub, by choice or not, leaves only the record
//! behind"): the name and what the person wrote stay, everything else the hub
//! held for them goes, and badges kept for good stay in the portfolio.

use serde_json::json;
use wavvon_identity::Identity;

use crate::common;

#[derive(Clone, Copy)]
enum How {
    Leave,
    Kick,
    Ban,
}

/// A member with a profile, a push subscription, a DH key, home-hub
/// services, recovery settings, a hand-given badge and a conditional rule
/// badge; then their membership ends `how`.
async fn member_who_exits(how: How) -> (common::TestHarness, String, String) {
    let server = common::setup().await;
    let db = server.state().db.clone();
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    let pk = member.public_key_hex();
    let token = common::authenticate(&server, &member).await;

    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "display_name": "Wanda", "bio": "here for the voice channels" }))
        .await
        .assert_status_ok();

    for sql in [
        "INSERT INTO push_subscriptions (user_pubkey, endpoint, p256dh, auth, created_at) VALUES ($1, 'https://push.example/1', 'k', 'a', 0)",
        "INSERT INTO device_keys (identity_id, device_id, signer_pubkey, dh_pubkey_hex, record_json, issued_at, published_at, last_seen_at) VALUES ($1, 'd', 's', 'dh', '{}', 0, 0, 0)",
        "INSERT INTO device_retirements (identity_id, device_id, retired_at, retirement_json, registered_at) VALUES ($1, 'd', 0, '{}', 0)",
        "INSERT INTO prefs_blobs (identity_id, blob_version, ciphertext_hex, signature, updated_at) VALUES ($1, 1, 'c', 's', 0)",
        "INSERT INTO home_hub_designations (identity_id, hubs_json, issued_at, sequence, signature, updated_at) VALUES ($1, '[]', 0, 1, 's', 0)",
        "INSERT INTO identity_control (identity_id, sequence, kind, record_json, record_hash, received_at) VALUES ($1, 0, 'genesis', '{}', 'h', 0)",
        "INSERT INTO controller_candidates (identity_id, candidate_pubkey, candidate_json, expires_at) VALUES ($1, 'c', '{}', 0)",
    ] {
        sqlx::query(sql).bind(&pk).execute(&db).await.unwrap();
    }

    // A hand-given badge is kept for good.
    server
        .post(&format!("/admin/certs/{pk}/badge"))
        .authorization_bearer(&owner_token)
        .json(&json!({ "label": "Raid Leader" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    // A rule badge that holds only while its condition does.
    sqlx::query(
        "INSERT INTO badge_defs (id, name, rule, keep_while, created_at)
         VALUES ('chatty', 'Chatty', 'messages', TRUE, 0)",
    )
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO cert_issuances
             (id, subject_pubkey, member_since, issued_at, expires_at, standing, payload_json, signature)
         VALUES ('chatty-cert', $1, 0, 0, 9999999999, 'good', '{\"label\":\"Chatty\"}', 's')",
    )
    .bind(&pk)
    .execute(&db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO badge_awards (badge_id, subject_pubkey, level, cert_id, awarded_at)
         VALUES ('chatty', $1, 1, 'chatty-cert', 0)",
    )
    .bind(&pk)
    .execute(&db)
    .await
    .unwrap();

    let body = json!({ "target_public_key": pk, "reason": "spam" });
    match how {
        How::Leave => server
            .delete("/me")
            .authorization_bearer(&token)
            .await
            .assert_status(axum::http::StatusCode::NO_CONTENT),
        How::Kick => server
            .post("/moderation/kick")
            .authorization_bearer(&owner_token)
            .json(&body)
            .await
            .assert_status_ok(),
        How::Ban => server
            .post("/moderation/bans")
            .authorization_bearer(&owner_token)
            .json(&body)
            .await
            .assert_status(axum::http::StatusCode::CREATED),
    }
    (server, pk, owner_token)
}

async fn assert_only_the_record_stays(how: How) {
    let (server, pk, _) = member_who_exits(how).await;
    let db = &server.state().db;

    let (name, bio): (Option<String>, Option<String>) =
        sqlx::query_as("SELECT display_name, bio FROM users WHERE public_key = $1")
            .bind(&pk)
            .fetch_one(db)
            .await
            .unwrap();
    assert_eq!(name.as_deref(), Some("Wanda"), "the name stays");
    assert_eq!(bio, None, "the profile goes");

    for table in [
        "push_subscriptions WHERE user_pubkey",
        "device_keys WHERE identity_id",
        "device_retirements WHERE identity_id",
        "prefs_blobs WHERE identity_id",
        "home_hub_designations WHERE identity_id",
        "identity_control WHERE identity_id",
        "controller_candidates WHERE identity_id",
        "sessions WHERE public_key",
        "user_roles WHERE user_public_key",
    ] {
        let n: i64 = sqlx::query_scalar(&format!("SELECT COUNT(*) FROM {table} = $1"))
            .bind(&pk)
            .fetch_one(db)
            .await
            .unwrap();
        assert_eq!(n, 0, "{table} outlived the membership");
    }

    let live: Vec<String> = sqlx::query_scalar(
        "SELECT payload_json::jsonb ->> 'label' FROM cert_issuances
         WHERE subject_pubkey = $1 AND revoked_at IS NULL",
    )
    .bind(&pk)
    .fetch_all(db)
    .await
    .unwrap();
    assert_eq!(
        live,
        vec!["Raid Leader".to_string()],
        "only the badge kept for good survives"
    );
}

#[tokio::test]
async fn leaving_leaves_only_the_record() {
    assert_only_the_record_stays(How::Leave).await;
}

#[tokio::test]
async fn a_kick_leaves_only_the_record() {
    assert_only_the_record_stays(How::Kick).await;
}

#[tokio::test]
async fn a_ban_leaves_only_the_record() {
    assert_only_the_record_stays(How::Ban).await;
}

#[tokio::test]
async fn a_former_member_profile_is_the_name_and_how_it_ended_for_moderators() {
    let (server, pk, owner_token) = member_who_exits(How::Ban).await;

    let p: serde_json::Value = server
        .get(&format!("/users/{pk}/profile"))
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(p["former_member"], true);
    assert_eq!(p["display_name"], "Wanda");
    assert_eq!(p["bio"], serde_json::Value::Null);
    assert_eq!(p["badges"], json!([]));
    assert_eq!(p["exit"]["kind"], "banned");
    assert_eq!(p["exit"]["reason"], "spam");

    let bystander = common::authenticate(&server, &Identity::generate()).await;
    let p: serde_json::Value = server
        .get(&format!("/users/{pk}/profile"))
        .authorization_bearer(&bystander)
        .await
        .json();
    assert_eq!(p["former_member"], true);
    assert!(p.get("exit").is_none(), "how it ended is for moderators");
}
