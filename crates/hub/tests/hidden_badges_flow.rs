//! The badges on a member's profile card are their catalogue awards here, and
//! the member can hide any of them from others (achievement-badges.md,
//! "Hiding a badge from others").

use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

/// A hand badge in the catalogue, granted to `subjects`; returns its id.
async fn hand_badge(
    server: &common::TestHarness,
    owner: &str,
    name: &str,
    subjects: &[&str],
) -> String {
    let resp = server
        .post("/admin/badge-defs")
        .authorization_bearer(owner)
        .json(&json!({ "name": name, "rule": "manual", "levels": [{ "level": 0, "name": name }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let id = resp.json::<Value>()["id"].as_str().unwrap().to_string();
    server
        .post(&format!("/admin/badge-defs/{id}/grant"))
        .authorization_bearer(owner)
        .json(&json!({ "subjects": subjects }))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    id
}

async fn badges_seen(server: &common::TestHarness, token: &str, pk: &str) -> Value {
    let resp = server
        .get(&format!("/users/{pk}/profile"))
        .authorization_bearer(token)
        .await;
    resp.assert_status_ok();
    resp.json::<Value>()["badges"].clone()
}

async fn hide(server: &common::TestHarness, token: &str, ids: Value) {
    server
        .patch("/me")
        .authorization_bearer(token)
        .json(&json!({ "hidden_badges": ids }))
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn an_earned_badge_shows_on_the_profile() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let holder = Identity::generate();
    common::authenticate(&server, &holder).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();

    let id = hand_badge(&server, &owner, "Raid Leader", &[&pk]).await;

    let seen = badges_seen(&server, &other, &pk).await;
    assert_eq!(
        seen,
        json!([{ "id": id, "label": "Raid Leader" }]),
        "the catalogue award, under its catalogue id"
    );
}

#[tokio::test]
async fn only_active_awards_of_visible_badges_are_listed() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let holder = Identity::generate();
    common::authenticate(&server, &holder).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();

    let kept = hand_badge(&server, &owner, "Kept", &[&pk]).await;
    let revoked = hand_badge(&server, &owner, "Revoked", &[&pk]).await;
    let hidden_by_admin = hand_badge(&server, &owner, "Withdrawn", &[&pk]).await;
    assert_eq!(
        badges_seen(&server, &other, &pk)
            .await
            .as_array()
            .unwrap()
            .len(),
        3
    );

    server
        .delete(&format!("/admin/badge-defs/{revoked}/awards/{pk}"))
        .authorization_bearer(&owner)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    server
        .patch(&format!("/admin/badge-defs/{hidden_by_admin}"))
        .authorization_bearer(&owner)
        .json(&json!({ "hidden": true }))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    // A badge this hub gave to another hub is not a member's badge, even if
    // its recipient key were somehow a member's.
    sqlx::query(
        "INSERT INTO issued_badges
             (id, recipient_hub_url, recipient_hub_pubkey, label, payload, signature, issued_at)
         VALUES ('hub-to-hub', 'http://x', $1, 'Allied hub', '{}', 'sig', 0)",
    )
    .bind(&pk)
    .execute(&server.state().db)
    .await
    .unwrap();

    let seen = badges_seen(&server, &other, &pk).await;
    let ids: Vec<&str> = seen
        .as_array()
        .unwrap()
        .iter()
        .map(|b| b["id"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec![kept.as_str()]);
}

#[tokio::test]
async fn hidden_badge_is_absent_for_others_and_flagged_for_its_holder() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let holder = Identity::generate();
    let holder_token = common::authenticate(&server, &holder).await;
    let other_token = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();
    let early = hand_badge(&server, &owner, "Early", &[&pk]).await;
    let veteran = hand_badge(&server, &owner, "Veteran", &[&pk]).await;

    hide(&server, &holder_token, json!([early])).await;

    let others = badges_seen(&server, &other_token, &pk).await;
    assert_eq!(others.as_array().unwrap().len(), 1);
    assert_eq!(others[0]["id"], veteran.as_str());
    assert!(others[0].get("hidden").is_none());

    let own = badges_seen(&server, &holder_token, &pk).await;
    let own = own.as_array().unwrap();
    assert_eq!(own.len(), 2);
    let e = own.iter().find(|b| b["id"] == early.as_str()).unwrap();
    assert_eq!(e["hidden"], true);
    assert_eq!(e["label"], "Early");
    assert!(own
        .iter()
        .find(|b| b["id"] == veteran.as_str())
        .unwrap()
        .get("hidden")
        .is_none());

    let me: Value = server
        .get("/me")
        .authorization_bearer(&holder_token)
        .await
        .json();
    assert_eq!(me["hidden_badges"], json!([early]));
}

#[tokio::test]
async fn a_hidden_program_badge_stays_hidden_across_a_level_change() {
    let server = common::setup().await;
    // The owner holds every permission, badges.programs included: it stands
    // in for a program here.
    let program = common::authenticate(&server, &Identity::generate()).await;
    let holder = Identity::generate();
    let holder_token = common::authenticate(&server, &holder).await;
    let other_token = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();

    let def: Value = server
        .post("/badges/programs")
        .authorization_bearer(&program)
        .json(&json!({
            "name": "Champion", "declared_rule": "Win tournaments",
            "levels": ["Bronze", "Silver"]
        }))
        .await
        .json();
    let id = def["id"].as_str().unwrap().to_string();
    let grant = |level: i64| {
        server
            .post(&format!("/badges/programs/{id}/grant"))
            .authorization_bearer(&program)
            .json(&json!({ "subject": pk, "level": level }))
    };
    grant(1)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let seen = badges_seen(&server, &other_token, &pk).await;
    assert_eq!(seen[0]["id"], id.as_str());
    assert_eq!(seen[0]["label"], "Bronze");
    assert_eq!(seen[0]["program_pubkey"], def["program_pubkey"]);

    hide(&server, &holder_token, json!([id])).await;
    grant(2)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    assert_eq!(badges_seen(&server, &other_token, &pk).await, json!([]));
    let own = badges_seen(&server, &holder_token, &pk).await;
    assert_eq!(own[0]["label"], "Silver");
    assert_eq!(own[0]["hidden"], true);
}

#[tokio::test]
async fn unhiding_brings_the_badge_back() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let holder = Identity::generate();
    let holder_token = common::authenticate(&server, &holder).await;
    let other_token = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();
    let early = hand_badge(&server, &owner, "Early", &[&pk]).await;

    for (hidden, expected) in [(json!([early]), 0), (json!([]), 1)] {
        hide(&server, &holder_token, hidden).await;
        let seen = badges_seen(&server, &other_token, &pk).await;
        assert_eq!(seen.as_array().unwrap().len(), expected);
    }
}

#[tokio::test]
async fn omitting_hidden_badges_leaves_the_list_and_bad_input_is_refused() {
    let server = common::setup().await;
    let token = common::authenticate(&server, &Identity::generate()).await;

    hide(&server, &token, json!(["b1"])).await;
    let resp = server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "bio": "hi" }))
        .await;
    assert_eq!(resp.json::<Value>()["hidden_badges"], json!(["b1"]));

    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "hidden_badges": [""] }))
        .await
        .assert_status_bad_request();
}
