use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

async fn give_badge(server: &common::TestHarness, pk: &str, id: &str, label: &str) {
    sqlx::query(
        "INSERT INTO issued_badges
             (id, recipient_hub_url, recipient_hub_pubkey, label, payload, signature, issued_at)
         VALUES ($1, 'http://x', $2, $3, '{}', 'sig', 0)",
    )
    .bind(id)
    .bind(pk)
    .bind(label)
    .execute(&server.state().db)
    .await
    .unwrap();
}

async fn badges_seen(server: &common::TestHarness, token: &str, pk: &str) -> Value {
    let resp = server
        .get(&format!("/users/{pk}/profile"))
        .authorization_bearer(token)
        .await;
    resp.assert_status_ok();
    resp.json::<Value>()["badges"].clone()
}

#[tokio::test]
async fn hidden_badge_is_absent_for_others_and_flagged_for_its_holder() {
    let server = common::setup().await;
    let holder = Identity::generate();
    let holder_token = common::authenticate(&server, &holder).await;
    let other_token = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();
    give_badge(&server, &pk, "b1", "Early").await;
    give_badge(&server, &pk, "b2", "Veteran").await;

    let resp = server
        .patch("/me")
        .authorization_bearer(&holder_token)
        .json(&json!({ "hidden_badges": ["b1"] }))
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["hidden_badges"], json!(["b1"]));

    let others = badges_seen(&server, &other_token, &pk).await;
    assert_eq!(others.as_array().unwrap().len(), 1);
    assert_eq!(others[0]["id"], "b2");
    assert!(others[0].get("hidden").is_none());

    let own = badges_seen(&server, &holder_token, &pk).await;
    let own = own.as_array().unwrap();
    assert_eq!(own.len(), 2);
    let b1 = own.iter().find(|b| b["id"] == "b1").unwrap();
    assert_eq!(b1["hidden"], true);
    assert!(own
        .iter()
        .find(|b| b["id"] == "b2")
        .unwrap()
        .get("hidden")
        .is_none());

    let me: Value = server
        .get("/me")
        .authorization_bearer(&holder_token)
        .await
        .json();
    assert_eq!(me["hidden_badges"], json!(["b1"]));
}

#[tokio::test]
async fn unhiding_brings_the_badge_back() {
    let server = common::setup().await;
    let holder = Identity::generate();
    let holder_token = common::authenticate(&server, &holder).await;
    let other_token = common::authenticate(&server, &Identity::generate()).await;
    let pk = holder.public_key_hex();
    give_badge(&server, &pk, "b1", "Early").await;

    for (hidden, expected) in [(json!(["b1"]), 0), (json!([]), 1)] {
        server
            .patch("/me")
            .authorization_bearer(&holder_token)
            .json(&json!({ "hidden_badges": hidden }))
            .await
            .assert_status_ok();
        let seen = badges_seen(&server, &other_token, &pk).await;
        assert_eq!(seen.as_array().unwrap().len(), expected);
    }
}

#[tokio::test]
async fn omitting_hidden_badges_leaves_the_list_and_bad_input_is_refused() {
    let server = common::setup().await;
    let token = common::authenticate(&server, &Identity::generate()).await;

    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "hidden_badges": ["b1"] }))
        .await
        .assert_status_ok();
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
