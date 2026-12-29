use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

async fn description_of(server: &common::TestHarness, token: &str, id: &str) -> Value {
    let list: Value = server
        .get("/channels")
        .authorization_bearer(token)
        .await
        .json();
    list.as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == id)
        .unwrap()["description"]
        .clone()
}

#[tokio::test]
async fn channel_description_can_be_cleared_by_null_or_empty() {
    let (server, token) = common::setup_with_owner().await;
    let channel: Value = server
        .post("/channels")
        .authorization_bearer(&token)
        .json(&json!({ "name": "general", "description": "first" }))
        .await
        .json();
    let id = channel["id"].as_str().unwrap();
    server
        .patch(&format!("/channels/{id}"))
        .authorization_bearer(&token)
        .json(&json!({ "name": "general" }))
        .await
        .assert_status_ok();
    assert_eq!(description_of(&server, &token, id).await, "first");

    for clear in [json!({ "description": null }), json!({ "description": "" })] {
        server
            .patch(&format!("/channels/{id}"))
            .authorization_bearer(&token)
            .json(&json!({ "description": "again" }))
            .await
            .assert_status_ok();
        server
            .patch(&format!("/channels/{id}"))
            .authorization_bearer(&token)
            .json(&clear)
            .await
            .assert_status_ok();
        assert!(description_of(&server, &token, id).await.is_null());
    }
}

#[tokio::test]
async fn webhook_url_has_no_made_up_host() {
    let (server, token) = common::setup_with_owner().await;
    let channel: Value = server
        .post("/channels")
        .authorization_bearer(&token)
        .json(&json!({ "name": "alerts" }))
        .await
        .json();
    let created: Value = server
        .post("/admin/webhooks")
        .authorization_bearer(&token)
        .json(&json!({ "channel_id": channel["id"], "display_name": "CI" }))
        .await
        .json();
    let url = created["webhook_url"].as_str().unwrap();
    assert!(url.starts_with("/webhooks/"), "got {url}");
}

#[tokio::test]
async fn lobby_status_says_lobby_to_someone_held_in_it() {
    let (server, owner_token) = common::setup_with_owner().await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "min_security_level": 8 }))
        .await
        .assert_status_ok();

    let newcomer = Identity::generate();
    let token = common::authenticate(&server, &newcomer).await;
    let status: Value = server
        .get("/lobby/status")
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(status["status"], "lobby");

    let owner_status: Value = server
        .get("/lobby/status")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(owner_status["status"], "member");
}

#[tokio::test]
async fn several_replies_to_one_message_all_keep_their_quote() {
    let (server, token) = common::setup_with_owner().await;
    let channel: Value = server
        .post("/channels")
        .authorization_bearer(&token)
        .json(&json!({ "name": "general" }))
        .await
        .json();
    let channel_id = channel["id"].as_str().unwrap();
    let path = format!("/channels/{channel_id}/messages");
    let root: Value = server
        .post(&path)
        .authorization_bearer(&token)
        .json(&json!({ "content": "root" }))
        .await
        .json();
    for i in 0..3 {
        server
            .post(&path)
            .authorization_bearer(&token)
            .json(&json!({ "content": format!("reply {i}"), "reply_to": root["id"] }))
            .await
            .assert_status(StatusCode::CREATED);
    }
    let listed: Value = server.get(&path).authorization_bearer(&token).await.json();
    let quoted = listed
        .as_array()
        .unwrap()
        .iter()
        .filter(|m| !m["reply_to"].is_null())
        .count();
    assert_eq!(quoted, 3);
}

#[tokio::test]
async fn dms_sent_in_one_second_list_in_the_order_they_were_sent() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;
    common::home_here(
        &server.state().db,
        "http://here.test",
        &[&bob.public_key_hex()],
    )
    .await;
    let conv: Value = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await
        .json();
    let path = format!("/conversations/{}/messages", conv["id"].as_str().unwrap());
    let sent: Vec<String> = (0..12).map(|i| format!("m{i}")).collect();
    for content in &sent {
        server
            .post(&path)
            .authorization_bearer(&alice_token)
            .json(&json!({ "content": content }))
            .await
            .assert_status(StatusCode::CREATED);
    }
    let listed: Value = server
        .get(&path)
        .authorization_bearer(&alice_token)
        .await
        .json();
    let got: Vec<String> = listed
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["content"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(got, sent);
}
