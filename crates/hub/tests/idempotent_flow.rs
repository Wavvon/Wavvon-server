//! What a user sends is stored once, however many times the request arrives.

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::chat_models::ChatEvent;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

use crate::common;

const ID: &str = "7f0c6a52-6d0e-4c0f-9d53-1f1f0a3c2b11";

async fn post(server: &TestServer, token: &str, path: &str, body: &Value) -> (StatusCode, Value) {
    let resp = server
        .post(path)
        .add_header("Authorization", format!("Bearer {token}"))
        .json(body)
        .await;
    let text = resp.text();
    let body = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (resp.status_code(), body)
}

async fn get(server: &TestServer, token: &str, path: &str) -> Value {
    server
        .get(path)
        .add_header("Authorization", format!("Bearer {token}"))
        .await
        .json()
}

async fn channel(server: &TestServer, token: &str, body: Value) -> String {
    let (status, made) = post(server, token, "/channels", &body).await;
    assert!(status.is_success(), "{made}");
    made["id"].as_str().unwrap().to_string()
}

fn count(list: &Value) -> usize {
    list.as_array().unwrap().len()
}

/// Sends `body` to `path` twice at once and once more after, and expects one
/// answer; then the same id from another member, which is refused.
async fn stored_once(server: &TestServer, owner: &str, other: &str, path: &str, mut body: Value) {
    body["id"] = json!(ID);
    let (first, twin) = tokio::join!(
        post(server, owner, path, &body),
        post(server, owner, path, &body)
    );
    assert_eq!(first.0, StatusCode::CREATED, "{path}: {}", first.1);
    assert_eq!(first.1["id"], ID, "{path}");
    assert_eq!(first, twin, "{path}");
    assert_eq!(post(server, owner, path, &body).await, first, "{path}");

    let taken = post(server, other, path, &body).await;
    assert_eq!(taken, (StatusCode::CONFLICT, json!("id_taken")), "{path}");

    body["id"] = json!("not-a-uuid");
    let bad = post(server, owner, path, &body).await;
    assert_eq!(bad.0, StatusCode::BAD_REQUEST, "{path}");
}

#[tokio::test]
async fn a_message_sent_again_is_stored_and_announced_once() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let general = channel(&server, &owner, json!({ "name": "general" })).await;
    let path = format!("/channels/{general}/messages");
    let (_, parent) = post(&server, &owner, &path, &json!({ "content": "root" })).await;

    let mut live = server.state().chat_tx.subscribe();
    let body = json!({ "content": "ciao", "reply_to": parent["id"] });
    stored_once(&server, &owner, &other, &path, body.clone()).await;

    let messages = get(&server, &owner, &path).await;
    assert_eq!(count(&messages), 2);
    let root = messages.as_array().unwrap().iter();
    let root = root.clone().find(|m| m["content"] == "root").unwrap();
    assert_eq!(root["reply_count"], 1);
    let mut announced = 0;
    while let Ok((event, _)) = live.try_recv() {
        announced += usize::from(matches!(event, ChatEvent::New { .. }));
    }
    assert_eq!(announced, 1);

    // The id belongs to the channel it was used in.
    let elsewhere = channel(&server, &owner, json!({ "name": "elsewhere" })).await;
    let moved = json!({ "content": "ciao", "id": ID });
    let path = format!("/channels/{elsewhere}/messages");
    assert_eq!(
        post(&server, &owner, &path, &moved).await.0,
        StatusCode::CONFLICT
    );
}

/// Slowmode counts messages, and a copy is not another message.
#[tokio::test]
async fn a_copy_is_not_held_back_by_slowmode() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;
    let general = channel(&server, &owner, json!({ "name": "general" })).await;
    sqlx::query("UPDATE channels SET slowmode_secs = 60 WHERE id = $1")
        .bind(&general)
        .execute(&server.state().db)
        .await
        .unwrap();
    let path = format!("/channels/{general}/messages");
    let body = json!({ "content": "ciao", "id": ID });
    let first = post(&server, &member, &path, &body).await;
    assert_eq!(first.0, StatusCode::CREATED);
    assert_eq!(post(&server, &member, &path, &body).await, first);
    let next = post(&server, &member, &path, &json!({ "content": "2" })).await;
    assert_eq!(next.0, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn a_forum_post_and_a_reply_are_stored_once() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let forum = json!({ "name": "forum", "channel_type": "forum" });
    let forum = channel(&server, &owner, forum).await;

    let posts = format!("/channels/{forum}/posts");
    let body = json!({ "title": "T", "body": "B" });
    stored_once(&server, &owner, &other, &posts, body).await;
    assert_eq!(count(&get(&server, &owner, &posts).await), 1);

    let post_path = format!("{posts}/{ID}");
    let replies = format!("{post_path}/replies");
    stored_once(&server, &owner, &other, &replies, json!({ "body": "R" })).await;
    let detail = get(&server, &owner, &post_path).await;
    assert_eq!(count(&detail["replies"]), 1);
    assert_eq!(detail["reply_count"], 1);
}

#[tokio::test]
async fn a_poll_and_an_event_are_stored_once_with_one_card() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let general = channel(&server, &owner, json!({ "name": "general" })).await;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission) VALUES ('builtin-everyone', 'events.create')
         ON CONFLICT DO NOTHING",
    )
    .execute(&server.state().db)
    .await
    .unwrap();

    let polls = format!("/channels/{general}/polls");
    let poll = json!({
        "question": "Pizza?",
        "options": [{ "id": "y", "text": "Yes" }, { "id": "n", "text": "No" }],
    });
    stored_once(&server, &owner, &other, &polls, poll).await;
    assert_eq!(count(&get(&server, &owner, &polls).await), 1);

    let event = json!({ "channel_id": general, "title": "E", "starts_at": 4_000_000_000i64 });
    stored_once(&server, &owner, &other, "/events", event).await;
    assert_eq!(count(&get(&server, &owner, "/events").await), 1);

    let cards = get(&server, &owner, &format!("/channels/{general}/messages")).await;
    assert_eq!(count(&cards), 2);
}

#[tokio::test]
async fn a_direct_message_sent_again_is_stored_once() {
    let server = common::setup().await;
    let (alice, bob) = (Identity::generate(), Identity::generate());
    let alice_token = common::authenticate(&server, &alice).await;
    let bob_token = common::authenticate(&server, &bob).await;
    common::home_here(
        &server.state().db,
        "http://here.test",
        &[&alice.public_key_hex(), &bob.public_key_hex()],
    )
    .await;
    let members = json!({ "members": [bob.public_key_hex()] });
    let (_, conv) = post(&server, &alice_token, "/conversations", &members).await;
    let path = format!("/conversations/{}/messages", conv["id"].as_str().unwrap());

    let body = json!({ "content": "ciao", "message_id": ID });
    let first = post(&server, &alice_token, &path, &body).await;
    assert_eq!(first.0, StatusCode::CREATED, "{}", first.1);
    assert_eq!(first.1["id"], ID);
    let again = post(&server, &alice_token, &path, &body).await;
    assert_eq!((again.0, &again.1["id"]), (first.0, &first.1["id"]));
    assert_eq!(count(&get(&server, &alice_token, &path).await), 1);

    let taken = post(&server, &bob_token, &path, &body).await;
    assert_eq!(taken, (StatusCode::CONFLICT, json!("id_taken")));
}

#[tokio::test]
async fn a_webhook_post_sent_again_is_stored_once() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let general = channel(&server, &owner, json!({ "name": "general" })).await;
    let hook = json!({ "channel_id": general, "display_name": "CI" });
    let (status, hook) = post(&server, &owner, "/admin/webhooks", &hook).await;
    assert!(status.is_success(), "{hook}");
    let url = hook["webhook_url"].as_str().unwrap();
    let path = &url[url.find("/webhooks/").unwrap()..];

    let body = json!({ "content": "build ok", "id": ID });
    for _ in 0..2 {
        let (status, sent) = post(&server, &owner, path, &body).await;
        assert!(status.is_success(), "{sent}");
        assert_eq!(sent["id"], ID);
    }
    let messages = get(&server, &owner, &format!("/channels/{general}/messages")).await;
    assert_eq!(count(&messages), 1);
}

/// Each send once took a second connection while holding its first: more sends
/// at once than the pool has connections left all of them waiting for it.
#[tokio::test]
async fn more_messages_at_once_than_connections_are_all_stored() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let other = common::authenticate(&server, &Identity::generate()).await;
    let general = channel(&server, &owner, json!({ "name": "general" })).await;
    let path = format!("/channels/{general}/messages");

    let sends = (0..12).map(|n| {
        let token = if n % 2 == 0 { &owner } else { &other };
        let (server, path) = (&server, &path);
        async move { post(server, token, path, &json!({ "content": format!("m{n}") })).await }
    });
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(20),
        futures_util::future::join_all(sends),
    )
    .await
    .expect("the sends wait for each other");
    for (status, body) in &sent {
        assert_eq!(*status, StatusCode::CREATED, "{body}");
    }
    assert_eq!(count(&get(&server, &owner, &path).await), 12);
}
