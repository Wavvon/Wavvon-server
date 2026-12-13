//! The notifications inbox (decisions.md, "Notifications are kept by the
//! community hub"): mentions and replies are kept per member, listed newest
//! first, counted per channel, and read by the channel's read marker.

use std::time::Duration;

use serde_json::{json, Value};
use wavvon_hub::routes::chat_models::{ChannelResponse, MessageResponse};
use wavvon_identity::Identity;

use crate::common;

struct Two {
    server: common::TestHarness,
    alice: String,
    bob: String,
    channel: String,
}

async fn two_members() -> Two {
    let server = common::setup().await;
    let alice = common::authenticate(&server, &Identity::generate()).await;
    let bob = common::authenticate(&server, &Identity::generate()).await;
    for (token, name) in [(&alice, "Alice"), (&bob, "Bob")] {
        server
            .patch("/me")
            .authorization_bearer(token)
            .json(&json!({ "display_name": name }))
            .await
            .assert_status_ok();
    }
    let channel: ChannelResponse = server
        .post("/channels")
        .authorization_bearer(&alice)
        .json(&json!({ "name": "general" }))
        .await
        .json();
    Two {
        server,
        alice,
        bob,
        channel: channel.id,
    }
}

async fn send(t: &Two, token: &str, body: Value) -> MessageResponse {
    let resp = t
        .server
        .post(&format!("/channels/{}/messages", t.channel))
        .authorization_bearer(token)
        .json(&body)
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    resp.json()
}

/// The fan-out runs after the response; wait for it to land.
async fn notifications(t: &Two, token: &str, query: &str, want: usize) -> Vec<Value> {
    for _ in 0..50 {
        let list: Vec<Value> = t
            .server
            .get(&format!("/notifications{query}"))
            .authorization_bearer(token)
            .await
            .json();
        if list.len() >= want {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("expected {want} notifications for {query}");
}

async fn mention_count(t: &Two, token: &str) -> i64 {
    let counts: Vec<Value> = t
        .server
        .get("/channels/unread")
        .authorization_bearer(token)
        .await
        .json();
    counts
        .iter()
        .find(|c| c["channel_id"] == t.channel)
        .and_then(|c| c["mention_count"].as_i64())
        .unwrap()
}

#[tokio::test]
async fn mentions_and_replies_are_kept_listed_counted_and_read_by_the_marker() {
    let t = two_members().await;

    let bob_msg = send(&t, &t.bob, json!({ "content": "anyone around?" })).await;
    send(&t, &t.alice, json!({ "content": "hey @bob, look at this" })).await;
    send(
        &t,
        &t.alice,
        json!({ "content": "yes, me", "reply_to": bob_msg.id }),
    )
    .await;
    send(&t, &t.alice, json!({ "content": "nothing for bob here" })).await;

    let list = notifications(&t, &t.bob, "", 2).await;
    assert_eq!(list.len(), 2, "{list:?}");
    assert_eq!(list[0]["kind"], "reply");
    assert_eq!(list[0]["excerpt"], "yes, me");
    assert_eq!(list[0]["reply_excerpt"], "anyone around?");
    assert_eq!(list[1]["reply_excerpt"], Value::Null);
    assert_eq!(list[0]["sender_name"], "Alice");
    assert_eq!(list[0]["channel_name"], "general");
    assert_eq!(list[1]["kind"], "mention");
    assert_eq!(list[0]["read"], false);
    assert_eq!(mention_count(&t, &t.bob).await, 2);

    // Paging: one at a time, newest first.
    let first: Vec<Value> = t
        .server
        .get("/notifications?limit=1")
        .authorization_bearer(&t.bob)
        .await
        .json();
    let cursor = first[0]["id"].as_str().unwrap();
    let second: Vec<Value> = t
        .server
        .get(&format!("/notifications?limit=1&cursor={cursor}"))
        .authorization_bearer(&t.bob)
        .await
        .json();
    assert_eq!(second.len(), 1);
    assert_eq!(second[0]["kind"], "mention");

    // Nothing was addressed to Alice, and her own mention is not hers.
    let alice_list: Vec<Value> = t
        .server
        .get("/notifications")
        .authorization_bearer(&t.alice)
        .await
        .json();
    assert!(alice_list.is_empty(), "{alice_list:?}");

    // Reading the channel reads them.
    t.server
        .post(&format!("/channels/{}/read", t.channel))
        .authorization_bearer(&t.bob)
        .await;
    let list = notifications(&t, &t.bob, "", 2).await;
    assert!(list.iter().all(|n| n["read"] == true), "{list:?}");
    let unread: Vec<Value> = t
        .server
        .get("/notifications?unread=true")
        .authorization_bearer(&t.bob)
        .await
        .json();
    assert!(unread.is_empty(), "{unread:?}");
    assert_eq!(mention_count(&t, &t.bob).await, 0);
}

#[tokio::test]
async fn notifications_need_a_session_and_a_valid_cursor() {
    let t = two_members().await;
    t.server
        .get("/notifications")
        .await
        .assert_status(axum::http::StatusCode::UNAUTHORIZED);
    t.server
        .get("/notifications?cursor=not-a-number")
        .authorization_bearer(&t.bob)
        .await
        .assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_deleted_message_takes_its_notification_with_it() {
    let t = two_members().await;
    let msg = send(&t, &t.alice, json!({ "content": "@bob ping" })).await;
    notifications(&t, &t.bob, "", 1).await;

    let resp = t
        .server
        .delete(&format!("/channels/{}/messages/{}", t.channel, msg.id))
        .authorization_bearer(&t.alice)
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());

    let list: Vec<Value> = t
        .server
        .get("/notifications")
        .authorization_bearer(&t.bob)
        .await
        .json();
    assert!(list.is_empty(), "{list:?}");
    assert_eq!(mention_count(&t, &t.bob).await, 0);
}

#[tokio::test]
async fn a_display_name_with_a_space_is_mentioned_whole() {
    let t = two_members().await;
    t.server
        .patch("/me")
        .authorization_bearer(&t.bob)
        .json(&json!({ "display_name": "Bob Builder" }))
        .await
        .assert_status_ok();

    send(
        &t,
        &t.alice,
        json!({ "content": "@Bob Builder can we fix it?" }),
    )
    .await;
    let list = notifications(&t, &t.bob, "", 1).await;
    assert_eq!(list[0]["kind"], "mention");
    assert_eq!(mention_count(&t, &t.bob).await, 1);
}
