use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nbody";
const UNKNOWN_KEY: &str = "ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12ab12";

#[tokio::test]
async fn banning_or_muting_an_unknown_or_malformed_key_is_a_4xx() {
    let (server, token) = common::setup_with_owner().await;
    for path in ["/moderation/bans", "/moderation/mutes"] {
        server
            .post(path)
            .authorization_bearer(&token)
            .json(&json!({ "target_public_key": UNKNOWN_KEY }))
            .await
            .assert_status(StatusCode::NOT_FOUND);
        server
            .post(path)
            .authorization_bearer(&token)
            .json(&json!({ "target_public_key": "not-hex!" }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn a_known_member_can_still_be_banned() {
    let (server, token) = common::setup_with_owner().await;
    let member = Identity::generate();
    common::authenticate(&server, &member).await;
    server
        .post("/moderation/bans")
        .authorization_bearer(&token)
        .json(&json!({ "target_public_key": member.public_key_hex() }))
        .await
        .assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn emoji_with_a_taken_name_is_a_409() {
    let (server, token) = common::setup_with_owner().await;
    let body = json!({ "name": "dup", "mime": "image/png", "data_b64": STANDARD.encode(PNG) });
    server
        .post("/admin/emojis")
        .authorization_bearer(&token)
        .json(&body)
        .await
        .assert_status(StatusCode::CREATED);
    server
        .post("/admin/emojis")
        .authorization_bearer(&token)
        .json(&body)
        .await
        .assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn survey_responses_stay_readable_after_an_answered_question_is_removed() {
    let (server, token) = common::setup_with_owner().await;
    let survey = |questions: Value| json!({ "id": "s1", "enabled": true, "questions": questions });
    let q1 = json!({
        "id": "q1", "prompt": "Why?", "kind": "text", "required": false, "display_order": 1
    });
    let q2 = json!({
        "id": "q2", "prompt": "Else?", "kind": "text", "required": false, "display_order": 2
    });
    server
        .put("/admin/survey")
        .authorization_bearer(&token)
        .json(&survey(json!([q1, q2])))
        .await
        .assert_status_ok();
    let user = Identity::generate();
    let user_token = common::authenticate(&server, &user).await;
    server
        .post("/survey/submit")
        .authorization_bearer(&user_token)
        .json(&json!({
            "survey_id": "s1",
            "answers": [
                { "question_id": "q1", "text_answer": "because" },
                { "question_id": "q2", "text_answer": "nothing" }
            ]
        }))
        .await
        .assert_status_ok();
    server
        .put("/admin/survey")
        .authorization_bearer(&token)
        .json(&survey(json!([q2])))
        .await
        .assert_status_ok();
    let resp = server
        .get("/admin/survey/responses?status=all")
        .authorization_bearer(&token)
        .await;
    resp.assert_status_ok();
}

#[tokio::test]
async fn application_question_id_already_taken_is_a_409() {
    let (server, token) = common::setup_with_owner().await;
    let q = json!({
        "id": "dup", "prompt": "Why?", "kind": "text", "required": false, "display_order": 1
    });
    server
        .put("/admin/survey")
        .authorization_bearer(&token)
        .json(&json!({ "id": "s1", "enabled": true, "questions": [q] }))
        .await
        .assert_status_ok();
    server
        .put("/admin/application")
        .authorization_bearer(&token)
        .json(&json!({ "id": "a1", "enabled": true, "questions": [q] }))
        .await
        .assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn reporting_a_missing_message_is_a_404() {
    let (server, token) = common::setup_with_owner().await;
    server
        .post("/messages/no-such-message/report")
        .authorization_bearer(&token)
        .json(&json!({ "reason": "spam" }))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn talk_power_and_role_input_is_checked() {
    let (server, token) = common::setup_with_owner().await;
    let channel: Value = server
        .post("/channels")
        .authorization_bearer(&token)
        .json(&json!({ "name": "voice-room" }))
        .await
        .json();
    let channel_id = channel["id"].as_str().unwrap();

    server
        .post("/channels/no-such-channel/talk-power")
        .authorization_bearer(&token)
        .json(&json!({ "min_talk_power": 5 }))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    for bad in [-1i64, 1_000_000_000_000_000] {
        server
            .post(&format!("/channels/{channel_id}/talk-power"))
            .authorization_bearer(&token)
            .json(&json!({ "min_talk_power": bad }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        server
            .patch(&format!("/channels/{channel_id}"))
            .authorization_bearer(&token)
            .json(&json!({ "min_talk_power": bad }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    server
        .post(&format!("/channels/{channel_id}/talk-power"))
        .authorization_bearer(&token)
        .json(&json!({ "min_talk_power": 5 }))
        .await
        .assert_status_ok();

    server
        .put("/users/not-hex/roles/builtin-everyone")
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    for name in ["", "   ", &"x".repeat(5000)] {
        server
            .post("/roles")
            .authorization_bearer(&token)
            .json(&json!({ "name": name, "permissions": [], "priority": 1 }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        server
            .post("/role-categories")
            .authorization_bearer(&token)
            .json(&json!({ "name": name }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn alliance_name_is_checked() {
    let (server, token) = common::setup_with_owner().await;
    for name in ["", "  ", &"x".repeat(5000)] {
        server
            .post("/alliances")
            .authorization_bearer(&token)
            .json(&json!({ "name": name }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    server
        .post("/alliances")
        .authorization_bearer(&token)
        .json(&json!({ "name": "Friends" }))
        .await
        .assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn outgoing_webhook_name_and_event_types_are_checked() {
    let (server, token) = common::setup_with_owner().await;
    server
        .post("/admin/outgoing-webhooks")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://example.com/hook", "display_name": "x".repeat(500) }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let created: Value = server
        .post("/admin/outgoing-webhooks")
        .authorization_bearer(&token)
        .json(&json!({ "url": "https://example.com/hook", "display_name": "ok" }))
        .await
        .json();
    let id = created["id"].as_str().unwrap();
    let path = format!("/admin/outgoing-webhooks/{id}/subscriptions");
    server
        .put(&path)
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "bogus.event" }] }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    server
        .put(&path)
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "member.joined" }] }))
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_refused_patch_me_changes_nothing() {
    let (server, token) = common::setup_with_owner().await;
    let before: Value = server.get("/me").authorization_bearer(&token).await.json();
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "display_name": "Zed", "bio": "b".repeat(5000) }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    let after: Value = server.get("/me").authorization_bearer(&token).await.json();
    assert_eq!(before["display_name"], after["display_name"]);
    assert_ne!(after["display_name"], "Zed");
}
