use axum::http::StatusCode;
use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::json;

use crate::common;

const PNG: &[u8] = b"\x89PNG\r\n\x1a\nbody";

fn body(name: &str, mime: &str, bytes: &[u8]) -> serde_json::Value {
    json!({ "name": name, "mime": mime, "data_b64": STANDARD.encode(bytes) })
}

#[tokio::test]
async fn emoji_upload_accepts_a_matching_image_and_serves_it_with_nosniff() {
    let (server, token) = common::setup_with_owner().await;
    server
        .post("/admin/emojis")
        .authorization_bearer(&token)
        .json(&body("ok", "image/png", PNG))
        .await
        .assert_status(StatusCode::CREATED);

    let list: serde_json::Value = server.get("/emojis").await.json();
    let url = list[0]["url"].as_str().unwrap().to_string();
    let resp = server.get(&url).await;
    resp.assert_status_ok();
    assert_eq!(resp.headers()["content-type"], "image/png");
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn emoji_upload_refuses_other_types_and_mismatched_signatures() {
    let (server, token) = common::setup_with_owner().await;
    for (mime, bytes) in [
        ("text/html", &b"<html></html>"[..]),
        (
            "image/svg+xml",
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..],
        ),
        (
            "image/png",
            &b"<svg xmlns=\"http://www.w3.org/2000/svg\"/>"[..],
        ),
        ("image/gif", PNG),
    ] {
        server
            .post("/admin/emojis")
            .authorization_bearer(&token)
            .json(&body("bad", mime, bytes))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    let list: serde_json::Value = server.get("/emojis").await.json();
    assert!(list.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_legacy_emoji_row_with_a_bad_type_is_served_as_a_download() {
    let (server, _token) = common::setup_with_owner().await;
    sqlx::query(
        "INSERT INTO hub_emojis(id, name, uploader, mime, data_b64, created_at) SELECT 'legacy','x',public_key,'text/html',$1,0 FROM users LIMIT 1",
    )
    .bind(STANDARD.encode(b"<html></html>"))
    .execute(&server.state().db)
    .await
    .unwrap();
    let resp = server.get("/emojis/legacy/image").await;
    assert_eq!(resp.headers()["content-type"], "application/octet-stream");
    assert_eq!(resp.headers()["content-disposition"], "attachment");
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
}

#[tokio::test]
async fn every_response_carries_nosniff() {
    let server = common::setup().await;
    let resp = server.get("/no-such-route").await;
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
    let resp = server.get("/info").await;
    assert_eq!(resp.headers()["x-content-type-options"], "nosniff");
}

async fn member_with(
    server: &common::TestHarness,
    owner_token: &str,
    permissions: &[&str],
) -> String {
    let member = wavvon_identity::Identity::generate();
    let token = common::authenticate(server, &member).await;
    let role: serde_json::Value = server
        .post("/roles")
        .authorization_bearer(owner_token)
        .json(&json!({ "name": permissions[0], "permissions": permissions, "priority": 1 }))
        .await
        .json();
    server
        .put(&format!(
            "/users/{}/roles/{}",
            member.public_key_hex(),
            role["id"].as_str().unwrap()
        ))
        .authorization_bearer(owner_token)
        .await
        .assert_status_success();
    token
}

#[tokio::test]
async fn emojis_manage_adds_and_deletes_but_hub_appearance_does_not() {
    let (server, owner) = common::setup_with_owner().await;
    let look = member_with(&server, &owner, &["hub.appearance"]).await;
    server
        .post("/admin/emojis")
        .authorization_bearer(&look)
        .json(&body("nope", "image/png", PNG))
        .await
        .assert_status(StatusCode::FORBIDDEN);

    let manager = member_with(&server, &owner, &["emojis.manage"]).await;
    server
        .post("/admin/emojis")
        .authorization_bearer(&manager)
        .json(&body("yes", "image/png", PNG))
        .await
        .assert_status(StatusCode::CREATED);
    let list: serde_json::Value = server.get("/emojis").await.json();
    let id = list[0]["id"].as_str().unwrap().to_string();

    server
        .delete(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&look)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&manager)
        .await
        .assert_status_success();
}

#[tokio::test]
async fn an_emoji_is_renamed_in_place() {
    let (server, token) = common::setup_with_owner().await;
    for name in ["takeoff", "landing"] {
        server
            .post("/admin/emojis")
            .authorization_bearer(&token)
            .json(&body(name, "image/png", PNG))
            .await
            .assert_status(StatusCode::CREATED);
    }
    let list: serde_json::Value = server.get("/emojis").await.json();
    let takeoff = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["name"] == "takeoff")
        .unwrap()
        .clone();
    let id = takeoff["id"].as_str().unwrap();

    server
        .patch(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&token)
        .json(&json!({ "name": "decollo" }))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let list: serde_json::Value = server.get("/emojis").await.json();
    let renamed = list
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["id"] == id)
        .unwrap();
    assert_eq!(renamed["name"], "decollo");
    assert_eq!(renamed["url"], takeoff["url"]);

    server
        .patch(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&token)
        .json(&json!({ "name": "" }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    server
        .patch(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&token)
        .json(&json!({ "name": "landing" }))
        .await
        .assert_status(StatusCode::CONFLICT);
    server
        .patch("/admin/emojis/no-such-emoji")
        .authorization_bearer(&token)
        .json(&json!({ "name": "x" }))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn renaming_an_emoji_needs_emojis_manage() {
    let (server, token) = common::setup_with_owner().await;
    server
        .post("/admin/emojis")
        .authorization_bearer(&token)
        .json(&body("mine", "image/png", PNG))
        .await
        .assert_status(StatusCode::CREATED);
    let list: serde_json::Value = server.get("/emojis").await.json();
    let id = list[0]["id"].as_str().unwrap().to_string();

    let member = common::authenticate(&server, &wavvon_identity::Identity::generate()).await;
    server
        .patch(&format!("/admin/emojis/{id}"))
        .authorization_bearer(&member)
        .json(&json!({ "name": "theirs" }))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    let list: serde_json::Value = server.get("/emojis").await.json();
    assert_eq!(list[0]["name"], "mine");
}
