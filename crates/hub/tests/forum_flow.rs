use serde_json::{json, Value};
use wavvon_hub::routes::post_models::{PostDetail, PostSearchHit, PostSummary};
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

use crate::common;

/// Create a forum channel and return its id.
async fn create_forum_channel(server: &TestServer, token: &str) -> String {
    let resp = server
        .post("/channels")
        .add_header("Authorization", format!("Bearer {}", token))
        .json(&json!({ "name": "announcements", "channel_type": "forum" }))
        .await;
    assert_eq!(resp.status_code(), 201, "create channel: {}", resp.text());
    let body: Value = resp.json();
    body["id"].as_str().unwrap().to_string()
}

/// Create a text channel and return its id.
async fn create_text_channel(server: &TestServer, token: &str) -> String {
    let resp = server
        .post("/channels")
        .add_header("Authorization", format!("Bearer {}", token))
        .json(&json!({ "name": "general" }))
        .await;
    assert_eq!(resp.status_code(), 201, "create channel: {}", resp.text());
    let body: Value = resp.json();
    body["id"].as_str().unwrap().to_string()
}

// ── Happy-path CRUD ──────────────────────────────────────────────────────────

#[tokio::test]
async fn forum_create_list_get_post() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    // Create a post.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Hello forum", "body": "First post body" }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());
    let detail: PostDetail = resp.json();
    assert_eq!(detail.summary.title.as_deref(), Some("Hello forum"));
    assert!(!detail.summary.is_deleted);
    let post_id = detail.summary.id.clone();

    // List posts — should include the new post.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 200);
    let list: Vec<PostSummary> = resp.json();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, post_id);
    assert_eq!(list[0].excerpt.as_deref(), Some("First post body"));

    // Get post detail.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 200);
    let detail2: PostDetail = resp.json();
    assert_eq!(detail2.summary.id, post_id);
    assert_eq!(detail2.body.as_deref(), Some("First post body"));
}

#[tokio::test]
async fn forum_edit_post() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Old title", "body": "Old body" }))
        .await;
    assert_eq!(resp.status_code(), 201);
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    let resp = server
        .patch(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "New title", "body": "New body" }))
        .await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let updated: PostDetail = resp.json();
    assert_eq!(updated.summary.title.as_deref(), Some("New title"));
    assert_eq!(updated.body.as_deref(), Some("New body"));
}

#[tokio::test]
async fn forum_delete_post_soft() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Delete me", "body": "Gone" }))
        .await;
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    let resp = server
        .delete(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204);

    // The post list excludes soft-deleted posts.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 200);
    let list: Vec<PostSummary> = resp.json();
    assert!(list.is_empty());
}

#[tokio::test]
async fn forum_reply_create_edit_delete() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "With replies", "body": "Body" }))
        .await;
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    // Create reply.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "body": "First reply" }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());
    let reply: Value = resp.json();
    let reply_id = reply["id"].as_str().unwrap().to_string();
    assert_eq!(reply["body"].as_str(), Some("First reply"));

    // reply_count should be updated.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let detail: PostDetail = resp.json();
    assert_eq!(detail.summary.reply_count, 1);

    // Edit reply.
    let resp = server
        .patch(&format!(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "body": "Edited reply" }))
        .await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let updated: Value = resp.json();
    assert_eq!(updated["body"].as_str(), Some("Edited reply"));

    // Delete reply.
    let resp = server
        .delete(&format!(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204);

    // reply_count decremented.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let detail: PostDetail = resp.json();
    assert_eq!(detail.summary.reply_count, 0);
}

#[tokio::test]
async fn forum_pin_and_lock() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Pin me", "body": "body" }))
        .await;
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    // Pin.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/pin"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204, "{}", resp.text());

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let detail: PostDetail = resp.json();
    assert!(detail.summary.is_pinned);

    // Unpin.
    let resp = server
        .delete(&format!("/channels/{channel_id}/posts/{post_id}/pin"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204);

    // Lock.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/lock"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204);

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let detail: PostDetail = resp.json();
    assert!(detail.summary.is_locked);

    // Unlock.
    let resp = server
        .delete(&format!("/channels/{channel_id}/posts/{post_id}/lock"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204);
}

#[tokio::test]
async fn forum_search_returns_hits() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Rust is great", "body": "I love Rust programming" }))
        .await;

    server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Unrelated post", "body": "Nothing relevant here" }))
        .await;

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/search?q=Rust"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 200, "{}", resp.text());
    let hits: Vec<PostSearchHit> = resp.json();
    assert!(!hits.is_empty(), "expected search hits for 'Rust'");
}

// ── Rejection tests ──────────────────────────────────────────────────────────

#[tokio::test]
async fn forum_routes_return_not_a_forum_on_text_channel() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_text_channel(&server, &token).await;

    let resp = server
        .get(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 409, "{}", resp.text());
    assert!(resp.text().contains("not_a_forum"));

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Oops", "body": "Nope" }))
        .await;
    assert_eq!(resp.status_code(), 409);
}

#[tokio::test]
async fn forum_locked_post_rejects_new_reply_from_non_moderator() {
    let server = common::setup().await;

    // Owner creates forum channel and a post.
    let owner_id = Identity::generate();
    let owner_token = common::authenticate(&server, &owner_id).await;
    let channel_id = create_forum_channel(&server, &owner_token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {owner_token}"))
        .json(&json!({ "title": "Locked post", "body": "body" }))
        .await;
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    // Owner locks it.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/lock"))
        .add_header("Authorization", format!("Bearer {owner_token}"))
        .await;
    assert_eq!(resp.status_code(), 204);

    // A second user tries to reply — should be forbidden.
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
        .add_header("Authorization", format!("Bearer {token2}"))
        .json(&json!({ "body": "I can't reply" }))
        .await;
    assert_eq!(resp.status_code(), 403, "{}", resp.text());
    assert!(resp.text().contains("post_locked"));
}

#[tokio::test]
async fn forum_non_author_cannot_edit_or_delete_post() {
    let server = common::setup().await;

    let owner_id = Identity::generate();
    let owner_token = common::authenticate(&server, &owner_id).await;
    let channel_id = create_forum_channel(&server, &owner_token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {owner_token}"))
        .json(&json!({ "title": "My post", "body": "body" }))
        .await;
    let detail: PostDetail = resp.json();
    let post_id = detail.summary.id.clone();

    // Second user without manage_posts.
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    let resp = server
        .patch(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token2}"))
        .json(&json!({ "body": "hacked" }))
        .await;
    assert_eq!(resp.status_code(), 403);

    let resp = server
        .delete(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token2}"))
        .await;
    assert_eq!(resp.status_code(), 403);
}

#[tokio::test]
async fn forum_search_requires_non_empty_query() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/search?q="))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 400, "{}", resp.text());
    assert!(resp.text().contains("q_required"));
}

// ── Reactions ────────────────────────────────────────────────────────────────

#[tokio::test]
async fn forum_post_reaction_add_and_remove() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    // Create a post (parse as Value to access reactions via indexing).
    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "React to me", "body": "body" }))
        .await;
    assert_eq!(resp.status_code(), 201);
    let v: Value = resp.json();
    let post_id = v["id"].as_str().unwrap().to_string();
    assert_eq!(v["reactions"].as_array().map(|a| a.len()), Some(0));

    // Add reaction.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/reactions"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "emoji": "👍" }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());

    // Get post — reactions should include the thumbs-up with count=1, me=true.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 200);
    let v: Value = resp.json();
    let reactions = v["reactions"].as_array().unwrap();
    assert_eq!(reactions.len(), 1);
    assert_eq!(reactions[0]["emoji"].as_str(), Some("👍"));
    assert_eq!(reactions[0]["count"].as_i64(), Some(1));
    assert_eq!(reactions[0]["me"].as_bool(), Some(true));

    // Remove reaction.
    let resp = server
        .delete(&format!(
            "/channels/{channel_id}/posts/{post_id}/reactions/👍"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204, "{}", resp.text());

    // Reactions should now be empty.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let v: Value = resp.json();
    assert_eq!(v["reactions"].as_array().map(|a| a.len()), Some(0));
}

#[tokio::test]
async fn forum_reply_reaction_add_and_remove() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Post", "body": "body" }))
        .await;
    let v: Value = resp.json();
    let post_id = v["id"].as_str().unwrap().to_string();

    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "body": "A reply" }))
        .await;
    assert_eq!(resp.status_code(), 201);
    let reply: Value = resp.json();
    let reply_id = reply["id"].as_str().unwrap().to_string();
    assert_eq!(reply["reactions"].as_array().map(|a| a.len()), Some(0));

    // Add reaction to reply.
    let resp = server
        .post(&format!(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "emoji": "❤️" }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());

    // Fetch post detail — reply should have the reaction.
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let v: Value = resp.json();
    let replies = v["replies"].as_array().unwrap();
    let found = replies.iter().find(|r| r["id"].as_str() == Some(&reply_id));
    assert!(found.is_some(), "reply not found in post detail");
    let reactions = found.unwrap()["reactions"].as_array().unwrap();
    assert_eq!(reactions.len(), 1);
    assert_eq!(reactions[0]["emoji"].as_str(), Some("❤️"));
    assert_eq!(reactions[0]["count"].as_i64(), Some(1));

    // Remove reply reaction.
    let resp = server
        .delete(&format!(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions/❤️"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 204, "{}", resp.text());

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let v: Value = resp.json();
    let replies = v["replies"].as_array().unwrap();
    let found = replies
        .iter()
        .find(|r| r["id"].as_str() == Some(&reply_id))
        .unwrap();
    assert_eq!(found["reactions"].as_array().map(|a| a.len()), Some(0));
}

#[tokio::test]
async fn forum_post_reaction_invalid_emoji_rejected() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "T", "body": "b" }))
        .await;
    let v: Value = resp.json();
    let post_id = v["id"].as_str().unwrap().to_string();

    // Empty emoji.
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/reactions"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "emoji": "" }))
        .await;
    assert_eq!(resp.status_code(), 400, "{}", resp.text());

    // Too-long emoji (9 chars).
    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/reactions"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "emoji": "123456789" }))
        .await;
    assert_eq!(resp.status_code(), 400, "{}", resp.text());
}

// ── Attachments ───────────────────────────────────────────────────────────────

async fn upload_file(
    server: &wavvon_test_server::TestServer,
    token: &str,
    channel_id: &str,
    name: &str,
    bytes: Vec<u8>,
) -> String {
    let form = wavvon_test_server::multipart::MultipartForm::new().add_part(
        "file",
        wavvon_test_server::multipart::Part::bytes(bytes).file_name(name),
    );
    let resp = server
        .post(&format!("/channels/{channel_id}/upload"))
        .authorization_bearer(token)
        .multipart(form)
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());
    resp.json::<Value>()["id"].as_str().unwrap().to_string()
}

#[tokio::test]
async fn forum_post_with_attachments() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;
    let att = upload_file(
        &server,
        &token,
        &channel_id,
        "file.pdf",
        b"%PDF-1.4 x".to_vec(),
    )
    .await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "With files", "body": "see attachment", "attachment_ids": [att] }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());
    let v: Value = resp.json();
    let attachments = v["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0]["url"], format!("/uploads/{att}"));
    assert_eq!(attachments[0]["name"].as_str(), Some("file.pdf"));
    assert_eq!(attachments[0]["state"].as_str(), Some("ok"));

    // Round-trip via GET.
    let post_id = v["id"].as_str().unwrap().to_string();
    let resp = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    let v2: Value = resp.json();
    assert_eq!(v2["attachments"].as_array().map(|a| a.len()), Some(1));
}

/// #299: deleting a post takes its files down, and the tombstone lists none.
#[tokio::test]
async fn deleting_a_post_takes_its_attachments_down() {
    let server = common::setup().await;
    let token = common::authenticate(&server, &Identity::generate()).await;
    let channel_id = create_forum_channel(&server, &token).await;
    let att = upload_file(
        &server,
        &token,
        &channel_id,
        "abuse.pdf",
        b"%PDF-1.4 x".to_vec(),
    )
    .await;
    let post: Value = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "T", "body": "b", "attachment_ids": [att] }))
        .await
        .json();
    let post_id = post["id"].as_str().unwrap();
    let reply_att = upload_file(&server, &token, &channel_id, "reply.txt", b"hello".to_vec()).await;
    let reply: Value = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "body": "r", "attachment_ids": [reply_att] }))
        .await
        .json();
    let reply_id = reply["id"].as_str().unwrap();

    server
        .delete(&format!(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}"
        ))
        .add_header("Authorization", format!("Bearer {token}"))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    server
        .delete(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    for id in [&att, &reply_att] {
        let resp = server
            .get(&format!("/uploads/{id}"))
            .add_header("Authorization", format!("Bearer {token}"))
            .await;
        assert_eq!(resp.status_code(), 410, "{}", resp.text());
    }
    let tomb: Value = server
        .get(&format!("/channels/{channel_id}/posts/{post_id}"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await
        .json();
    assert_eq!(tomb["attachments"], json!([]));
    assert_eq!(tomb["replies"][0]["attachments"], json!([]));
}

#[tokio::test]
async fn forum_post_refuses_outside_urls() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({
            "title": "T",
            "body": "b",
            "attachments": [{ "url": "https://example.com/f.pdf", "name": "f.pdf", "mime": "application/pdf", "size": 1 }]
        }))
        .await;
    assert_eq!(resp.status_code(), 400, "{}", resp.text());
}

#[tokio::test]
async fn forum_reply_with_attachments() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "T", "body": "b" }))
        .await;
    let v: Value = resp.json();
    let post_id = v["id"].as_str().unwrap().to_string();
    let att = upload_file(&server, &token, &channel_id, "note.txt", b"hello".to_vec()).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "body": "reply with file", "attachment_ids": [att] }))
        .await;
    assert_eq!(resp.status_code(), 201, "{}", resp.text());
    let reply: Value = resp.json();
    let attachments = reply["attachments"].as_array().unwrap();
    assert_eq!(attachments.len(), 1);
    assert_eq!(attachments[0]["mime"].as_str(), Some("text/plain"));
    assert_eq!(attachments[0]["kind"].as_str(), Some("file"));
}

#[tokio::test]
async fn forum_get_post_not_found_returns_404() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .get(&format!("/channels/{channel_id}/posts/no-such-id"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;
    assert_eq!(resp.status_code(), 404);
}

// ── Federation read-through (forum.md section 9, phase 1) ───────────────────
//
// These need two real HTTP hubs talking to each other over the federation
// client, so `wavvon_test_server::TestServer` (in-process, no network) doesn't work
// here -- mirrors the `start_hub` harness in `alliance_flow.rs`.

use std::sync::Arc;

use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::federation::client::FederationClient;
use wavvon_hub::routes::alliance_models::AllianceResponse;
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;

async fn start_hub(name: &str) -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: name.to_string(),
        ..common::base_state(db)
    });

    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (url, state, guard)
}

async fn authenticate_user(hub_url: &str, identity: &Identity) -> String {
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

    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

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

/// Hub B owns a forum channel shared into an alliance with Hub A. Hub A
/// reads the post list and post detail (with replies) purely through the
/// alliance read-through proxy -- Hub A never stores a copy, it federates
/// the read to Hub B on every call.
#[tokio::test]
async fn alliance_forum_read_through_proxies_to_owning_hub() {
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    // Hub A creates the alliance.
    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Forum Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let invite: wavvon_hub::routes::alliance_models::AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub B: create a forum channel with a post and a reply, then share it.
    let channel: ChannelResponse = client
        .post(format!("{hub_b_url}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "patch-notes", "channel_type": "forum" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(channel.channel_type, "forum");

    let resp = client
        .post(format!("{hub_b_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let post: PostDetail = client
        .post(format!("{hub_b_url}/channels/{}/posts", channel.id))
        .bearer_auth(&token_b)
        .json(&json!({ "title": "v1.2 notes", "body": "Fixed the thing" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let _reply: Value = client
        .post(format!(
            "{hub_b_url}/channels/{}/posts/{}/replies",
            channel.id, post.summary.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "body": "nice, thanks" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hub A: list posts via the alliance proxy -- it owns no copy, this is
    // a live federated read every time.
    let resp = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/posts",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let list: Vec<PostSummary> = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/posts",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].id, post.summary.id);
    assert_eq!(list[0].title.as_deref(), Some("v1.2 notes"));

    // Hub A: get post detail (with the reply) via the proxy.
    let detail: PostDetail = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/posts/{}",
            alliance.id, channel.id, post.summary.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail.body.as_deref(), Some("Fixed the thing"));
    assert_eq!(detail.replies.len(), 1);
    assert_eq!(detail.replies[0].body.as_deref(), Some("nice, thanks"));
}

/// Reading posts for a channel that isn't shared with the alliance on any
/// member hub is rejected with 404, mirroring the message-proxy rejection.
#[tokio::test]
async fn alliance_forum_read_through_rejects_unshared_channel() {
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Solo Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // A forum channel that was never shared into the alliance.
    let channel: ChannelResponse = client
        .post(format!("{hub_a_url}/channels"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "private-forum", "channel_type": "forum" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/posts",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

// ── Federation proxied writes (forum.md section 9, phase 2) ─────────────────

/// Common two-hub setup shared by the proxied-write tests below: Hub B owns
/// an alliance-shared forum channel with one post; Hub A is a fellow member
/// with no local copy, everything routes through the write proxy.
struct ForumAllianceSetup {
    hub_a_url: String,
    hub_a_state: Arc<AppState>,
    _hub_a_guard: common::TestDbGuard,
    hub_b_url: String,
    _hub_b_state: Arc<AppState>,
    _hub_b_guard: common::TestDbGuard,
    token_a: String,
    token_b: String,
    alliance_id: String,
    channel_id: String,
    post_id: String,
    client: reqwest::Client,
}

/// `policy` names what the owning hub lets allies do in the forum, as the
/// grants of the alliance's base role: `none` (nothing written),
/// `replies_only` (what sharing gives by default) or `posts_and_replies`.
async fn setup_forum_alliance(policy: Option<&str>) -> ForumAllianceSetup {
    let (hub_a_url, hub_a_state, hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, hub_b_state, hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Forum Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let invite: wavvon_hub::routes::alliance_models::AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let channel: ChannelResponse = client
        .post(format!("{hub_b_url}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "allied-forum", "channel_type": "forum" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let grants = match policy {
        Some("none") => Some(json!({
            "allow": ["messages.read"],
            "deny": ["messages.send", "forum.posts.create"],
        })),
        Some("posts_and_replies") => Some(json!({
            "allow": ["messages.read", "messages.send", "forum.posts.create"],
            "deny": [],
        })),
        _ => None,
    };
    if let Some(grants) = grants {
        let resp = client
            .put(format!(
                "{hub_b_url}/channels/{}/permissions/alleati-{}",
                channel.id, alliance.id
            ))
            .bearer_auth(&token_b)
            .json(&grants)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    }

    let post: PostDetail = client
        .post(format!("{hub_b_url}/channels/{}/posts", channel.id))
        .bearer_auth(&token_b)
        .json(&json!({ "title": "seed post", "body": "seed body" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    ForumAllianceSetup {
        hub_a_url,
        hub_a_state,
        _hub_a_guard: hub_a_guard,
        hub_b_url,
        _hub_b_state: hub_b_state,
        _hub_b_guard: hub_b_guard,
        token_a,
        token_b,
        alliance_id: alliance.id,
        channel_id: channel.id,
        post_id: post.summary.id,
        client,
    }
}

/// Hub A's user replies to Hub B's post through the write proxy. The reply
/// lands on Hub B (the owning hub) with `author_hub` set to Hub A's own
/// public key, and surfaces that way both directly on Hub B and through
/// Hub A's phase-1 read-through.
#[tokio::test]
async fn alliance_forum_proxied_reply_carries_author_hub() {
    let s = setup_forum_alliance(None).await; // default policy: replies_only

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "greetings from hub A" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let reply: Value = resp.json().await.unwrap();
    assert_eq!(reply["body"].as_str(), Some("greetings from hub A"));
    let hub_a_pubkey = s.hub_a_state.hub_identity.public_key_hex();
    assert_eq!(reply["author_hub"].as_str(), Some(hub_a_pubkey.as_str()));

    // Directly on the owning hub: the reply is there with author_hub set.
    let detail: PostDetail = s
        .client
        .get(format!(
            "{}/channels/{}/posts/{}",
            s.hub_b_url, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail.replies.len(), 1);
    assert_eq!(
        detail.replies[0].author_hub.as_deref(),
        Some(hub_a_pubkey.as_str())
    );

    // Through Hub A's own phase-1 read-through proxy.
    let detail_via_proxy: PostDetail = s
        .client
        .get(format!(
            "{}/alliances/{}/channels/{}/posts/{}",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail_via_proxy.replies.len(), 1);
    assert_eq!(
        detail_via_proxy.replies[0].author_hub.as_deref(),
        Some(hub_a_pubkey.as_str())
    );
}

/// A member of the allied hub has no `users` row on the owning hub, and their
/// reactions must still land there (#570: it was a foreign-key 500). They can
/// also take a post reaction back and react to a reply (#565), and no other
/// hub can remove what they placed.
#[tokio::test]
async fn alliance_forum_visitor_reactions_round_trip_on_owning_hub() {
    let s = setup_forum_alliance(None).await;
    let proxy = format!(
        "{}/alliances/{}/channels/{}/posts/{}",
        s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
    );
    let detail = || async {
        s.client
            .get(format!(
                "{}/channels/{}/posts/{}",
                s.hub_b_url, s.channel_id, s.post_id
            ))
            .bearer_auth(&s.token_b)
            .send()
            .await
            .unwrap()
            .json::<Value>()
            .await
            .unwrap()
    };

    let reply: Value = s
        .client
        .post(format!("{proxy}/replies"))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "a reply to react to" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reply_id = reply["id"].as_str().unwrap().to_string();

    for url in [
        format!("{proxy}/reactions"),
        format!("{proxy}/replies/{reply_id}/reactions"),
    ] {
        let resp = s
            .client
            .post(url)
            .bearer_auth(&s.token_a)
            .json(&json!({ "emoji": "👍" }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    }
    let d = detail().await;
    assert_eq!(d["reactions"][0]["emoji"].as_str(), Some("👍"), "{d}");
    assert_eq!(d["reactions"][0]["count"].as_i64(), Some(1), "{d}");
    assert_eq!(
        d["replies"][0]["reactions"][0]["count"].as_i64(),
        Some(1),
        "{d}"
    );

    // Read back through the proxy, they are the visitor's own (#589): the
    // owning hub answers `me` for the member hub A names, not for hub A.
    let seen: Value = s
        .client
        .get(&proxy)
        .bearer_auth(&s.token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(seen["reactions"][0]["me"].as_bool(), Some(true), "{seen}");
    assert_eq!(
        seen["replies"][0]["reactions"][0]["me"].as_bool(),
        Some(true),
        "{seen}"
    );
    let listed: Value = s
        .client
        .get(format!(
            "{}/alliances/{}/channels/{}/posts",
            s.hub_a_url, s.alliance_id, s.channel_id
        ))
        .bearer_auth(&s.token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        listed[0]["reactions"][0]["me"].as_bool(),
        Some(true),
        "{listed}"
    );

    // A hub outside the alliance cannot take them back.
    let visitor = reply["author_pubkey"].as_str().unwrap().to_string();
    let stranger = FederationClient::new();
    let stranger_token = stranger
        .authenticate(&s.hub_b_url, &Identity::generate())
        .await
        .unwrap();
    let resp = stranger
        .forum_reaction(
            &s.hub_b_url,
            &stranger_token,
            &wavvon_hub::federation::client::Vouch {
                alliance_id: &s.alliance_id,
                roles: &[],
                member: &visitor,
            },
            &s.channel_id,
            &s.post_id,
            None,
            &visitor,
            "👍",
            false,
        )
        .await
        .unwrap();
    assert!(!resp.status().is_success(), "{}", resp.status());
    assert_eq!(detail().await["reactions"][0]["count"].as_i64(), Some(1));

    for url in [
        format!("{proxy}/reactions/👍"),
        format!("{proxy}/replies/{reply_id}/reactions/👍"),
    ] {
        let resp = s
            .client
            .delete(url)
            .bearer_auth(&s.token_a)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 204, "{}", resp.text().await.unwrap());
    }
    let d = detail().await;
    assert_eq!(d["reactions"].as_array().map(Vec::len), Some(0), "{d}");
    assert_eq!(
        d["replies"][0]["reactions"].as_array().map(Vec::len),
        Some(0),
        "{d}"
    );
}

/// An alliance that may not write rejects every federated write, including
/// replies.
#[tokio::test]
async fn alliance_forum_proxied_write_rejected_under_none_policy() {
    let s = setup_forum_alliance(Some("none")).await;

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "should be rejected" }))
        .send()
        .await
        .unwrap();
    // The owning hub's refusal reaches the requester as it was.
    assert_eq!(resp.status(), 403, "{}", resp.text().await.unwrap());
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("messages.send"),
        "expected a missing-permission refusal, got: {body}"
    );
}

/// What sharing grants by default accepts a federated reply but rejects a
/// federated post.
#[tokio::test]
async fn alliance_forum_replies_only_allows_replies_blocks_posts() {
    let s = setup_forum_alliance(Some("replies_only")).await;

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "reply ok" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts",
            s.hub_a_url, s.alliance_id, s.channel_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "title": "should fail", "body": "should fail" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "{}", resp.text().await.unwrap());
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("forum.posts.create"),
        "expected posts to be rejected without forum.posts.create, got: {body}"
    );
}

/// Granting `forum.posts.create` to the alliance accepts a federated post too.
#[tokio::test]
async fn alliance_forum_posts_and_replies_allows_posts() {
    let s = setup_forum_alliance(Some("posts_and_replies")).await;

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts",
            s.hub_a_url, s.alliance_id, s.channel_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "title": "allied post", "body": "allied body" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let detail: PostDetail = resp.json().await.unwrap();
    assert_eq!(detail.summary.title.as_deref(), Some("allied post"));
    let hub_a_pubkey = s.hub_a_state.hub_identity.public_key_hex();
    assert_eq!(
        detail.summary.author_hub.as_deref(),
        Some(hub_a_pubkey.as_str())
    );
}

/// The per-origin-hub rate limiter (30 writes/60s, forum.md §9
/// "Threat-model deltas") trips after enough proxied writes from the same
/// origin hub, independent of whether the target post exists -- the limiter
/// is checked before the post lookup so a flood can't dodge it with bogus IDs.
#[tokio::test]
async fn alliance_forum_proxied_write_rate_limited() {
    let s = setup_forum_alliance(Some("posts_and_replies")).await;
    // Two writers: the limiter under test is per origin hub, and one member
    // alone would meet their own per-user limit on hub A first.
    let second = authenticate_user(&s.hub_a_url, &Identity::generate()).await;
    let writers = [s.token_a.clone(), second];

    let mut last_status = 0u16;
    for i in 0..31 {
        let resp = s
            .client
            .post(format!(
                "{}/alliances/{}/channels/{}/posts/no-such-post/replies",
                s.hub_a_url, s.alliance_id, s.channel_id
            ))
            .bearer_auth(&writers[i % 2])
            .json(&json!({ "body": "flood" }))
            .send()
            .await
            .unwrap();
        last_status = resp.status().as_u16();
    }
    // The 31st call trips the limiter on the owning hub, and the requester
    // is told so.
    assert_eq!(last_status, 429);
}

// ── Federation origin-hub retraction (forum.md section 9, phase 3) ─────────

/// Hub A's user retracts their own reply on Hub B's post through the
/// retraction proxy. The reply is tombstoned on the owning hub and shows
/// as deleted both directly on Hub B and through Hub A's phase-1
/// read-through.
#[tokio::test]
async fn alliance_forum_retraction_removes_own_reply() {
    let s = setup_forum_alliance(Some("replies_only")).await;

    let reply: Value = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "retract me" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reply_id = reply["id"].as_str().unwrap().to_string();

    let resp = s
        .client
        .delete(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies/{}",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id, reply_id
        ))
        .bearer_auth(&s.token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204, "{}", resp.text().await.unwrap());

    // Directly on the owning hub: tombstoned.
    let detail: PostDetail = s
        .client
        .get(format!(
            "{}/channels/{}/posts/{}",
            s.hub_b_url, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = detail.replies.iter().find(|r| r.id == reply_id).unwrap();
    assert!(r.is_deleted);
    assert!(r.body.is_none());

    // Through Hub A's own phase-1 read-through proxy.
    let detail_via_proxy: PostDetail = s
        .client
        .get(format!(
            "{}/alliances/{}/channels/{}/posts/{}",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = detail_via_proxy
        .replies
        .iter()
        .find(|r| r.id == reply_id)
        .unwrap();
    assert!(r.is_deleted);
    assert!(r.body.is_none());
}

/// A different user on the SAME origin hub cannot retract someone else's
/// content -- the owning hub's `author_pubkey` check rejects it even though
/// `author_hub` matches (both users are on Hub A).
#[tokio::test]
async fn alliance_forum_retraction_rejects_different_user_same_hub() {
    let s = setup_forum_alliance(Some("replies_only")).await;

    let reply: Value = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "mine, not yours" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reply_id = reply["id"].as_str().unwrap().to_string();

    // A second local user on Hub A tries to retract the first user's reply.
    let other_user = Identity::generate();
    let other_token = authenticate_user(&s.hub_a_url, &other_user).await;

    let resp = s
        .client
        .delete(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies/{}",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id, reply_id
        ))
        .bearer_auth(&other_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403, "{}", resp.text().await.unwrap());
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("not_your_content") || body.contains("403"),
        "expected a not-your-content rejection, got: {body}"
    );

    // Untouched on the owning hub.
    let detail: PostDetail = s
        .client
        .get(format!(
            "{}/channels/{}/posts/{}",
            s.hub_b_url, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = detail.replies.iter().find(|r| r.id == reply_id).unwrap();
    assert!(!r.is_deleted);
}

/// A third hub -- one that never authored this content -- cannot retract it
/// even when it asserts the correct `author_pubkey`. Hits the owning hub's
/// federation endpoint directly (bypassing Hub A's proxy) with a distinct
/// hub identity to exercise the `author_hub` mismatch directly.
#[tokio::test]
async fn alliance_forum_retraction_rejects_wrong_origin_hub() {
    let s = setup_forum_alliance(Some("replies_only")).await;

    let reply: Value = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_a)
        .json(&json!({ "body": "authored by hub a's user" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let reply_id = reply["id"].as_str().unwrap().to_string();
    let author_pubkey = reply["author_pubkey"].as_str().unwrap().to_string();

    // A hub identity that never wrote this content, self-registered as a
    // peer of Hub B via the ordinary hub-authentication path.
    let third_hub_identity = Identity::generate();
    let third_hub_client = FederationClient::new();
    let third_hub_token = third_hub_client
        .authenticate(&s.hub_b_url, &third_hub_identity)
        .await
        .unwrap();

    let resp = s
        .client
        .delete(format!(
            "{}/federation/forum/channels/{}/posts/{}/replies/{}",
            s.hub_b_url, s.channel_id, s.post_id, reply_id
        ))
        .bearer_auth(&third_hub_token)
        .json(&json!({ "author_pubkey": author_pubkey }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
    assert!(resp
        .text()
        .await
        .unwrap()
        .contains("channel_not_shared_with_caller"));

    // Untouched on the owning hub.
    let detail: PostDetail = s
        .client
        .get(format!(
            "{}/channels/{}/posts/{}",
            s.hub_b_url, s.channel_id, s.post_id
        ))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let r = detail.replies.iter().find(|r| r.id == reply_id).unwrap();
    assert!(!r.is_deleted);
}

/// `created_at` has one-second resolution, so a busy thread has many replies
/// sharing a second. A cursor on `created_at` alone skipped every one that
/// shared the boundary row's second.
#[tokio::test]
async fn forum_reply_paging_returns_every_reply_once_within_one_second() {
    let server = common::setup().await;
    let token = common::authenticate(&server, &Identity::generate()).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Busy", "body": "Body" }))
        .await;
    let post_id = resp.json::<PostDetail>().summary.id;

    let mut created = Vec::new();
    for i in 0..7 {
        let resp = server
            .post(&format!("/channels/{channel_id}/posts/{post_id}/replies"))
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({ "body": format!("reply {i}") }))
            .await;
        created.push(resp.json::<Value>()["id"].as_str().unwrap().to_string());
    }
    sqlx::query("UPDATE post_replies SET created_at = 1700000000 WHERE post_id = $1")
        .bind(&post_id)
        .execute(&server.state().db)
        .await
        .unwrap();

    let mut seen = Vec::new();
    let mut after: Option<String> = None;
    loop {
        let url = match &after {
            Some(a) => format!("/channels/{channel_id}/posts/{post_id}?limit=2&after={a}"),
            None => format!("/channels/{channel_id}/posts/{post_id}?limit=2"),
        };
        let page: PostDetail = server
            .get(&url)
            .add_header("Authorization", format!("Bearer {token}"))
            .await
            .json();
        seen.extend(page.replies.iter().map(|r| r.id.clone()));
        match page.reply_cursor {
            Some(c) => after = Some(c),
            None => break,
        }
        assert!(seen.len() <= created.len(), "paging never ends: {seen:?}");
    }

    let mut expected = created.clone();
    expected.sort();
    let mut got = seen.clone();
    got.sort();
    assert_eq!(got, expected, "every reply exactly once");
}

/// A peer files reactions for its own members. One filed under a member of
/// the owning hub would read as theirs, with nothing to tell it apart.
#[tokio::test]
async fn a_peer_cannot_react_as_a_member_of_the_owning_hub() {
    let s = setup_forum_alliance(Some("posts_and_replies")).await;
    let me: Value = s
        .client
        .get(format!("{}/me", s.hub_b_url))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let local_member = me["public_key"].as_str().unwrap().to_string();

    let fed = wavvon_hub::federation::client::FederationClient::new();
    let token = fed
        .authenticate(&s.hub_b_url, &s.hub_a_state.hub_identity)
        .await
        .unwrap();
    let resp = fed
        .forum_reaction(
            &s.hub_b_url,
            &token,
            &wavvon_hub::federation::client::Vouch {
                alliance_id: &s.alliance_id,
                roles: &[],
                member: &local_member,
            },
            &s.channel_id,
            &s.post_id,
            None,
            &local_member,
            "👍",
            true,
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

/// The owning hub cannot see this hub's mutes, so a muted member writing
/// through the alliance proxy used to get through. The hop starts with the
/// same checks a local message has.
#[tokio::test]
async fn a_muted_member_cannot_write_through_the_alliance_proxy() {
    let s = setup_forum_alliance(None).await; // replies_only
    let member = Identity::generate();
    let member_token = authenticate_user(&s.hub_a_url, &member).await;
    let mute = s
        .client
        .post(format!("{}/moderation/mutes", s.hub_a_url))
        .bearer_auth(&s.token_a)
        .json(&json!({ "target_public_key": member.public_key_hex() }))
        .send()
        .await
        .unwrap();
    assert_eq!(mute.status(), 201, "{}", mute.text().await.unwrap());

    let resp = s
        .client
        .post(format!(
            "{}/alliances/{}/channels/{}/posts/{}/replies",
            s.hub_a_url, s.alliance_id, s.channel_id, s.post_id
        ))
        .bearer_auth(&member_token)
        .json(&json!({ "body": "should not land" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

/// The list pages by the previous page's last post id, and the key covers the
/// pin: a pinned post with the oldest activity sorts first and must still
/// appear exactly once across pages.
#[tokio::test]
async fn forum_list_pages_by_post_id_across_a_pin() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let mut ids = Vec::new();
    for title in ["one", "two", "three"] {
        let detail: PostDetail = server
            .post(&format!("/channels/{channel_id}/posts"))
            .add_header("Authorization", format!("Bearer {token}"))
            .json(&json!({ "title": title, "body": "body" }))
            .await
            .json();
        ids.push(detail.summary.id);
    }
    server
        .post(&format!("/channels/{channel_id}/posts/{}/pin", ids[0]))
        .add_header("Authorization", format!("Bearer {token}"))
        .await;

    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    // Bounded, so an ignored cursor fails the assertion below instead of
    // looping forever on the same page.
    for _ in 0..10 {
        let url = match &cursor {
            Some(c) => format!("/channels/{channel_id}/posts?limit=1&cursor={c}"),
            None => format!("/channels/{channel_id}/posts?limit=1"),
        };
        let page: Vec<PostSummary> = server
            .get(&url)
            .add_header("Authorization", format!("Bearer {token}"))
            .await
            .json();
        let Some(last) = page.last() else { break };
        cursor = Some(last.id.clone());
        seen.extend(page.into_iter().map(|p| p.id));
    }
    assert_eq!(seen.first(), Some(&ids[0]), "the pinned post comes first");
    let mut sorted = seen.clone();
    sorted.sort();
    sorted.dedup();
    assert_eq!(seen.len(), 3, "every post exactly once: {seen:?}");
    assert_eq!(sorted.len(), 3, "no post twice: {seen:?}");
}

/// A list or grid view shows the start of a post without opening it: one line
/// of collapsed whitespace, cut on a character boundary, marked as cut.
#[tokio::test]
async fn forum_list_carries_a_bounded_excerpt() {
    let server = common::setup().await;
    let identity = Identity::generate();
    let token = common::authenticate(&server, &identity).await;
    let channel_id = create_forum_channel(&server, &token).await;

    let body = format!(
        "Line one

  line two {}",
        "è".repeat(400)
    );
    server
        .post(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .json(&json!({ "title": "Long", "body": body }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    let list: Vec<PostSummary> = server
        .get(&format!("/channels/{channel_id}/posts"))
        .add_header("Authorization", format!("Bearer {token}"))
        .await
        .json();
    let excerpt = list[0].excerpt.as_deref().expect("excerpt");
    assert!(excerpt.starts_with("Line one line two èèè"));
    assert!(excerpt.ends_with('…'));
    assert_eq!(
        excerpt.chars().count(),
        wavvon_hub::routes::post_models::EXCERPT_CHARS + 1
    );
}

/// #305: an allied hub cannot file a post or reply under one of our members.
#[tokio::test]
async fn alliance_forum_refuses_a_local_member_as_federated_author() {
    let s = setup_forum_alliance(Some("posts_and_replies")).await;
    let me: Value = s
        .client
        .get(format!("{}/me", s.hub_b_url))
        .bearer_auth(&s.token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let local_author = me["public_key"].as_str().unwrap().to_string();

    let peer_token = FederationClient::new()
        .authenticate(&s.hub_b_url, &s.hub_a_state.hub_identity)
        .await
        .unwrap();
    let reply = s
        .client
        .post(format!(
            "{}/federation/forum/channels/{}/posts/{}/replies",
            s.hub_b_url, s.channel_id, s.post_id
        ))
        .bearer_auth(&peer_token)
        .json(&json!({ "author_pubkey": local_author, "body": "not really me" }))
        .send()
        .await
        .unwrap();
    assert_eq!(reply.status(), 403, "{}", reply.text().await.unwrap());

    let post = s
        .client
        .post(format!(
            "{}/federation/forum/channels/{}/posts",
            s.hub_b_url, s.channel_id
        ))
        .bearer_auth(&peer_token)
        .json(&json!({ "author_pubkey": local_author, "title": "t", "body": "b" }))
        .send()
        .await
        .unwrap();
    assert_eq!(post.status(), 403, "{}", post.text().await.unwrap());
}
