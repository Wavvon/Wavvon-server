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
