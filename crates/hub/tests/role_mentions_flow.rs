//! Role and `@everyone` mentions (decisions.md, "Notifications are kept by
//! the community hub"): a mentionable role notifies its holders, any role and
//! `@everyone` notify only from a sender holding `messages.mention_everyone`.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::routes::role_models::RoleResponse;
use wavvon_identity::Identity;

use crate::common;

struct Three {
    server: common::TestHarness,
    /// The hub's owner: holds every permission, `messages.mention_everyone`
    /// included.
    alice: String,
    /// A plain member.
    bob: String,
    /// A plain member who holds the role under test.
    carol: String,
    channel: String,
    role: String,
}

async fn three_members() -> Three {
    let server = common::setup().await;
    let alice = common::authenticate(&server, &Identity::generate()).await;
    let bob = common::authenticate(&server, &Identity::generate()).await;
    let carol_id = Identity::generate();
    let carol = common::authenticate(&server, &carol_id).await;
    for (token, name) in [(&alice, "Alice"), (&bob, "Bob"), (&carol, "Carol")] {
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
    let role: RoleResponse = server
        .post("/roles")
        .authorization_bearer(&alice)
        .json(&json!({ "name": "Tournament Staff", "permissions": [], "priority": 10 }))
        .await
        .json();
    assert!(
        !role.mentionable,
        "a new role is not mentionable by default"
    );
    server
        .put(&format!(
            "/users/{}/roles/{}",
            carol_id.public_key_hex(),
            role.id
        ))
        .authorization_bearer(&alice)
        .await
        .assert_status_ok();
    Three {
        server,
        alice,
        bob,
        carol,
        channel: channel.id,
        role: role.id,
    }
}

async fn send(t: &Three, token: &str, content: &str) {
    let resp = t
        .server
        .post(&format!("/channels/{}/messages", t.channel))
        .authorization_bearer(token)
        .json(&json!({ "content": content }))
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
}

async fn set_mentionable(t: &Three, token: &str, role: &str, on: bool) -> StatusCode {
    t.server
        .patch(&format!("/roles/{role}"))
        .authorization_bearer(token)
        .json(&json!({ "mentionable": on }))
        .await
        .status_code()
}

/// The fan-out runs after the response. To show that a message notified
/// nobody, each test sends a later message that does notify and waits for
/// that one: the earlier fan-out has had its turn by then.
async fn inbox(t: &Three, token: &str, want: usize) -> Vec<Value> {
    for _ in 0..50 {
        let list: Vec<Value> = t
            .server
            .get("/notifications")
            .authorization_bearer(token)
            .await
            .json();
        if list.len() >= want {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("expected {want} notifications");
}

/// Sorted: each message fans out in its own task, so the inbox order of two
/// messages sent back to back is not the order they were sent in.
fn excerpts(list: &[Value]) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = list
        .iter()
        .map(|n| {
            (
                n["kind"].as_str().unwrap_or_default().to_string(),
                n["excerpt"].as_str().unwrap_or_default().to_string(),
            )
        })
        .collect();
    out.sort();
    out
}

#[tokio::test]
async fn a_role_notifies_its_holders_only_once_it_is_mentionable() {
    let t = three_members().await;

    // Alice is named too, so her notification shows this message's fan-out
    // has run before the role changes under it.
    send(&t, &t.bob, "@Tournament Staff not yet, @alice").await;
    inbox(&t, &t.alice, 1).await;
    assert_eq!(
        set_mentionable(&t, &t.alice, &t.role, true).await,
        StatusCode::OK
    );
    let roles: Vec<RoleResponse> = t
        .server
        .get("/roles")
        .authorization_bearer(&t.bob)
        .await
        .json();
    assert!(roles.iter().any(|r| r.id == t.role && r.mentionable));

    send(&t, &t.bob, "@tournament staff, who runs saturday?").await;
    send(&t, &t.bob, "@Tournament Staffing is not a role").await;
    send(&t, &t.bob, "and @carol directly").await;

    let list = inbox(&t, &t.carol, 2).await;
    assert_eq!(
        excerpts(&list),
        vec![
            ("mention".into(), "and @carol directly".into()),
            (
                "role".into(),
                "@tournament staff, who runs saturday?".into()
            ),
        ],
    );
    let role_names: Vec<&Value> = list.iter().map(|n| &n["role_name"]).collect();
    assert!(role_names.contains(&&json!("Tournament Staff")), "{list:?}");
    assert!(role_names.contains(&&Value::Null), "{list:?}");
    // Bob holds no role and was named by nobody.
    let bob: Vec<Value> = t
        .server
        .get("/notifications")
        .authorization_bearer(&t.bob)
        .await
        .json();
    assert!(bob.is_empty(), "{bob:?}");
}

#[tokio::test]
async fn everyone_and_any_role_need_the_permission() {
    let t = three_members().await;

    // Bob lacks messages.mention_everyone: both stay plain text.
    send(&t, &t.bob, "@everyone from bob").await;
    send(&t, &t.bob, "@Tournament Staff from bob").await;
    // Alice holds it: the role need not be mentionable, and everyone is everyone.
    send(&t, &t.alice, "@Tournament Staff from alice").await;
    send(&t, &t.alice, "@everyone from alice").await;

    let carol = inbox(&t, &t.carol, 2).await;
    assert_eq!(
        excerpts(&carol),
        vec![
            ("everyone".into(), "@everyone from alice".into()),
            ("role".into(), "@Tournament Staff from alice".into()),
        ],
    );
    let bob = inbox(&t, &t.bob, 1).await;
    assert_eq!(
        excerpts(&bob),
        vec![("everyone".into(), "@everyone from alice".into())]
    );
    // The sender is never notified of her own message.
    let alice: Vec<Value> = t
        .server
        .get("/notifications")
        .authorization_bearer(&t.alice)
        .await
        .json();
    assert!(alice.is_empty(), "{alice:?}");
}

#[tokio::test]
async fn the_most_personal_reason_wins() {
    let t = three_members().await;
    set_mentionable(&t, &t.alice, &t.role, true).await;

    send(&t, &t.alice, "@everyone @Tournament Staff @carol all of it").await;

    let carol = inbox(&t, &t.carol, 1).await;
    assert_eq!(carol.len(), 1, "one row per member and message: {carol:?}");
    assert_eq!(carol[0]["kind"], "mention");
}

#[tokio::test]
async fn mentionable_is_set_only_by_a_role_manager_and_never_on_everyone() {
    let t = three_members().await;
    assert_eq!(
        set_mentionable(&t, &t.bob, &t.role, true).await,
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        set_mentionable(&t, &t.alice, "builtin-everyone", true).await,
        StatusCode::FORBIDDEN
    );
}
