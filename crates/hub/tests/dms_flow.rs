use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use sqlx::PgPool;
use tokio::sync::broadcast;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::dm_models::ConversationResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

use crate::common;

/// Same as common::setup() but also returns the PgPool so tests can poke the
/// database directly (e.g. to mark a dm_outbox row as bounced for a test
/// that exercises the delivery_failed reporting path).
async fn setup_with_pool() -> (common::TestHarness, PgPool) {
    let (db, guard) = self::common::create_test_db().await;
    let pool_handle = db.clone();

    let state = Arc::new(common::base_state(db));
    let app = server::create_router(state);
    (
        common::TestHarness::new(TestServer::new(app), guard),
        pool_handle,
    )
}

#[tokio::test]
async fn create_dm_conversation() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();
    assert_eq!(conv.conv_type, "dm");
    assert_eq!(conv.members.len(), 2);

    // The id is derived from the pair, so the other member, or another of
    // their home hubs, arrives at the same conversation (#695).
    let bob_token = common::authenticate(&server, &bob).await;
    let from_bob: ConversationResponse = server
        .post("/conversations")
        .authorization_bearer(&bob_token)
        .json(&json!({ "members": [alice.public_key_hex()] }))
        .await
        .json();
    assert_eq!(from_bob.id, conv.id);
    assert_eq!(
        uuid::Uuid::parse_str(&conv.id).unwrap().get_version_num(),
        5
    );
}

#[tokio::test]
async fn dm_conversation_dedup() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    // First DM creation
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    let conv1: ConversationResponse = resp.json();

    // Second creation between same two users — should reuse
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    let conv2: ConversationResponse = resp.json();

    assert_eq!(
        conv1.id, conv2.id,
        "DM should be deduped between same users"
    );
}

/// Direct messages are 1:1 only: a conversation with two other people is
/// refused, not created as a group.
#[tokio::test]
async fn a_conversation_with_two_others_is_refused() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    let charlie = Identity::generate();
    common::authenticate(&server, &bob).await;
    common::authenticate(&server, &charlie).await;

    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex(), charlie.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn list_my_conversations() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;

    let resp = server
        .get("/conversations")
        .authorization_bearer(&alice_token)
        .await;
    resp.assert_status_ok();
    let conversations: Vec<ConversationResponse> = resp.json();
    assert_eq!(conversations.len(), 1);
}

#[tokio::test]
async fn get_single_conversation_as_member() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    let created: ConversationResponse = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await
        .json();

    let resp = server
        .get(&format!("/conversations/{}", created.id))
        .authorization_bearer(&alice_token)
        .await;
    resp.assert_status_ok();
    let conv: ConversationResponse = resp.json();
    assert_eq!(conv.id, created.id);
    assert_eq!(conv.members.len(), 2);
    assert!(conv.members.contains(&alice.public_key_hex()));
}

#[tokio::test]
async fn get_single_conversation_hidden_from_non_member() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;
    let mallory = Identity::generate();
    let mallory_token = common::authenticate(&server, &mallory).await;

    let created: ConversationResponse = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await
        .json();

    // Non-member gets the same 404 as a nonexistent id (no existence leak).
    let resp = server
        .get(&format!("/conversations/{}", created.id))
        .authorization_bearer(&mallory_token)
        .await;
    resp.assert_status(axum::http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn cannot_send_to_conversation_youre_not_in() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    let bob_token = common::authenticate(&server, &bob).await;
    let charlie = Identity::generate();
    let charlie_token = common::authenticate(&server, &charlie).await;

    // Alice + Bob create a DM
    common::home_here(
        &server.state().db,
        "http://here.test",
        &[&alice.public_key_hex(), &bob.public_key_hex()],
    )
    .await;
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    let conv: ConversationResponse = resp.json();

    // Alice can send
    server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "content": "hi bob" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Bob can send
    server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&bob_token)
        .json(&json!({ "content": "hi alice" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Charlie cannot
    server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&charlie_token)
        .json(&json!({ "content": "intruder!" }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn cannot_create_empty_conversation() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;

    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

// --- Cross-hub federated DM tests ---

pub(crate) async fn authenticate_http(hub_url: &str, identity: &Identity) -> String {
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

/// Deliver whatever the sending hub still has queued, now.
///
/// `send_dm` writes the outbox row, then fires the first attempt in a spawned
/// task; when that attempt fails it pushes the row ten seconds out for a retry
/// worker no test harness starts. So a test that only polls the recipient is
/// waiting on one invisible attempt, and a runner loaded enough to lose it
/// fails the test with a 403 the code had nothing to do with. Clearing the
/// backoff and running a pass by hand makes the delivery the test's to drive.
async fn flush_dm_outbox(state: &AppState) {
    sqlx::query("UPDATE dm_outbox SET next_attempt_at = 0, attempts = 0, bounced_at = NULL")
        .execute(&state.db)
        .await
        .expect("reset the outbox backoff");
    wavvon_hub::dm_worker::tick(state)
        .await
        .expect("drive one outbox pass");
}

/// Poll the recipient hub until the federated DM lands, driving `sender`'s
/// outbox between attempts rather than waiting on the spawned delivery alone.
/// Before delivery the recipient hub may even 403, because it doesn't know the
/// conversation yet. Panics with the last status/body if nothing arrives
/// within 15s.
async fn wait_for_federated_dms(
    client: &reqwest::Client,
    sender: &AppState,
    hub_url: &str,
    token: &str,
    conversation_id: &str,
    expected_len: usize,
) -> serde_json::Value {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    loop {
        let resp = client
            .get(format!(
                "{hub_url}/conversations/{conversation_id}/messages"
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        if status.is_success() {
            if let Ok(messages) = serde_json::from_str::<serde_json::Value>(&body) {
                if messages.as_array().is_some_and(|a| a.len() >= expected_len) {
                    return messages;
                }
            }
        }
        if std::time::Instant::now() >= deadline {
            panic!("federated DM never arrived on {hub_url}: last response: {status} {body}");
        }
        flush_dm_outbox(sender).await;
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

/// A real hub on a real port, with its `AppState` so a test can drive the
/// outbox worker instead of waiting on the spawned delivery.
async fn start_real_hub(name: &str) -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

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

#[tokio::test]
async fn dm_delivered_across_hubs() {
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    let bob_token = authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    // Alice creates a conversation on Hub A that includes Bob, routing to Hub B.
    let mut member_hubs = HashMap::new();
    member_hubs.insert(bob.public_key_hex(), hub_b.clone());
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": member_hubs,
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body_text = resp.text().await.unwrap_or_default();
    assert!(
        status.is_success(),
        "Create conversation failed: {status} {body_text}",
    );
    let conv: ConversationResponse = serde_json::from_str(&body_text).unwrap();

    // Alice sends a DM. Hub A persists it locally and federates to Hub B.
    let content = "hi bob, from across hubs";
    let sig = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, content, &conv.members);
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Bob reads the thread from Hub B — message should have been federated there.
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().expect("expected an array");
    assert_eq!(arr.len(), 1, "Bob should see the federated DM");
    assert_eq!(arr[0]["content"], content);
    assert_eq!(arr[0]["sender"], alice.public_key_hex());
}

async fn member_hub(
    state: &wavvon_hub::state::AppState,
    conversation_id: &str,
    key: &str,
) -> Option<String> {
    sqlx::query_scalar(
        "SELECT hub_url FROM conversation_members WHERE conversation_id = $1 AND public_key = $2",
    )
    .bind(conversation_id)
    .bind(key)
    .fetch_one(&state.db)
    .await
    .unwrap()
}

/// Wavvon-server#738: Alice meets Bob on hub B, but Bob's home hub is C. Her hub
/// has never seen him, and asks B, where he published his list.
#[tokio::test]
async fn a_first_dm_goes_to_the_home_hub_published_where_they_met() {
    let (hub_a, hub_a_state, _a_guard) = start_real_hub("hub-a").await;
    let (hub_b, hub_b_state, _b_guard) = start_real_hub("hub-b").await;
    let (hub_c, hub_c_state, _c_guard) = start_real_hub("hub-c").await;
    *hub_a_state.canonical_url.write().await = Some(hub_a.clone());
    let client = reqwest::Client::new();

    use crate::device_keys_flow::{http_device_token, join_and_designate, Owner};
    let alice = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    let bob = Owner::new();
    for hub in [&hub_b, &hub_c] {
        join_and_designate(hub, &bob, std::slice::from_ref(&hub_c)).await;
    }

    let conv: ConversationResponse = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({ "members": [bob.id], "member_hubs": { bob.id.clone(): hub_b } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let body = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, "hi", &conv.members);
    let sent = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&body)
        .send()
        .await
        .unwrap();
    assert_eq!(sent.status(), reqwest::StatusCode::CREATED);

    let bob_token = http_device_token(
        &hub_c,
        &bob.master_device,
        &bob.master_cert(),
        &bob.records(),
    )
    .await;
    let got = wait_for_federated_dms(&client, &hub_a_state, &hub_c, &bob_token, &conv.id, 1).await;
    assert_eq!(got[0]["content"], "hi");
    // Bob's hub knows where to answer, and B never saw the message.
    assert_eq!(
        member_hub(&hub_c_state, &conv.id, &alice.public_key_hex()).await,
        Some(hub_a.clone())
    );
    let on_b: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages")
        .fetch_one(&hub_b_state.db)
        .await
        .unwrap();
    assert_eq!(on_b, 0);
}

/// Wavvon-server#738: with no address for someone who is not here, the sender is
/// told; opening the conversation again with the address repairs it.
#[tokio::test]
async fn a_dm_with_nowhere_to_go_is_refused_until_an_address_is_given() {
    let (hub_a, hub_a_state, _a_guard) = start_real_hub("hub-a").await;
    let (hub_b, hub_b_state, _b_guard) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();
    let (alice, bob) = (Identity::generate(), Identity::generate());
    let alice_token = authenticate_http(&hub_a, &alice).await;
    let bob_token = authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    let open = |member_hubs: serde_json::Value| {
        client
            .post(format!("{hub_a}/conversations"))
            .bearer_auth(&alice_token)
            .json(&json!({ "members": [bob.public_key_hex()], "member_hubs": member_hubs }))
            .send()
    };
    let conv: ConversationResponse = open(json!({})).await.unwrap().json().await.unwrap();
    let send = |content: &'static str| {
        let body =
            common::signed_dm_body(&alice, &conv.id, &conv.conv_type, content, &conv.members);
        client
            .post(format!("{hub_a}/conversations/{}/messages", conv.id))
            .bearer_auth(&alice_token)
            .json(&body)
            .send()
    };
    assert_eq!(
        send("lost").await.unwrap().status(),
        reqwest::StatusCode::UNPROCESSABLE_ENTITY
    );
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages")
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    assert_eq!(stored, 0);

    let again = open(json!({ bob.public_key_hex(): hub_b.clone() }))
        .await
        .unwrap();
    assert_eq!(again.status(), reqwest::StatusCode::OK);
    assert_eq!(
        send("found you").await.unwrap().status(),
        reqwest::StatusCode::CREATED
    );
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    assert_eq!(messages[0]["content"], "found you");
}

/// Wavvon-server#736: the first DM from another hub reaches a recipient who is
/// already connected, with the sender's name, and the name never becomes a
/// profile on the recipient's hub.
#[tokio::test]
async fn first_dm_from_another_hub_is_announced_with_the_sender_name() {
    use futures_util::StreamExt;

    let (hub_a, hub_a_state, _a_guard) = start_real_hub("hub-a").await;
    let (hub_b, hub_b_state, _b_guard) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();
    let (alice, bob) = (Identity::generate(), Identity::generate());
    let alice_token = authenticate_http(&hub_a, &alice).await;
    let bob_token = authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;
    sqlx::query("UPDATE users SET display_name = 'Alice' WHERE public_key = $1")
        .bind(alice.public_key_hex())
        .execute(&hub_a_state.db)
        .await
        .unwrap();

    let ws_url = format!("{}/ws?token={bob_token}", hub_b.replace("http://", "ws://"));
    let (mut bob_ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    // The connection reads its conversations before its first frame.
    let _ = tokio::time::timeout(std::time::Duration::from_millis(300), bob_ws.next()).await;

    let conv: ConversationResponse = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": { bob.public_key_hex(): hub_b.clone() },
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let body = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, "hi", &conv.members);
    client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;

    let mut seen: Vec<serde_json::Value> = Vec::new();
    while !seen.iter().any(|f| f["type"] == "dm") {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(15), bob_ws.next())
            .await
            .unwrap_or_else(|_| panic!("no dm frame, only {seen:?}"))
            .unwrap()
            .unwrap();
        if let Ok(text) = msg.into_text() {
            if let Ok(frame) = serde_json::from_str(&text) {
                seen.push(frame);
            }
        }
    }
    let announced = seen.iter().position(|f| f["type"] == "dm_member_changed");
    let dm = seen.iter().position(|f| f["type"] == "dm").unwrap();
    assert!(announced.is_some_and(|a| a < dm), "{seen:?}");
    assert_eq!(seen[dm]["sender_name"], "Alice");

    let get = |path: String| {
        client
            .get(format!("{hub_b}{path}"))
            .bearer_auth(&bob_token)
            .send()
    };
    let list: Vec<ConversationResponse> = get("/conversations".into())
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        list[0].member_names.get(&alice.public_key_hex()),
        Some(&"Alice".to_string())
    );
    let messages: serde_json::Value = get(format!("/conversations/{}/messages", conv.id))
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(messages[0]["sender_name"], "Alice");
    let profile: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
            .bind(alice.public_key_hex())
            .fetch_one(&hub_b_state.db)
            .await
            .unwrap();
    assert_eq!(profile, None);
}

#[tokio::test]
async fn dm_retries_when_recipient_hub_comes_online() {
    use wavvon_hub::dm_worker;

    // Hub A is up from the start.
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;

    // Pick an address that definitely is not serving anything yet.
    let dead_port = {
        let tmp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let p = tmp.local_addr().unwrap().port();
        drop(tmp);
        p
    };
    let hub_b_url_planned = format!("http://127.0.0.1:{dead_port}");

    // Alice creates a conversation pointing at Hub B's (currently dead) URL.
    let mut member_hubs = HashMap::new();
    member_hubs.insert(bob.public_key_hex(), hub_b_url_planned.clone());
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": member_hubs,
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let conv: ConversationResponse = resp.json().await.unwrap();

    // Send while Hub B is down. POST still succeeds (Hub A accepts and queues).
    let retry_content = "hi from retry land";
    let retry_sig = common::signed_dm_body(
        &alice,
        &conv.id,
        &conv.conv_type,
        retry_content,
        &conv.members,
    );
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&retry_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Confirm the message is parked in the outbox.
    let queued: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_outbox")
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    assert_eq!(
        queued, 1,
        "message should be queued while recipient is offline"
    );

    // Bring Hub B up on the previously-chosen port.
    let (hub_b_db, _hub_b_guard) = self::common::create_test_db().await;
    let (chat_tx_b, _) = broadcast::channel(256);
    let (voice_event_tx_b, _) = broadcast::channel(16);
    let hub_b_state = Arc::new(AppState {
        hub_name: "hub-b".to_string(),
        chat_tx: chat_tx_b,
        voice_event_tx: voice_event_tx_b,
        ..common::base_state(hub_b_db)
    });
    common::home_here(
        &hub_b_state.db,
        &hub_b_url_planned,
        &[&bob.public_key_hex()],
    )
    .await;
    let app_b = server::create_router(hub_b_state.clone());
    let listener_b = tokio::net::TcpListener::bind(format!("127.0.0.1:{dead_port}"))
        .await
        .expect("Hub B should be able to claim the chosen port");
    tokio::spawn(async move {
        axum::serve(
            listener_b,
            app_b.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Force next_attempt_at to now so the worker picks the row up immediately.
    sqlx::query("UPDATE dm_outbox SET next_attempt_at = 0")
        .execute(&hub_a_state.db)
        .await
        .unwrap();

    // Run one worker pass.
    dm_worker::tick(&hub_a_state).await.unwrap();

    // Outbox should be empty now.
    let queued_after: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_outbox")
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    let last_error: Option<String> = sqlx::query_scalar("SELECT last_error FROM dm_outbox LIMIT 1")
        .fetch_optional(&hub_a_state.db)
        .await
        .unwrap()
        .flatten();
    assert_eq!(
        queued_after, 0,
        "worker should have delivered and cleared the outbox (last_error: {last_error:?})"
    );

    // Hub B should have stored the message.
    let bob_token = authenticate_http(&format!("http://127.0.0.1:{dead_port}"), &bob).await;
    let resp = client
        .get(format!(
            "http://127.0.0.1:{dead_port}/conversations/{}/messages",
            conv.id
        ))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap();
    let messages: serde_json::Value = resp.json().await.unwrap();
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["content"], retry_content);
}

#[tokio::test]
async fn list_dm_messages_marks_bounced_as_delivery_failed() {
    let (server, pool) = setup_with_pool().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();

    // Alice creates a DM to Bob with a remote hub URL — Bob isn't on this
    // hub, so the conversation needs hub_url for him.
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": { bob.public_key_hex(): "http://unreachable.example" },
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();

    // Send a message. The send_dm path will try to deliver synchronously,
    // fail (unreachable URL), and leave the row in the outbox at attempts=1.
    server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "content": "this won't make it" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Pretend the worker exhausted retries — mark the outbox row bounced.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query("UPDATE dm_outbox SET bounced_at = $1 WHERE recipient_hub_url = $2")
        .bind(now)
        .bind("http://unreachable.example")
        .execute(&pool)
        .await
        .unwrap();

    // List the conversation — the message should be marked delivery_failed=true.
    let resp = server
        .get(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .await;
    resp.assert_status_ok();
    let messages = resp.json::<serde_json::Value>();
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(
        arr[0]["delivery_failed"], true,
        "bounced outbox row should surface as delivery_failed on the message"
    );
}

#[tokio::test]
async fn list_dm_messages_returns_delivery_failed_false_for_local_conversation() {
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
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    let conv: ConversationResponse = resp.json();

    server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "content": "hi" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    let resp = server
        .get(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .await;
    let messages = resp.json::<serde_json::Value>();
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["delivery_failed"], false);
}

// ---------------------------------------------------------------------------
// Phase 5: home-hub designation routing
// ---------------------------------------------------------------------------

/// When a recipient has a home_hub_designations row, send_dm should route via
/// each URL in hubs_json instead of conversation_members.hub_url.
#[tokio::test]
async fn send_dm_uses_home_hub_designation_when_present() {
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a-desig").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-b-desig").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let bob_master = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    // Alice creates a conversation on Hub A. She supplies an unreachable
    // placeholder as Bob's hub_url — the designation should override it.
    let placeholder_url = "http://placeholder.invalid";
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": { bob.public_key_hex(): placeholder_url },
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let conv: ConversationResponse = resp.json().await.unwrap();

    // Give Bob a identity_id in Hub A's users table.
    let bob_master_hex = bob_master.public_key_hex();
    sqlx::query("UPDATE users SET identity_id = $1 WHERE public_key = $2")
        .bind(&bob_master_hex)
        .bind(bob.public_key_hex())
        .execute(&hub_a_state.db)
        .await
        .unwrap();

    // Insert a designation row pointing at the real Hub B.
    let hubs_json = serde_json::to_string(&vec![hub_b.clone()]).unwrap();
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO home_hub_designations
         (identity_id, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES ($1, $2, $3, 1, 'test', $4)",
    )
    .bind(&bob_master_hex)
    .bind(&hubs_json)
    .bind(now_ts)
    .bind(now_ts)
    .execute(&hub_a_state.db)
    .await
    .unwrap();

    // Alice sends a DM. Hub A should route via the designation to Hub B,
    // ignoring the placeholder hub_url.
    let desig_content = "routed via designation";
    let desig_sig = common::signed_dm_body(
        &alice,
        &conv.id,
        &conv.conv_type,
        desig_content,
        &conv.members,
    );
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&desig_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Bob reads from Hub B — message should have arrived via the designation.
    let bob_token = authenticate_http(&hub_b, &bob).await;
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().unwrap();
    assert_eq!(
        arr.len(),
        1,
        "message should have been routed to Hub B via designation"
    );
    assert_eq!(arr[0]["content"], desig_content);
}

/// The roster→master link can come from a registered cert alone, with no auth
/// that ever carried it — a device registers its self-cert on connect, and
/// `users.identity_id` is only written when a *later* auth presents it. The
/// fan-out used to read `users` only while the mirror path already fell back to
/// `subkey_certs`, so these members were mirrored to and never fanned out to.
/// Nothing surfaced: the DM was stored locally and the sender saw success.
#[tokio::test]
async fn send_dm_uses_designation_when_master_is_known_only_from_a_cert() {
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a-certlink").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-b-certlink").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let bob_master = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    let placeholder_url = "http://placeholder.invalid";
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": { bob.public_key_hex(): placeholder_url },
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let conv: ConversationResponse = resp.json().await.unwrap();

    let bob_master_hex = bob_master.public_key_hex();
    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;

    // Deliberately NOT setting users.identity_id: the cert row is the only
    // place this hub can learn the link from.
    sqlx::query(
        "INSERT INTO subkey_certs
         (identity_id, subkey_pubkey, device_label, issued_at, not_after,
          fallback_hubs_json, signature, registered_at)
         VALUES ($1, $2, 'This device', $3, NULL, '[]', 'test', $3)",
    )
    .bind(&bob_master_hex)
    .bind(bob.public_key_hex())
    .bind(now_ts)
    .execute(&hub_a_state.db)
    .await
    .unwrap();

    let hubs_json = serde_json::to_string(&vec![hub_b.clone()]).unwrap();
    sqlx::query(
        "INSERT INTO home_hub_designations
         (identity_id, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES ($1, $2, $3, 1, 'test', $4)",
    )
    .bind(&bob_master_hex)
    .bind(&hubs_json)
    .bind(now_ts)
    .bind(now_ts)
    .execute(&hub_a_state.db)
    .await
    .unwrap();

    let content = "routed via a cert-only link";
    let sig = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, content, &conv.members);
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    let bob_token = authenticate_http(&hub_b, &bob).await;
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().unwrap();
    assert_eq!(
        arr.len(),
        1,
        "a master known only from subkey_certs must still resolve the designation"
    );
    assert_eq!(arr[0]["content"], content);
}

/// A list that cannot be verified settles nothing: the message goes to the hub
/// where they met, which knows their home hubs.
#[tokio::test]
async fn a_dm_goes_to_the_hub_where_they_met_when_their_list_does_not_verify() {
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a-fallback").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-b-fallback").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({
            "members": [bob.public_key_hex()],
            "member_hubs": { bob.public_key_hex(): hub_b.clone() },
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let conv: ConversationResponse = resp.json().await.unwrap();

    let fallback_content = "fallback delivery";
    let fallback_sig = common::signed_dm_body(
        &alice,
        &conv.id,
        &conv.conv_type,
        fallback_content,
        &conv.members,
    );
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&fallback_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    let bob_token = authenticate_http(&hub_b, &bob).await;
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().unwrap();
    assert_eq!(
        arr.len(),
        1,
        "message should have been delivered via fallback hub_url"
    );
    assert_eq!(arr[0]["content"], fallback_content);
}

// ---------------------------------------------------------------------------
// Group E2E: sender-key distribution and encrypted group messages
// ---------------------------------------------------------------------------

/// Helper: build a deterministic (fake) group envelope signed by the given identity.
#[tokio::test]
async fn federated_dm_rejects_normal_user() {
    let (hub, _state, _guard) = start_real_hub("hub-h4-reject").await;
    let client = reqwest::Client::new();

    // Register a normal user on this hub.
    let alice = Identity::generate();
    let alice_token = authenticate_http(&hub, &alice).await;

    // Craft a spoofed federated-DM payload claiming to be from an arbitrary sender.
    let spoofed_sender = Identity::generate();
    let payload = serde_json::json!({
        "message_id": "aaaabbbbccccdddd0000111122223333",
        "conversation_id": "cccc0000111122223333444455556666",
        "conv_type": "dm",
        "sender": spoofed_sender.public_key_hex(),
        "members": [alice.public_key_hex(), spoofed_sender.public_key_hex()],
        "content": "injected plaintext",
        "attachments": [],
        "signature": null,
        "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
    });

    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&alice_token)
        .json(&payload)
        .send()
        .await
        .unwrap();

    // Must be rejected — 403 Forbidden because alice is not a peer hub.
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::FORBIDDEN,
        "normal user must not be able to post to /federation/dm"
    );
}

/// The critical bypass test: an attacker who calls /auth/verify with is_hub=true
/// lands in the `peers` table and passes the PeerHub extractor.  They must still
/// be rejected when they post a DM with sender=<victim> and a missing or
/// invalid signature, because only the victim can sign with the victim's key.
#[tokio::test]
async fn federated_dm_rejects_is_hub_attacker_with_spoofed_sender() {
    let (hub, state, _guard) = start_real_hub("hub-h4-bypass").await;
    let client = reqwest::Client::new();

    // Attacker generates their own keypair and authenticates with is_hub=true
    // to self-register in the peers table.
    let attacker = Identity::generate();
    let attacker_token = {
        let challenge: ChallengeResponse = client
            .post(format!("{hub}/auth/challenge"))
            .json(&serde_json::json!({ "public_key": attacker.public_key_hex() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
        let signature = attacker
            .sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());
        let verify: VerifyResponse = client
            .post(format!("{hub}/auth/verify"))
            .json(&serde_json::json!({
                "public_key": attacker.public_key_hex(),
                "challenge": challenge.challenge,
                "signature": hex::encode(signature.to_bytes()),
                "is_hub": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        verify.token
    };

    let victim = Identity::generate();
    let conv_id = "cccc0000111122223333444455556666";

    // --- Case 1: missing signature ---
    let payload_no_sig = serde_json::json!({
        "message_id": "aaaabbbbccccdddd0000111122223333",
        "conversation_id": conv_id,
        "conv_type": "dm",
        "sender": victim.public_key_hex(),
        "members": [attacker.public_key_hex(), victim.public_key_hex()],
        "content": "injected without signature",
        "attachments": [],
        "signature": null,
        "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
    });

    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&attacker_token)
        .json(&payload_no_sig)
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "federated DM without sender signature must be rejected even when caller passed PeerHub"
    );

    // --- Case 2: attacker signs with their OWN key but claims sender=victim ---
    let payload_wrong_sig = common::signed_fed_dm(
        |b| attacker.sign(b).to_bytes(),
        serde_json::json!({
            "message_id": "bbbbbbbbccccdddd0000111122223334",
            "conversation_id": conv_id,
            "conv_type": "dm",
            "sender": victim.public_key_hex(),
            "members": [attacker.public_key_hex(), victim.public_key_hex()],
            "content": "injected with wrong key",
            "attachments": [],
            "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
        }),
    );

    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&attacker_token)
        .json(&payload_wrong_sig)
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::UNAUTHORIZED,
        "federated DM signed by wrong key must be rejected"
    );

    // Neither refusal left a conversation behind (#702).
    let rows: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM conversations WHERE id = $1)
              + (SELECT COUNT(*) FROM conversation_members WHERE conversation_id = $1)",
    )
    .bind(conv_id)
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!(rows, 0, "a refused federated DM stores nothing");

    // --- Case 3: properly signed, but the id is not a UUID ---
    // It would reach dm_outbox through the mirror queue, where the worker
    // logs a prefix of it; a short one used to panic the worker for good.
    let content = "short id";
    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&attacker_token)
        .json(&common::signed_fed_dm(
            |b| attacker.sign(b).to_bytes(),
            serde_json::json!({
                "message_id": "x",
                "conversation_id": conv_id,
                "conv_type": "dm",
                "sender": attacker.public_key_hex(),
                "members": [attacker.public_key_hex(), victim.public_key_hex()],
                "content": content,
                "attachments": [],
                "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
            }),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        reqwest::StatusCode::BAD_REQUEST,
        "a federated DM id that is not a UUID must be rejected"
    );
}

/// Correctly-signed plaintext DM posted directly to /federation/dm must be
/// accepted when the caller is a registered peer.  This verifies the happy
/// path of the signature check.
#[tokio::test]
async fn federated_dm_accepts_correctly_signed_plaintext() {
    let (hub, state, _guard) = start_real_hub("hub-h4-signed").await;
    let client = reqwest::Client::new();

    // Register the "sending hub" via is_hub=true.
    let hub_identity = Identity::generate();
    let hub_token = {
        let challenge: ChallengeResponse = client
            .post(format!("{hub}/auth/challenge"))
            .json(&serde_json::json!({ "public_key": hub_identity.public_key_hex() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
        let signature = hub_identity
            .sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());
        let verify: VerifyResponse = client
            .post(format!("{hub}/auth/verify"))
            .json(&serde_json::json!({
                "public_key": hub_identity.public_key_hex(),
                "challenge": challenge.challenge,
                "signature": hex::encode(signature.to_bytes()),
                "is_hub": true,
            }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        verify.token
    };

    // The actual sender is a real user with a real keypair.
    let sender = Identity::generate();
    let conv_id = "dddd0000111122223333444455556666";
    let content = "legitimate message from real sender";

    common::home_here(&state.db, &hub, &[&hub_identity.public_key_hex()]).await;
    let payload = common::signed_fed_dm(
        |b| sender.sign(b).to_bytes(),
        serde_json::json!({
            "message_id": "ccccccccddddeeee0000111122223335",
            "conversation_id": conv_id,
            "conv_type": "dm",
            "sender": sender.public_key_hex(),
            "members": [sender.public_key_hex(), hub_identity.public_key_hex()],
            "content": content,
            "attachments": [],
            "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
        }),
    );

    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&hub_token)
        .json(&payload)
        .send()
        .await
        .unwrap();

    assert_eq!(
        resp.status(),
        reqwest::StatusCode::OK,
        "correctly-signed federated DM must be accepted"
    );

    // v2 binds the id, the time and the members (Wavvon-server#311).
    let post = |body: serde_json::Value| {
        let (client, hub, token) = (client.clone(), hub.clone(), hub_token.clone());
        async move {
            client
                .post(format!("{hub}/federation/dm"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    // A replay is a no-op: the signed id is already here.
    assert_eq!(post(payload.clone()).await, reqwest::StatusCode::OK);
    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages WHERE id = $1")
        .bind(payload["message_id"].as_str().unwrap())
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(stored, 1);
    // A copy that arrives late is announced with the message's own id and time.
    let mut late = payload.clone();
    let sent_at = wavvon_hub::auth::handlers::unix_timestamp() - 60;
    late["message_id"] = serde_json::json!("ccccccccddddeeee0000111122223338");
    late["created_at"] = serde_json::json!(sent_at);
    let late = common::signed_fed_dm(|b| sender.sign(b).to_bytes(), late);
    let mut events = state.dm_tx.subscribe();
    assert_eq!(post(late).await, reqwest::StatusCode::OK);
    match events.try_recv().expect("a live event") {
        wavvon_hub::state::DmEvent::Message {
            message_id,
            timestamp,
            ..
        } => {
            assert_eq!(message_id, "ccccccccddddeeee0000111122223338");
            assert_eq!(timestamp, sent_at);
        }
        _ => panic!("expected the message event"),
    }
    // Into a conversation with members the sender did not sign: refused.
    let mut moved = payload.clone();
    moved["members"] = serde_json::json!([
        sender.public_key_hex(),
        Identity::generate().public_key_hex()
    ]);
    moved["message_id"] = serde_json::json!("ccccccccddddeeee0000111122223336");
    assert_eq!(post(moved).await, reqwest::StatusCode::UNAUTHORIZED);
    // Signed, but too long ago to be a late delivery.
    let mut old = payload.clone();
    old["message_id"] = serde_json::json!("ccccccccddddeeee0000111122223337");
    old["created_at"] =
        serde_json::json!(wavvon_hub::auth::handlers::unix_timestamp() - 40 * 24 * 3600);
    let old = common::signed_fed_dm(|b| sender.sign(b).to_bytes(), old);
    assert_eq!(post(old).await, reqwest::StatusCode::BAD_REQUEST);
}

/// A legitimate peer hub (Hub A) that has gone through the federation
/// challenge-response handshake MUST be able to deliver DMs to Hub B.
/// This is a regression guard: the fix must not break the valid path.
#[tokio::test]
async fn federated_dm_accepts_registered_peer_hub() {
    // This test reuses the cross-hub DM flow which exercises the full
    // federation path.  If the PeerHub extractor incorrectly rejects a
    // registered peer, the message will not appear on Hub B.
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-h4-a").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-h4-b").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;
    authenticate_http(&hub_b, &bob).await;
    common::home_here(&hub_b_state.db, &hub_b, &[&bob.public_key_hex()]).await;

    // Alice creates a cross-hub conversation.
    let mut member_hubs = std::collections::HashMap::new();
    member_hubs.insert(bob.public_key_hex(), hub_b.clone());
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&serde_json::json!({
            "members": [bob.public_key_hex()],
            "member_hubs": member_hubs,
        }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "create conversation failed");
    let conv: ConversationResponse = resp.json().await.unwrap();

    // Alice sends a DM; Hub A federates it to Hub B.
    let peer_content = "peer delivery test";
    let peer_sig = common::signed_dm_body(
        &alice,
        &conv.id,
        &conv.conv_type,
        peer_content,
        &conv.members,
    );
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&peer_sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Bob reads from Hub B — message must be there.
    let bob_token = authenticate_http(&hub_b, &bob).await;
    let messages =
        wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().unwrap();
    assert_eq!(
        arr.len(),
        1,
        "federated DM from registered peer must arrive"
    );
    assert_eq!(arr[0]["content"], peer_content);
}

// ---------------------------------------------------------------------------
// home-hub.md "DM delivery", step 2: mirror-forward between home hubs
// ---------------------------------------------------------------------------

/// The sender's hub knows one address for the recipient; the recipient reads
/// from another. Without the mirror-forward the message is simply invisible
/// there — which is the reported bug, and the half of "any hub in the list is
/// authoritative" that only held for reads.
#[tokio::test]
async fn an_accepting_hub_mirrors_a_dm_to_the_other_home_hubs() {
    let (hub_a, hub_a_state, _hub_a_guard) = start_real_hub("hub-a").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub("hub-b").await;
    let (hub_c, hub_c_state, _hub_c_guard) = start_real_hub("hub-c").await;
    *hub_a_state.canonical_url.write().await = Some(hub_a.clone());
    let client = reqwest::Client::new();

    use crate::device_keys_flow::{http_device_token, join_and_designate, Owner};
    let alice = Identity::generate();
    let alice_token = authenticate_http(&hub_a, &alice).await;

    // Bob's home hubs are B and C: his master device signs in at each and the
    // controller publishes the list there.
    let bob = Owner::new();
    let bob_homes = vec![hub_b.clone(), hub_c.clone()];
    for hub in [&hub_b, &hub_c] {
        join_and_designate(hub, &bob, &bob_homes).await;
    }
    let bob_token_c = http_device_token(
        &hub_c,
        &bob.master_device,
        &bob.master_cert(),
        &bob.records(),
    )
    .await;

    // Alice's hub knows exactly one address for Bob: hub B. This is the case
    // the mirror exists for — a sender that cannot fan out itself.
    let mut member_hubs = HashMap::new();
    member_hubs.insert(bob.id.clone(), hub_b.clone());
    let resp = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({ "members": [bob.id], "member_hubs": member_hubs }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
    let conv: ConversationResponse = resp.json().await.unwrap();
    // The list her hub holds is an old one with B alone: with the current one
    // it would deliver to both hubs itself.
    sqlx::query(
        "INSERT INTO home_hub_designations
         (identity_id, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES ($1, $2, 1, 1, 'test', 1)",
    )
    .bind(&bob.id)
    .bind(serde_json::to_string(&vec![hub_b.clone()]).unwrap())
    .execute(&hub_a_state.db)
    .await
    .unwrap();

    let content = "you should see this on either hub";
    let sig = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, content, &conv.members);
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&sig)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // It lands on B, the address Alice's hub had.
    let bob_token_b = http_device_token(
        &hub_b,
        &bob.master_device,
        &bob.master_cert(),
        &bob.records(),
    )
    .await;
    wait_for_federated_dms(&client, &hub_a_state, &hub_b, &bob_token_b, &conv.id, 1).await;

    // B queues the copy for C; the wait below drives B's outbox to deliver it.

    let messages =
        wait_for_federated_dms(&client, &hub_b_state, &hub_c, &bob_token_c, &conv.id, 1).await;
    let arr = messages.as_array().expect("expected an array");
    assert_eq!(
        arr.len(),
        1,
        "the other home hub should have the message too"
    );
    assert_eq!(arr[0]["content"], content);

    // The copy says where Alice is reached, not where the copy came from.
    assert_eq!(
        member_hub(&hub_c_state, &conv.id, &alice.public_key_hex()).await,
        Some(hub_a.clone())
    );

    // And C does not forward it onward: a copy is one hop, or n hubs cost n²
    // deliveries before dedupe settles.
    let onward: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_outbox")
        .fetch_one(&hub_b_state.db)
        .await
        .unwrap();
    assert_eq!(onward, 0, "the mirror row should be gone once delivered");
}

/// A queued DM whose stored envelope cannot be rebuilt used to be delivered
/// anyway — as an encrypted message carrying nothing, which at the far end is
/// what a tampered one looks like, recorded here as a success. Refusing is
/// only half the fix: refusing by propagating the error aborts the whole
/// batch, so one unreadable row would park every other queued DM behind it.
#[tokio::test]
async fn unreadable_outbox_row_bounces_without_stalling_the_queue() {
    let server = common::setup().await;
    let state = server.state();
    let db = &state.db;

    let conv_id = "conv-unreadable";
    sqlx::query("INSERT INTO conversations (id, conv_type, created_at) VALUES ($1, 'dm', 0)")
        .bind(conv_id)
        .execute(db)
        .await
        .unwrap();
    for member in ["aa", "bb"] {
        sqlx::query(
            "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ($1, 0, 0)",
        )
        .bind(member)
        .execute(db)
        .await
        .unwrap();
        sqlx::query(
            "INSERT INTO conversation_members (conversation_id, public_key, joined_at) VALUES ($1, $2, 0)",
        )
        .bind(conv_id)
        .bind(member)
        .execute(db)
        .await
        .unwrap();
    }

    // The row that cannot be rebuilt: flagged encrypted, envelope unparsable.
    sqlx::query(
        "INSERT INTO dm_messages (id, conversation_id, sender, created_at, is_encrypted, ciphertext_json)
         VALUES ('msg-broken', $1, 'aa', 0, TRUE, '{ not json')",
    )
    .bind(conv_id)
    .execute(db)
    .await
    .unwrap();

    // And an ordinary one queued behind it.
    sqlx::query(
        "INSERT INTO dm_messages (id, conversation_id, sender, content, created_at)
         VALUES ('msg-fine', $1, 'aa', 'hello', 0)",
    )
    .bind(conv_id)
    .execute(db)
    .await
    .unwrap();

    // Nothing listens there, so delivery fails and the row is retried — which
    // is exactly the evidence wanted: it proves the row was reached at all.
    for id in ["msg-broken", "msg-fine"] {
        sqlx::query(
            "INSERT INTO dm_outbox (message_id, recipient_hub_url, next_attempt_at)
             VALUES ($1, 'http://127.0.0.1:1/hub', 0)",
        )
        .bind(id)
        .execute(db)
        .await
        .unwrap();
    }

    wavvon_hub::dm_worker::tick(state)
        .await
        .expect("one unreadable row must not fail the whole pass");

    let (bounced_at, last_error): (Option<i64>, Option<String>) = sqlx::query_as(
        "SELECT bounced_at, last_error FROM dm_outbox WHERE message_id = 'msg-broken'",
    )
    .fetch_one(db)
    .await
    .unwrap();
    assert!(
        bounced_at.is_some(),
        "the unreadable row should be bounced, not delivered hollow"
    );
    assert!(
        last_error.unwrap_or_default().contains("DmEnvelopeV3"),
        "the bounce should say what could not be read"
    );

    let (attempts, bounced): (i64, Option<i64>) =
        sqlx::query_as("SELECT attempts, bounced_at FROM dm_outbox WHERE message_id = 'msg-fine'")
            .fetch_one(db)
            .await
            .unwrap();
    assert_eq!(attempts, 1, "the healthy row should still have been tried");
    assert!(bounced.is_none(), "and it should still be retryable");
}

/// The block check on an inbound federated DM covers the members this hub
/// stored for the conversation, not only the ones the request names: the
/// list is the sender's to write, and `members: []` used to skip it.
#[tokio::test]
async fn federated_dm_block_check_ignores_an_empty_member_list() {
    let (hub, state, _guard) = start_real_hub("hub-block-roster").await;
    let client = reqwest::Client::new();
    let alice = Identity::generate();
    let alice_token = authenticate_http(&hub, &alice).await;

    common::home_here(&state.db, &hub, &[&alice.public_key_hex()]).await;
    let peer = Identity::generate();
    let challenge: ChallengeResponse = client
        .post(format!("{hub}/auth/challenge"))
        .json(&serde_json::json!({ "public_key": peer.public_key_hex() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let verify: VerifyResponse = client
        .post(format!("{hub}/auth/verify"))
        .json(&serde_json::json!({
            "public_key": peer.public_key_hex(),
            "challenge": challenge.challenge,
            "signature": hex::encode(peer.sign(&wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap()).unwrap()).to_bytes()),
            "is_hub": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let sender = Identity::generate();
    let conv_id = "dddd0000111122223333444455556666";
    let deliver = |message_id: &'static str, members: Vec<String>| {
        let client = client.clone();
        let hub = hub.clone();
        let token = verify.token.clone();
        let body = common::signed_fed_dm(
            |b| sender.sign(b).to_bytes(),
            serde_json::json!({
                "message_id": message_id,
                "conversation_id": conv_id,
                "conv_type": "dm",
                "sender": sender.public_key_hex(),
                "members": members,
                "content": message_id,
                "attachments": [],
                "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
            }),
        );
        async move {
            client
                .post(format!("{hub}/federation/dm"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    let both = vec![alice.public_key_hex(), sender.public_key_hex()];
    assert!(deliver("eeee0000111122223333444455556661", both)
        .await
        .is_success());

    client
        .put(format!("{hub}/identity/dm-blocks"))
        .bearer_auth(&alice_token)
        .json(&serde_json::json!({ "pubkeys": [sender.public_key_hex()] }))
        .send()
        .await
        .unwrap();
    deliver("eeee0000111122223333444455556662", vec![]).await;

    let stored: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages WHERE conversation_id = $1")
            .bind(conv_id)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored, 1, "a blocked sender's DM must not be stored");
}

/// A paired device holds its subkey, never the canonical key a conversation
/// knows it by, so its plaintext DM is signed by the subkey and carries the
/// cert chaining it to the sender — as encrypted envelopes already do
/// (Wavvon-clients#126). A cert from some other master does not.
#[tokio::test]
async fn federated_plaintext_dm_accepts_a_cert_chained_signature() {
    let (hub, state, _guard) = start_real_hub("hub-paired-plain").await;
    let client = reqwest::Client::new();
    let alice = Identity::generate();
    authenticate_http(&hub, &alice).await;

    common::home_here(&state.db, &hub, &[&alice.public_key_hex()]).await;
    let peer = Identity::generate();
    let challenge: ChallengeResponse = client
        .post(format!("{hub}/auth/challenge"))
        .json(&serde_json::json!({ "public_key": peer.public_key_hex() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let peer_token = client
        .post(format!("{hub}/auth/verify"))
        .json(&serde_json::json!({
            "public_key": peer.public_key_hex(),
            "challenge": challenge.challenge,
            "signature": hex::encode(peer.sign(&wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap()).unwrap()).to_bytes()),
            "is_hub": true,
        }))
        .send()
        .await
        .unwrap()
        .json::<VerifyResponse>()
        .await
        .unwrap()
        .token;

    // The sender is an identity this hub has met through one of its devices.
    use crate::device_keys_flow::{http_device_token, Owner};
    let owner = Owner::new();
    let device = Identity::generate();
    let device_cert = owner.cert_for(&device.public_key_hex(), "test device");
    http_device_token(&hub, &device, &device_cert, &owner.records()).await;
    let canonical = owner.id.clone();
    let conv = "eeee0000111122223333444455556666";

    let deliver = |id: &'static str, cert: serde_json::Value| {
        let client = client.clone();
        let hub = hub.clone();
        let token = peer_token.clone();
        let canonical = canonical.clone();
        let members = vec![alice.public_key_hex(), canonical.clone()];
        let body = common::signed_fed_dm(
            |b| device.sign(b).to_bytes(),
            serde_json::json!({
                "message_id": id, "conversation_id": conv, "conv_type": "dm",
                "sender": canonical, "members": members, "content": id,
                "attachments": [], "signer_cert": cert,
                "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
            }),
        );
        async move {
            client
                .post(format!("{hub}/federation/dm"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    let ok = deliver(
        "aaaa0000111122223333444455556661",
        serde_json::to_value(&device_cert).unwrap(),
    )
    .await;
    assert!(
        ok.is_success(),
        "a cert-chained plaintext DM must be accepted: {ok}"
    );

    let stranger = Owner::new();
    let refused = deliver(
        "aaaa0000111122223333444455556662",
        serde_json::to_value(stranger.cert_for(&device.public_key_hex(), "test device")).unwrap(),
    )
    .await;
    assert_eq!(refused, reqwest::StatusCode::UNAUTHORIZED);
}

/// A session on `hub` for a key that presents itself as a peer hub.
async fn peer_session(client: &reqwest::Client, hub: &str) -> String {
    let peer = Identity::generate();
    let challenge: ChallengeResponse = client
        .post(format!("{hub}/auth/challenge"))
        .json(&json!({ "public_key": peer.public_key_hex() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let signature = peer.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let verify: VerifyResponse = client
        .post(format!("{hub}/auth/verify"))
        .json(&json!({
            "public_key": peer.public_key_hex(),
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
            "is_hub": true,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    verify.token
}

/// Wavvon-server#119: a hub that already holds a conversation's roster
/// believes it, not the member list a peer sends. And a group from an older
/// hub is refused outright: direct messages are 1:1 only.
#[tokio::test]
async fn federated_dm_roster_is_the_one_this_hub_holds() {
    let (hub, state, _guard) = start_real_hub("hub-roster").await;
    let client = reqwest::Client::new();
    let token = peer_session(&client, &hub).await;

    let conv_id = "aaaa0000111122223333444455556666";
    let (x, y, z) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let (xk, yk, zk) = (x.public_key_hex(), y.public_key_hex(), z.public_key_hex());

    common::home_here(&state.db, &hub, &[&xk, &yk, &zk]).await;

    let deliver =
        |n: u8, conv_id: &str, conv_type: &str, sender: &Identity, members: Vec<String>| {
            let message_id = format!("bbbb000011112222333344445555{n:04}");
            let body = common::signed_fed_dm(
                |b| sender.sign(b).to_bytes(),
                json!({
                    "message_id": message_id,
                    "conversation_id": conv_id,
                    "conv_type": conv_type,
                    "sender": sender.public_key_hex(),
                    "members": members,
                    "content": message_id,
                    "attachments": [],
                    "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
                }),
            );
            let (client, hub, token) = (client.clone(), hub.clone(), token.clone());
            async move {
                client
                    .post(format!("{hub}/federation/dm"))
                    .bearer_auth(&token)
                    .json(&body)
                    .send()
                    .await
                    .unwrap()
                    .status()
            }
        };

    assert!(deliver(1, conv_id, "dm", &x, vec![xk.clone(), yk.clone()])
        .await
        .is_success());

    // A stranger naming itself in the member list is still a stranger.
    let status = deliver(2, conv_id, "dm", &z, vec![xk.clone(), zk.clone()]).await;
    assert_eq!(status, reqwest::StatusCode::FORBIDDEN);

    // A group, new to this hub, is never created.
    let group = "cccc0000111122223333444455556666";
    let status = deliver(
        3,
        group,
        "group",
        &x,
        vec![xk.clone(), yk.clone(), zk.clone()],
    )
    .await;
    assert_eq!(status, reqwest::StatusCode::BAD_REQUEST);
    let created: bool =
        sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM conversations WHERE id = $1)")
            .bind(group)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert!(!created);

    let stored: Vec<String> =
        sqlx::query_scalar("SELECT sender FROM dm_messages WHERE conversation_id = $1")
            .bind(conv_id)
            .fetch_all(&state.db)
            .await
            .unwrap();
    assert_eq!(stored, vec![xk]);
}

#[tokio::test]
async fn encrypted_dm_refuses_attachments_outside_the_ciphertext() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    common::authenticate(&server, &bob).await;

    common::home_here(
        &server.state().db,
        "http://here.test",
        &[&bob.public_key_hex()],
    )
    .await;
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();

    // Refused before the signature is looked at, so any envelope will do.
    let envelope = json!({
        "v": 3,
        "conv_id": conv.id,
        "message_id": uuid::Uuid::new_v4().to_string(),
        "sender_pubkey": alice.public_key_hex(),
        "sender_device_id": "22".repeat(16),
        "body_nonce_hex": "00".repeat(12),
        "body_ct_hex": "00".repeat(20),
        "slots": [],
        "signature_hex": "00".repeat(64),
    });
    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({
            "encrypted_envelope": envelope,
            "attachments": [{ "name": "a.png", "mime": "image/png", "data_b64": "iVBORw0K" }],
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

/// An address nothing answers at. A freed ephemeral port would not do: another
/// test running at the same time can be given it. These are below that range.
fn dead_hub() -> String {
    static PORT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(2);
    let port = PORT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    format!("http://127.0.0.1:{port}")
}

/// Alice on one hub, writing to Bob, whose home hubs are `bob_homes`. Answers
/// the conversation, her token and the status of the send.
async fn alice_writes_to_bob(
    hub: &str,
    state: &AppState,
    bob: &Identity,
    bob_homes: &[&str],
) -> (String, String, reqwest::StatusCode, String) {
    let client = reqwest::Client::new();
    let alice = Identity::generate();
    let token = authenticate_http(hub, &alice).await;
    common::choose_home_hubs(&state.db, &bob.public_key_hex(), bob_homes).await;
    let conv: ConversationResponse = client
        .post(format!("{hub}/conversations"))
        .bearer_auth(&token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let sent = client
        .post(format!("{hub}/conversations/{}/messages", conv.id))
        .bearer_auth(&token)
        .json(&common::signed_dm_body(
            &alice,
            &conv.id,
            &conv.conv_type,
            "hi",
            &conv.members,
        ))
        .send()
        .await
        .unwrap();
    let status = sent.status();
    let body = sent.text().await.unwrap();
    (conv.id, token, status, body)
}

async fn first_message(hub: &str, token: &str, conv: &str) -> serde_json::Value {
    let all: serde_json::Value = reqwest::Client::new()
        .get(format!("{hub}/conversations/{conv}/messages"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    all[0].clone()
}

/// Rows of the outbox as (hub, attempts, mirror, bounced).
async fn outbox(state: &AppState) -> Vec<(String, i64, bool, bool)> {
    sqlx::query_as(
        "SELECT recipient_hub_url, attempts, COALESCE(mirror, FALSE), bounced_at IS NOT NULL
           FROM dm_outbox ORDER BY recipient_hub_url",
    )
    .fetch_all(&state.db)
    .await
    .unwrap()
}

/// Every first attempt, which `send_dm` makes in the background, has ended.
async fn first_attempts_made(state: &AppState) {
    common::eventually("the first attempts to end", || async {
        outbox(state).await.iter().all(|r| r.1 > 0)
    })
    .await;
}

/// Wavvon-server#753: someone with no home hub has no direct messages. The
/// sender is told, and nothing is kept waiting, here or where they met.
#[tokio::test]
async fn a_dm_to_someone_with_no_home_hub_is_refused() {
    let (hub_a, state_a, _a) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _b) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();
    let (alice, here, there) = (
        Identity::generate(),
        Identity::generate(),
        Identity::generate(),
    );
    let token = authenticate_http(&hub_a, &alice).await;
    authenticate_http(&hub_a, &here).await;
    authenticate_http(&hub_b, &there).await;

    for (bob, hubs) in [
        (&here, json!({})),
        (&there, json!({ there.public_key_hex(): hub_b })),
    ] {
        let conv: ConversationResponse = client
            .post(format!("{hub_a}/conversations"))
            .bearer_auth(&token)
            .json(&json!({ "members": [bob.public_key_hex()], "member_hubs": hubs }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let body = common::signed_dm_body(&alice, &conv.id, &conv.conv_type, "hi", &conv.members);
        let sent = client
            .post(format!("{hub_a}/conversations/{}/messages", conv.id))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert_eq!(sent.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
        assert_eq!(sent.headers()["x-wavvon-error-code"], "no_home_hub");
    }
    for state in [&state_a, &state_b] {
        let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(stored, 0);
        assert!(outbox(state).await.is_empty());
    }
}

/// The hub where they met was down when the message was sent, so nobody could
/// say. Once it is back it refuses the message, and never keeps it.
#[tokio::test]
async fn a_hub_keeps_no_dm_for_someone_with_no_home_hub() {
    let (hub, state, _guard) = start_real_hub("hub").await;
    let client = reqwest::Client::new();
    let bob = Identity::generate();
    authenticate_http(&hub, &bob).await;
    let token = peer_session(&client, &hub).await;
    let sender = Identity::generate();
    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&token)
        .json(&common::signed_fed_dm(
            |b| sender.sign(b).to_bytes(),
            json!({
                "message_id": "abab0000111122223333444455556666",
                "conversation_id": "cdcd0000111122223333444455556666",
                "conv_type": "dm",
                "sender": sender.public_key_hex(),
                "members": [sender.public_key_hex(), bob.public_key_hex()],
                "content": "hi",
                "attachments": [],
                "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
            }),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNPROCESSABLE_ENTITY);
    let kept: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM dm_messages) + (SELECT COUNT(*) FROM conversations)",
    )
    .fetch_one(&state.db)
    .await
    .unwrap();
    assert_eq!(kept, 0);
}

/// One home hub of two is down. The message arrived at the other, so it has
/// not failed, and the one that is down is owed a copy.
#[tokio::test]
async fn one_home_hub_that_takes_the_dm_is_enough() {
    let (hub_a, state_a, _a) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _b) = start_real_hub("hub-b").await;
    let dead = dead_hub();
    let bob = Identity::generate();
    authenticate_http(&hub_b, &bob).await;
    common::home_here(&state_b.db, &hub_b, &[&bob.public_key_hex()]).await;

    let (conv, token, status, _) =
        alice_writes_to_bob(&hub_a, &state_a, &bob, &[&dead, &hub_b]).await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    common::eventually("the delivery to the hub that is up", || async {
        let rows = outbox(&state_a).await;
        rows.len() == 1 && rows[0].0 == dead && rows[0].2
    })
    .await;

    // Long after a delivery would have given up, the copy is still owed.
    first_attempts_made(&state_a).await;
    let mut events = state_a.dm_tx.subscribe();
    for _ in 0..5 {
        sqlx::query("UPDATE dm_outbox SET next_attempt_at = 0")
            .execute(&state_a.db)
            .await
            .unwrap();
        wavvon_hub::dm_worker::tick(&state_a).await.unwrap();
    }
    let rows = outbox(&state_a).await;
    assert_eq!((rows[0].2, rows[0].3), (true, false), "{rows:?}");
    assert!(events.try_recv().is_err(), "nobody is told it failed");
    assert_eq!(
        first_message(&hub_a, &token, &conv).await["delivery_failed"],
        false
    );
}

/// No home hub answers: every one is tried again four times, then the sender is
/// told, once.
#[tokio::test]
async fn the_sender_is_told_when_no_home_hub_takes_the_dm() {
    let (hub_a, state_a, _a) = start_real_hub("hub-a").await;
    let (one, two) = (dead_hub(), dead_hub());
    let bob = Identity::generate();
    let (conv, token, status, body) =
        alice_writes_to_bob(&hub_a, &state_a, &bob, &[&one, &two]).await;
    assert_eq!(status, reqwest::StatusCode::CREATED);
    let sent: serde_json::Value = serde_json::from_str(&body).unwrap();
    first_attempts_made(&state_a).await;

    let mut events = state_a.dm_tx.subscribe();
    let mut waits = Vec::new();
    for _ in 0..3 {
        sqlx::query("UPDATE dm_outbox SET next_attempt_at = 0")
            .execute(&state_a.db)
            .await
            .unwrap();
        let now = wavvon_hub::auth::handlers::unix_timestamp();
        wavvon_hub::dm_worker::tick(&state_a).await.unwrap();
        let next: i64 = sqlx::query_scalar("SELECT MIN(next_attempt_at) FROM dm_outbox")
            .fetch_one(&state_a.db)
            .await
            .unwrap();
        waits.push(next - now);
        assert!(outbox(&state_a).await.iter().all(|r| !r.3));
    }
    for (got, want) in waits.iter().zip([60, 300, 1800]) {
        assert!((want..want + 5).contains(got), "{waits:?}");
    }
    assert!(events.try_recv().is_err(), "it may still arrive");
    assert_eq!(
        first_message(&hub_a, &token, &conv).await["delivery_failed"],
        false
    );

    sqlx::query("UPDATE dm_outbox SET next_attempt_at = 0")
        .execute(&state_a.db)
        .await
        .unwrap();
    wavvon_hub::dm_worker::tick(&state_a).await.unwrap();
    match events.try_recv().expect("the sender is told") {
        wavvon_hub::state::DmEvent::DeliveryFailed { message_id, .. } => {
            assert_eq!(message_id, sent["id"].as_str().unwrap())
        }
        other => panic!("not a failure: {other:?}"),
    }
    assert!(events.try_recv().is_err(), "once");
    assert_eq!(
        first_message(&hub_a, &token, &conv).await["delivery_failed"],
        true
    );
}

/// Bob is not on Alice's hub: they met on one of his two home hubs. With that
/// one down the message still goes to the other, also after a restart.
#[tokio::test]
async fn the_other_home_hub_is_tried_when_the_one_where_they_met_is_down() {
    let (hub_a, state_a, _a) = start_real_hub("hub-a").await;
    let (hub_c, _state_c, _c) = start_real_hub("hub-c").await;
    let (hub_b, _state_b, _b) = start_real_hub("hub-b").await;
    *state_a.canonical_url.write().await = Some(hub_a.clone());
    let client = reqwest::Client::new();

    use crate::device_keys_flow::{http_device_token, join_and_designate, Owner};
    let alice = Identity::generate();
    let token = authenticate_http(&hub_a, &alice).await;
    let bob = Owner::new();
    let homes = [hub_b.clone(), hub_c.clone()];
    for hub in &homes {
        join_and_designate(hub, &bob, &homes).await;
    }
    let conv: ConversationResponse = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&token)
        .json(&json!({ "members": [bob.id], "member_hubs": { bob.id.clone(): hub_b } }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let send = |content: &'static str| {
        client
            .post(format!("{hub_a}/conversations/{}/messages", conv.id))
            .bearer_auth(&token)
            .json(&common::signed_dm_body(
                &alice,
                &conv.id,
                &conv.conv_type,
                content,
                &conv.members,
            ))
            .send()
    };
    assert_eq!(
        send("one").await.unwrap().status(),
        reqwest::StatusCode::CREATED
    );
    let bob_token = http_device_token(
        &hub_c,
        &bob.master_device,
        &bob.master_cert(),
        &bob.records(),
    )
    .await;
    wait_for_federated_dms(&client, &state_a, &hub_c, &bob_token, &conv.id, 1).await;

    // The hub where they met stops answering, and Alice's hub starts again.
    let gone = dead_hub();
    sqlx::query("UPDATE conversation_members SET hub_url = $1 WHERE public_key = $2")
        .bind(&gone)
        .bind(&bob.id)
        .execute(&state_a.db)
        .await
        .unwrap();
    sqlx::query("UPDATE met_home_hubs SET hubs_json = $1")
        .bind(json!([gone, hub_c]).to_string())
        .execute(&state_a.db)
        .await
        .unwrap();
    state_a.remote_device_keys.write().await.clear();
    // A loopback address is only asked when it is a hub A already talks to.
    sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ('c', 'c', $1, 0)")
        .bind(&hub_c)
        .execute(&state_a.db)
        .await
        .unwrap();

    let devices = client
        .get(format!("{hub_a}/identity/{}/device-keys", bob.id))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(devices.status(), reqwest::StatusCode::OK);
    assert_eq!(
        send("two").await.unwrap().status(),
        reqwest::StatusCode::CREATED
    );
    wait_for_federated_dms(&client, &state_a, &hub_c, &bob_token, &conv.id, 2).await;
}
