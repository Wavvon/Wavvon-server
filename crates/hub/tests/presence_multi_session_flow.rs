//! Tests for H2 (presence refcount) and H3 (app_sessions per-session).
//!
//! H2: `online_users` is now a refcount map (`HashMap<String, usize>`).
//!     A second session's connect increments the count; the first disconnect
//!     decrements it but must not remove the key until the count reaches zero.
//!
//! H3: `app_sessions` is now nested: `HashMap<pubkey, HashMap<session_id, Sender>>`.
//!     A newer app WS session no longer overwrites the older sender; the first
//!     disconnect removes only its own entry, leaving the surviving session intact.

use std::sync::Arc;

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio::sync::mpsc;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

// ---------------------------------------------------------------------------
// Shared harness
// ---------------------------------------------------------------------------

use crate::common;

async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "presence-test".to_string(),
        ..common::base_state(db)
    });

    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });

    (url, state, guard)
}

async fn authenticate(base: &str, identity: &Identity) -> String {
    let client = reqwest::Client::new();
    let pub_key = identity.public_key_hex();

    let resp: ChallengeResponse = client
        .post(format!("{base}/auth/challenge"))
        .json(&json!({ "public_key": pub_key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let sig = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&resp.challenge).unwrap())
            .unwrap(),
    );

    let verify: VerifyResponse = client
        .post(format!("{base}/auth/verify"))
        .json(&json!({
            "public_key": pub_key,
            "challenge": resp.challenge,
            "signature": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    verify.token
}

type WsStream =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

/// Connect and return the unsplit stream so we can properly close() it.
/// Consumes the initial `hello` frame.
async fn connect_ws(base: &str, token: &str) -> WsStream {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    // Consume the `hello` frame.
    let _ = tokio::time::timeout(std::time::Duration::from_secs(15), ws.next())
        .await
        .expect("timed out waiting for hello");
    ws
}

/// Send a WS close frame and then drop the stream so the server sees a clean close.
async fn close_ws(mut ws: WsStream) {
    let _ = ws.close(None).await;
    // Give the underlying OS socket a chance to deliver the FIN.
    tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    drop(ws);
}

/// Wait until the hub has counted `pk`'s live sessions down to `n` (0 =
/// offline). The hub notices a close asynchronously, and a fixed sleep after
/// `close_ws` raced it on a loaded CI runner.
async fn wait_for_sessions(state: &AppState, pk: &str, n: usize) {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let count = state
            .online_users
            .read()
            .await
            .get(pk)
            .copied()
            .unwrap_or(0);
        if count == n || std::time::Instant::now() > deadline {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

// ---------------------------------------------------------------------------
// H2 — presence refcount: two sessions, close one, user still online
// ---------------------------------------------------------------------------

/// Two concurrent WS sessions for the same identity.  After the first
/// session disconnects, the user must still appear online (refcount > 0).
/// Only after the second session closes should the user go offline.
#[tokio::test]
async fn h2_presence_refcount_two_sessions() {
    let (base, state, _guard) = start_hub().await;
    let identity = Identity::generate();
    let pk = identity.public_key_hex();

    // Two tokens for the same identity (simulates two devices / reconnect overlap).
    let token_a = authenticate(&base, &identity).await;
    let token_b = authenticate(&base, &identity).await;

    // Open session A.
    let ws_a = connect_ws(&base, &token_a).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    assert!(
        state.online_users.read().await.contains_key(&pk),
        "user should be online after session A connects"
    );
    assert_eq!(
        *state.online_users.read().await.get(&pk).unwrap(),
        1,
        "refcount should be 1 with one session"
    );

    // Open session B for the same identity.
    let ws_b = connect_ws(&base, &token_b).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    assert_eq!(
        *state.online_users.read().await.get(&pk).unwrap(),
        2,
        "refcount should be 2 with two sessions"
    );

    // Close session A cleanly.
    close_ws(ws_a).await;
    wait_for_sessions(&state, &pk, 1).await;

    assert!(
        state.online_users.read().await.contains_key(&pk),
        "user should still be online after session A disconnects (session B is alive)"
    );
    assert_eq!(
        *state.online_users.read().await.get(&pk).unwrap(),
        1,
        "refcount should be back to 1 after session A closes"
    );

    // Close session B.
    close_ws(ws_b).await;
    wait_for_sessions(&state, &pk, 0).await;

    assert!(
        !state.online_users.read().await.contains_key(&pk),
        "user should be offline after both sessions disconnect"
    );
}

// ---------------------------------------------------------------------------
// H2 — members endpoint reflects correct online status
// ---------------------------------------------------------------------------

/// GET /users returns the user as online while at least one session is live,
/// and offline once all sessions close.
#[tokio::test]
async fn h2_users_endpoint_reflects_refcount() {
    let (base, state, _guard) = start_hub().await;
    let identity = Identity::generate();
    let pk = identity.public_key_hex();

    let token_a = authenticate(&base, &identity).await;
    let token_b = authenticate(&base, &identity).await;

    let client = reqwest::Client::new();

    // Before connecting: offline.
    let users: Vec<Value> = client
        .get(format!("{base}/users"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entry = users.iter().find(|u| u["public_key"] == pk).unwrap();
    assert_eq!(entry["online"], false, "should be offline before any WS");

    // Session A connects.
    let ws_a = connect_ws(&base, &token_a).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Session B connects.
    let ws_b = connect_ws(&base, &token_b).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    let users: Vec<Value> = client
        .get(format!("{base}/users"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entry = users.iter().find(|u| u["public_key"] == pk).unwrap();
    assert_eq!(entry["online"], true, "should be online with two sessions");

    // Close session A cleanly.
    close_ws(ws_a).await;
    wait_for_sessions(&state, &pk, 1).await;

    let users: Vec<Value> = client
        .get(format!("{base}/users"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entry = users.iter().find(|u| u["public_key"] == pk).unwrap();
    assert_eq!(
        entry["online"], true,
        "should still be online after session A closes (session B alive)"
    );

    // Close session B.
    close_ws(ws_b).await;
    wait_for_sessions(&state, &pk, 0).await;

    let token_c = authenticate(&base, &identity).await;
    let users: Vec<Value> = client
        .get(format!("{base}/users"))
        .bearer_auth(&token_c)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let entry = users.iter().find(|u| u["public_key"] == pk).unwrap();
    assert_eq!(
        entry["online"], false,
        "should be offline after both sessions close"
    );
}

// ---------------------------------------------------------------------------
// H3 — app_sessions per-session discriminator
// ---------------------------------------------------------------------------

/// Simulate two concurrent app WS sessions via direct state manipulation.
/// When the "first" session is dropped (its entry removed), the second
/// session's sender must still be present and functional.
#[tokio::test]
async fn h3_app_sessions_second_session_survives_first_disconnect() {
    let (base, state, _guard) = start_hub().await;
    let _ = base; // not needed for this state-level test

    let pk = "aabbccdd".repeat(8); // fake pubkey, 64 hex chars

    let session_a = "session-a-uuid".to_string();
    let session_b = "session-b-uuid".to_string();

    let (tx_a, mut rx_a) = mpsc::channel::<String>(8);
    let (tx_b, mut rx_b) = mpsc::channel::<String>(8);

    // Register both sessions under the same pubkey.
    {
        let mut sessions = state.app_sessions.write().await;
        let per_app = sessions.entry(pk.clone()).or_default();
        per_app.insert(session_a.clone(), tx_a);
        per_app.insert(session_b.clone(), tx_b);
    }

    assert_eq!(
        state
            .app_sessions
            .read()
            .await
            .get(&pk)
            .map(|m| m.len())
            .unwrap_or(0),
        2,
        "both sessions should be registered"
    );

    // Simulate session A disconnecting: remove only session A's entry.
    {
        let mut sessions = state.app_sessions.write().await;
        if let Some(per_app) = sessions.get_mut(&pk) {
            per_app.remove(&session_a);
            if per_app.is_empty() {
                sessions.remove(&pk);
            }
        }
    }

    // Session B's sender must still be alive.
    assert!(
        state.app_sessions.read().await.contains_key(&pk),
        "pubkey entry should still exist after session A disconnects"
    );
    assert_eq!(
        state
            .app_sessions
            .read()
            .await
            .get(&pk)
            .map(|m| m.len())
            .unwrap_or(0),
        1,
        "only session B should remain"
    );

    // Push a message through the surviving session's sender.
    {
        let sessions = state.app_sessions.read().await;
        let per_app = sessions.get(&pk).unwrap();
        let tx = per_app.get(&session_b).unwrap();
        tx.try_send("test-push".to_string()).unwrap();
    }

    let msg = rx_b
        .try_recv()
        .expect("session B should still receive messages");
    assert_eq!(msg, "test-push");

    // session A's channel is gone (dropped) so it gets nothing.
    assert!(
        rx_a.try_recv().is_err(),
        "session A should not receive anything after disconnect"
    );
}

/// publish_hub_event delivers to every active session for an identity, not just one.
#[tokio::test]
async fn h3_publish_hub_event_reaches_all_sessions() {
    let (base, state, _guard) = start_hub().await;
    let _ = base;

    // A real users row: publish_hub_event reads subscriptions from the DB,
    // so the app_subscriptions row below needs an identity to point at.
    let pk = Identity::generate().public_key_hex();
    let now = wavvon_hub::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO users (public_key, display_name, first_seen_at, last_seen_at)
         VALUES ($1, 'logger-app', $2, $3)",
    )
    .bind(&pk)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .unwrap();

    // Subscribe to message.created hub-wide.
    sqlx::query(
        "INSERT INTO app_subscriptions (app_pubkey, event_type, channel_id)
         VALUES ($1, 'message.created', '')",
    )
    .bind(&pk)
    .execute(&state.db)
    .await
    .unwrap();

    // Ensure the audit sequence row exists (migrations create it; guard
    // for any test harness that skips the normal migration path).
    let _ = sqlx::query("INSERT INTO hub_audit_seq (id, seq) VALUES (1, 0)")
        .execute(&state.db)
        .await;

    let session_a = "sess-a".to_string();
    let session_b = "sess-b".to_string();

    let (tx_a, mut rx_a) = mpsc::channel::<String>(8);
    let (tx_b, mut rx_b) = mpsc::channel::<String>(8);

    {
        let mut sessions = state.app_sessions.write().await;
        let per_app = sessions.entry(pk.clone()).or_default();
        per_app.insert(session_a.clone(), tx_a);
        per_app.insert(session_b.clone(), tx_b);
    }

    // Publish an event — should be delivered to both sessions.
    wavvon_hub::apps::events::publish_hub_event(
        &state,
        "message.created",
        Some(&pk),
        None,
        None,
        json!({ "content": "hello" }),
    )
    .await;

    let msg_a = rx_a.try_recv().expect("session A should receive the event");
    let msg_b = rx_b.try_recv().expect("session B should receive the event");

    let va: Value = serde_json::from_str(&msg_a).unwrap();
    let vb: Value = serde_json::from_str(&msg_b).unwrap();
    assert_eq!(va["type"], "hub_event");
    assert_eq!(vb["type"], "hub_event");
}

// ---------------------------------------------------------------------------
// Presence status: set over WS, broadcast, surfaced in /users, cleared
// ---------------------------------------------------------------------------

async fn send_ws_json(ws: &mut WsStream, msg: Value) {
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        msg.to_string().into(),
    ))
    .await
    .unwrap();
}

/// Read frames until one with the given `type` arrives (3s per-frame cap).
async fn wait_for_type(ws: &mut WsStream, ty: &str) -> Value {
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(15), ws.next())
            .await
            .expect("timed out waiting for WS frame")
            .unwrap()
            .unwrap();
        if let tokio_tungstenite::tungstenite::Message::Text(t) = frame {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"].as_str() == Some(ty) {
                return v;
            }
        }
    }
}

#[tokio::test]
async fn set_status_broadcasts_persists_and_clears() {
    let (base, _state, _guard) = start_hub().await;
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate(&base, &alice).await;
    let bob_token = authenticate(&base, &bob).await;

    let mut ws_alice = connect_ws(&base, &alice_token).await;
    let mut ws_bob = connect_ws(&base, &bob_token).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Alice goes DND with a custom text; Bob sees the broadcast.
    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "dnd", "custom": "in a meeting" }),
    )
    .await;
    let evt = wait_for_type(&mut ws_bob, "member_status").await;
    assert_eq!(
        evt["public_key"].as_str(),
        Some(alice.public_key_hex().as_str())
    );
    assert_eq!(evt["status"].as_str(), Some("dnd"));
    assert_eq!(evt["custom"].as_str(), Some("in a meeting"));

    // /users surfaces the status for the online user.
    let client = reqwest::Client::new();
    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .expect("alice in /users");
    assert_eq!(a["status"].as_str(), Some("dnd"));
    assert_eq!(a["status_custom"].as_str(), Some("in a meeting"));

    // "online" clears both fields.
    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "online" }),
    )
    .await;
    let evt = wait_for_type(&mut ws_bob, "member_status").await;
    assert!(evt["status"].is_null());
    assert!(evt["custom"].is_null());

    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .unwrap();
    assert!(a.get("status").is_none(), "cleared status must be absent");

    // Unknown status values are dropped: no broadcast follows.
    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "banana" }),
    )
    .await;
    let raced = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        wait_for_type(&mut ws_bob, "member_status").await
    })
    .await;
    assert!(raced.is_err(), "invalid status must not broadcast");

    close_ws(ws_alice).await;
    close_ws(ws_bob).await;
}

// ---------------------------------------------------------------------------
// Invisible presence: stays connected, reports offline everywhere presence
// is surfaced.
// ---------------------------------------------------------------------------

/// A user who sets `invisible` stays genuinely connected (still tracked in
/// `online_users`, so DM/message delivery is unaffected) but is reported as
/// offline in `GET /users`, with no `status`/`status_custom` surfaced. Other
/// clients see a `member_offline` broadcast (never the literal "invisible").
#[tokio::test]
async fn invisible_user_stays_connected_but_reports_offline() {
    let (base, state, _guard) = start_hub().await;
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate(&base, &alice).await;
    let bob_token = authenticate(&base, &bob).await;

    let mut ws_alice = connect_ws(&base, &alice_token).await;
    let mut ws_bob = connect_ws(&base, &bob_token).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    // Sanity: Bob currently sees Alice online (she connected above and
    // broadcasts member_online, which we don't wait on directly — /users
    // confirms the state instead).
    let client = reqwest::Client::new();
    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .expect("alice in /users");
    assert_eq!(a["online"].as_bool(), Some(true), "alice starts online");

    // Alice goes invisible.
    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "invisible" }),
    )
    .await;

    // Bob must see a member_offline broadcast for Alice — never a
    // member_status carrying the literal "invisible" value.
    let evt = wait_for_type(&mut ws_bob, "member_offline").await;
    assert_eq!(
        evt["public_key"].as_str(),
        Some(alice.public_key_hex().as_str())
    );

    // No member_status broadcast should follow for this transition.
    let raced = tokio::time::timeout(std::time::Duration::from_millis(300), async {
        wait_for_type(&mut ws_bob, "member_status").await
    })
    .await;
    assert!(
        raced.is_err(),
        "invisible must not broadcast a literal member_status"
    );

    // Crucially: Alice is still genuinely connected — online_users still
    // tracks her (delivery/routing unaffected) — even though /users must
    // now report her as offline with no status surfaced.
    assert!(
        state
            .online_users
            .read()
            .await
            .contains_key(&alice.public_key_hex()),
        "invisible user must remain in online_users (still connected for delivery)"
    );

    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .expect("alice in /users");
    assert_eq!(
        a["online"].as_bool(),
        Some(false),
        "invisible user must report offline in /users"
    );
    assert!(
        a.get("status").is_none(),
        "invisible user must not surface a status"
    );
    assert!(
        a.get("status_custom").is_none(),
        "invisible user must not surface status_custom"
    );

    close_ws(ws_alice).await;
    close_ws(ws_bob).await;
}

/// An `away`/`dnd` user is unaffected by the invisible gate: they still
/// report online with their status surfaced.
#[tokio::test]
async fn away_and_dnd_users_still_report_online_with_status() {
    let (base, _state, _guard) = start_hub().await;
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate(&base, &alice).await;
    let bob_token = authenticate(&base, &bob).await;

    let mut ws_alice = connect_ws(&base, &alice_token).await;
    let mut ws_bob = connect_ws(&base, &bob_token).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "away" }),
    )
    .await;
    // The broadcast follows the UPDATE, so once Bob sees it /users must too;
    // a fixed sleep raced the write under CI load.
    wait_for_type(&mut ws_bob, "member_status").await;

    let client = reqwest::Client::new();
    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .expect("alice in /users");
    assert_eq!(
        a["online"].as_bool(),
        Some(true),
        "away user is still online"
    );
    assert_eq!(a["status"].as_str(), Some("away"));

    close_ws(ws_alice).await;
    close_ws(ws_bob).await;
}

#[tokio::test]
async fn status_is_not_surfaced_for_offline_users() {
    let (base, state, _guard) = start_hub().await;
    let alice = Identity::generate();
    let bob = Identity::generate();
    let alice_token = authenticate(&base, &alice).await;
    let bob_token = authenticate(&base, &bob).await;

    // Alice sets away, then disconnects entirely.
    let mut ws_alice = connect_ws(&base, &alice_token).await;
    send_ws_json(
        &mut ws_alice,
        json!({ "type": "set_status", "status": "away" }),
    )
    .await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    close_ws(ws_alice).await;
    wait_for_sessions(&state, &alice.public_key_hex(), 0).await;

    // The stored status survives in the DB but /users must not surface it
    // while she is offline.
    let client = reqwest::Client::new();
    let users: Value = client
        .get(format!("{base}/users"))
        .bearer_auth(&bob_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let a = users
        .as_array()
        .unwrap()
        .iter()
        .find(|u| u["public_key"].as_str() == Some(alice.public_key_hex().as_str()))
        .expect("alice in /users");
    assert_eq!(a["online"].as_bool(), Some(false));
    assert!(
        a.get("status").is_none(),
        "offline user must show no status"
    );
}

/// One identity may hold a bounded number of sockets: the next upgrade is
/// refused before it opens, and a closed socket frees its slot.
#[tokio::test]
async fn sockets_per_identity_are_capped() {
    let (base, state, _guard) = start_hub().await;
    let id = Identity::generate();
    let token = authenticate(&base, &id).await;

    let mut open = Vec::new();
    for _ in 0..wavvon_hub::state::MAX_SOCKETS_PER_IDENTITY {
        open.push(connect_ws(&base, &token).await);
    }
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let refused = tokio_tungstenite::connect_async(&ws_url).await;
    match refused {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => {
            assert_eq!(resp.status(), 429)
        }
        other => panic!("expected a 429, got {:?}", other.map(|_| ())),
    }

    close_ws(open.pop().unwrap()).await;
    wait_for_sessions(
        &state,
        &id.public_key_hex(),
        wavvon_hub::state::MAX_SOCKETS_PER_IDENTITY - 1,
    )
    .await;
    // The registry entry goes with the socket's teardown, a beat after presence.
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    open.push(connect_ws(&base, &token).await);
}

/// A socket can open with a single-use ticket instead of the session token,
/// so the token never sits in a URL; a ticket works once.
#[tokio::test]
async fn a_ws_ticket_opens_one_socket() {
    let (base, _state, _guard) = start_hub().await;
    let id = Identity::generate();
    let token = authenticate(&base, &id).await;
    let client = reqwest::Client::new();
    let ticket: serde_json::Value = client
        .post(format!("{base}/ws/ticket"))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let ticket = ticket["ticket"].as_str().unwrap().to_string();
    let ws_base = base.replace("http://", "ws://");

    let (mut ws, _) = tokio_tungstenite::connect_async(format!("{ws_base}/ws?ticket={ticket}"))
        .await
        .expect("a fresh ticket opens a socket");
    let _ = ws.close(None).await;

    let reused = tokio_tungstenite::connect_async(format!("{ws_base}/ws?ticket={ticket}")).await;
    match reused {
        Err(tokio_tungstenite::tungstenite::Error::Http(resp)) => assert_eq!(resp.status(), 401),
        other => panic!(
            "a spent ticket must be refused, got {:?}",
            other.map(|_| ())
        ),
    }

    // Asking for a ticket needs a valid session.
    let refused = client
        .post(format!("{base}/ws/ticket"))
        .bearer_auth("not-a-token")
        .send()
        .await
        .unwrap();
    assert_eq!(refused.status(), 401);
}

/// The member list of everyone else drops a member who is gone, and keeps one
/// who only closed the app.
#[tokio::test]
async fn member_offline_says_when_the_member_is_gone() {
    let (base, _state, _guard) = start_hub().await;
    let owner = Identity::generate();
    let owner_token = authenticate(&base, &owner).await;
    let away = Identity::generate();
    let kicked = Identity::generate();
    let ws_away = connect_ws(&base, &authenticate(&base, &away).await).await;
    authenticate(&base, &kicked).await;
    let mut ws_owner = connect_ws(&base, &owner_token).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;

    drop(ws_away);
    let evt = wait_for_type(&mut ws_owner, "member_offline").await;
    assert_eq!(evt["public_key"], away.public_key_hex());
    assert!(evt.get("left").is_none(), "closing the app is not leaving");

    let resp = reqwest::Client::new()
        .post(format!("{base}/moderation/kick"))
        .bearer_auth(&owner_token)
        .json(&json!({ "target_public_key": kicked.public_key_hex() }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());
    let evt = wait_for_type(&mut ws_owner, "member_offline").await;
    assert_eq!(evt["public_key"], kicked.public_key_hex());
    assert_eq!(evt["left"], true);
}
