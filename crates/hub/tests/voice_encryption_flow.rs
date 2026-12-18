use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TsMessage;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

// ---------------------------------------------------------------------------
// Test harness
// ---------------------------------------------------------------------------

async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "voice-enc-test".to_string(),
        ..common::base_state(db)
    });

    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    (url, state, guard)
}

async fn authenticate_http(base: &str, identity: &Identity) -> String {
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

    let challenge_bytes = hex::decode(&resp.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let verify: VerifyResponse = client
        .post(format!("{base}/auth/verify"))
        .json(&json!({
            "public_key": pub_key,
            "challenge": resp.challenge,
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

/// One device per identity for the whole test binary: the record a join
/// carries and the id a key bundle is addressed to must agree.
fn device_of(identity: &Identity) -> (Value, String) {
    use std::collections::HashMap;
    use std::sync::{Mutex, OnceLock};
    static DEVICES: OnceLock<Mutex<HashMap<String, (Value, String)>>> = OnceLock::new();
    let mut map = DEVICES.get_or_init(Default::default).lock().unwrap();
    map.entry(identity.public_key_hex())
        .or_insert_with(|| {
            let master = identity.master().unwrap();
            let dev = crate::device_keys_flow::device(
                &master,
                crate::device_keys_flow::same_key(identity),
                "test",
            );
            let record = dev.record(&master, crate::device_keys_flow::T0);
            (serde_json::to_value(record).unwrap(), dev.device_id)
        })
        .clone()
}

fn join_msg(identity: &Identity, channel_id: &str) -> Value {
    json!({
        "type": "voice_join",
        "channel_id": channel_id,
        "udp_port": 0,
        "device_record": device_of(identity).0,
    })
}

async fn create_channel(base: &str, token: &str, name: &str) -> ChannelResponse {
    reqwest::Client::new()
        .post(format!("{base}/channels"))
        .bearer_auth(token)
        .json(&json!({ "name": name, "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

type WsSink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    TsMessage,
>;
type WsStream = futures_util::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

async fn connect_ws(base: &str, token: &str) -> (WsSink, WsStream) {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws.split()
}

async fn send_ws(tx: &mut WsSink, msg: Value) {
    tx.send(TsMessage::Text(msg.to_string())).await.unwrap();
}

/// Wait for a WS message with the given `type` field, discarding others.
/// Panics if the timeout (5 s) is exceeded.
async fn next_msg_of_type(rx: &mut WsStream, msg_type: &str) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match rx.next().await {
                Some(Ok(TsMessage::Text(raw))) => {
                    let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                    if v.get("type").and_then(|t| t.as_str()) == Some(msg_type) {
                        return v;
                    }
                }
                Some(Ok(_)) => continue,
                _ => panic!("WS stream closed before receiving {msg_type}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{msg_type} not received within 5 s"))
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A sends a VoiceKeyOffer bundle for B.  Verify B's WS receives
/// `voice_key_received` with the correct `from_pubkey`.
#[tokio::test]
async fn key_offer_routed_to_recipient() {
    let (base, _state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let token_a = authenticate_http(&base, &id_a).await;
    let token_b = authenticate_http(&base, &id_b).await;

    let ch = create_channel(&base, &token_a, "enc-ch1").await;

    // Connect both users.
    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    let (mut tx_b, mut rx_b) = connect_ws(&base, &token_b).await;

    // Both join voice, and both are in the room before A offers: a key is
    // relayed only between participants.
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_a, "voice_joined").await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_b, "voice_joined").await;

    // A sends a key bundle for B.
    send_ws(
        &mut tx_a,
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{
                "recipient_pubkey": id_b.public_key_hex(),
                "recipient_device_id": device_of(&id_b).1,
                "ciphertext_hex": "deadbeef",
                "nonce_hex": "cafebabe"
            }]
        }),
    )
    .await;

    // B should receive voice_key_received.
    let msg = next_msg_of_type(&mut rx_b, "voice_key_received").await;

    assert_eq!(
        msg["from_pubkey"].as_str().unwrap(),
        id_a.public_key_hex(),
        "from_pubkey must match A's public key"
    );
    assert_eq!(
        msg["ciphertext_hex"].as_str().unwrap(),
        "deadbeef",
        "ciphertext must be forwarded verbatim"
    );
    assert_eq!(
        msg["nonce_hex"].as_str().unwrap(),
        "cafebabe",
        "nonce must be forwarded verbatim"
    );
    assert_eq!(msg["channel_id"].as_str().unwrap(), ch.id);
}

/// When B joins after A is already in voice, A should receive a
/// `voice_key_request` carrying B's pubkey and sender_id.
#[tokio::test]
async fn voice_join_sends_key_request_to_existing_participants() {
    let (base, _state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let token_a = authenticate_http(&base, &id_a).await;
    let token_b = authenticate_http(&base, &id_b).await;

    let ch = create_channel(&base, &token_a, "enc-ch2").await;

    // A joins first and starts listening.
    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    // Consume voice_joined for A so we don't pick it up as a key_request.
    next_msg_of_type(&mut rx_a, "voice_joined").await;

    // B connects and joins voice.
    let (mut tx_b, _rx_b) = connect_ws(&base, &token_b).await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;

    // A's connection should receive voice_key_request.
    let msg = next_msg_of_type(&mut rx_a, "voice_key_request").await;

    assert_eq!(
        msg["new_pubkey"].as_str().unwrap(),
        id_b.public_key_hex(),
        "new_pubkey must be B's public key"
    );
    assert_eq!(msg["channel_id"].as_str().unwrap(), ch.id);
}

/// Sending a VoiceKeyOffer for an unknown recipient must not return an error
/// and must not crash the handler.
#[tokio::test]
async fn key_offer_unknown_recipient_is_silently_dropped() {
    let (base, _state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let token_a = authenticate_http(&base, &id_a).await;
    let ch = create_channel(&base, &token_a, "enc-ch3").await;

    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    next_msg_of_type(&mut rx_a, "voice_joined").await;

    // Send a bundle for a pubkey that has no WS connection.
    let unknown_pk = "0".repeat(64);
    send_ws(
        &mut tx_a,
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{
                "recipient_pubkey": unknown_pk,
                "recipient_device_id": "00".repeat(16),
                "ciphertext_hex": "aabbcc",
                "nonce_hex": "112233"
            }]
        }),
    )
    .await;

    // The connection must remain alive — we can still receive voice_joined
    // (already consumed) so we just verify no error arrives within 1 s.
    // `while let Some(Ok(TsMessage::Text(_)))` used to bound this loop, which
    // made a WebSocket **control** frame end it: the pattern fails to match, the
    // async block completes, and the timeout below never fires, so the test
    // reports "the hub sent something" when what arrived was the hub's own
    // keepalive Ping. Passed locally and failed in CI, where the ping lands
    // inside the 500 ms window. Same shape as the `moderation_flow` flake.
    let no_error = tokio::time::timeout(std::time::Duration::from_millis(500), async {
        while let Some(Ok(frame)) = rx_a.next().await {
            let TsMessage::Text(raw) = frame else {
                // Ping/Pong/Binary are protocol traffic, not an answer.
                continue;
            };
            let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
            if v.get("type").and_then(|t| t.as_str()) == Some("error") {
                panic!("unexpected error from hub: {v}");
            }
        }
    })
    .await;

    // Timeout is expected (no messages) — that is the success case.
    assert!(
        no_error.is_err(),
        "expected timeout (no messages), not a hub error"
    );
}

/// After A voice-joins and B sends a VoiceKeyOffer for A, the `voice_key_received`
/// delivered to A must carry a non-zero `from_sender_id` matching B's assigned ID.
#[tokio::test]
async fn sender_id_present_in_key_received() {
    let (base, state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();

    let token_a = authenticate_http(&base, &id_a).await;
    let token_b = authenticate_http(&base, &id_b).await;

    let ch = create_channel(&base, &token_a, "enc-ch4").await;

    // A joins first.
    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    next_msg_of_type(&mut rx_a, "voice_joined").await;

    // B joins second.
    let (mut tx_b, _rx_b) = connect_ws(&base, &token_b).await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;

    let (st, ch_id, b_pk) = (&state, &ch.id, &id_b.public_key_hex());
    common::eventually("B has a sender_id after voice join", || async move {
        st.voice_sender_ids
            .read()
            .await
            .get(ch_id)
            .is_some_and(|m| m.contains_key(b_pk))
    })
    .await;

    // Read B's assigned sender_id from state.
    let b_sender_id = state
        .voice_sender_ids
        .read()
        .await
        .get(&ch.id)
        .and_then(|m| m.get(&id_b.public_key_hex()))
        .copied()
        .expect("B must have a sender_id after voice join");

    // B sends a key bundle for A.
    send_ws(
        &mut tx_b,
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{
                "recipient_pubkey": id_a.public_key_hex(),
                "recipient_device_id": device_of(&id_a).1,
                "ciphertext_hex": "11223344",
                "nonce_hex": "aabbccdd"
            }]
        }),
    )
    .await;

    // A receives voice_key_received.
    let msg = next_msg_of_type(&mut rx_a, "voice_key_received").await;

    let received_sender_id = msg["from_sender_id"]
        .as_u64()
        .expect("from_sender_id must be a number") as u16;

    assert_eq!(
        received_sender_id, b_sender_id,
        "from_sender_id in voice_key_received must match B's assigned sender_id"
    );
}

/// Two sessions of one pubkey, and the one that stays gets the key.
///
/// Registration used to be one sender per pubkey: the newer socket
/// overwrote the older, and then the *older* socket's disconnect cleanup
/// removed the entry the newer one had just written. Whoever was left was
/// registered nowhere, and a targeted message to them went into the void
/// with nothing reporting it — for voice that is no sender key, so every
/// datagram is dropped at the key lookup and the call is silent while the
/// roster, the transport and the relay all look perfect. Two tabs, a paired
/// device, or the overlap of an ordinary reconnect is enough to arrange it.
#[tokio::test]
async fn a_closed_second_session_does_not_unregister_the_first() {
    let (base, state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let token_a = authenticate_http(&base, &id_a).await;
    let token_b = authenticate_http(&base, &id_b).await;
    let ch = create_channel(&base, &token_a, "enc-two-sessions").await;

    // A's real session, and then a second one — the shape of a second tab, or
    // of the invite-minting context the browser suite opens with the owner's
    // own saved session.
    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    let (_tx_a2, rx_a2) = connect_ws(&base, &token_a).await;

    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    // Wait for the join to land before the second session goes away, so the
    // ordering under test is "registered, then a sibling disconnects".
    let _ = next_msg_of_type(&mut rx_a, "voice_joined").await;

    // The second session leaves. Dropping both halves closes the socket.
    drop(rx_a2);
    drop(_tx_a2);
    // Until the hub has torn the second session down, the test would pass
    // without exercising anything.
    let (st, a_pk) = (&state, &id_a.public_key_hex());
    common::eventually("the second session of A is torn down", || async move {
        st.online_users.read().await.get(a_pk).copied() == Some(1)
    })
    .await;

    let (mut tx_b, _rx_b) = connect_ws(&base, &token_b).await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;
    send_ws(
        &mut tx_b,
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{
                "recipient_pubkey": id_a.public_key_hex(),
                "recipient_device_id": device_of(&id_a).1,
                "ciphertext_hex": "aabb",
                "nonce_hex": "ccdd"
            }]
        }),
    )
    .await;

    let msg = next_msg_of_type(&mut rx_a, "voice_key_received").await;
    assert_eq!(
        msg["from_pubkey"].as_str().unwrap(),
        id_b.public_key_hex(),
        "the surviving session must still receive keys addressed to its pubkey"
    );
}

/// Both live sessions of one pubkey get the bundle.
///
/// The hub cannot tell which of a user's sockets is the one in voice, so it
/// tells all of them; a client with no voice session ignores it. Picking one
/// would be a guess, and the guess is what silenced people.
#[tokio::test]
async fn a_key_offer_reaches_every_live_session_of_the_recipient() {
    let (base, _state, _guard) = start_hub().await;

    let id_a = Identity::generate();
    let id_b = Identity::generate();
    let token_a = authenticate_http(&base, &id_a).await;
    let token_b = authenticate_http(&base, &id_b).await;
    let ch = create_channel(&base, &token_a, "enc-fanout").await;

    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    let (_tx_a2, mut rx_a2) = connect_ws(&base, &token_a).await;
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_a, "voice_joined").await;

    let (mut tx_b, mut rx_b) = connect_ws(&base, &token_b).await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_b, "voice_joined").await;
    send_ws(
        &mut tx_b,
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{
                "recipient_pubkey": id_a.public_key_hex(),
                "recipient_device_id": device_of(&id_a).1,
                "ciphertext_hex": "0101",
                "nonce_hex": "0202"
            }]
        }),
    )
    .await;

    for rx in [&mut rx_a, &mut rx_a2] {
        let msg = next_msg_of_type(rx, "voice_key_received").await;
        assert_eq!(msg["ciphertext_hex"].as_str().unwrap(), "0101");
    }
}

/// #318: a key offer is relayed only from someone in the call, so nobody
/// outside it can queue bundles into a member's socket.
#[tokio::test]
async fn a_key_offer_from_outside_the_call_is_dropped() {
    let (base, _state, _guard) = start_hub().await;
    let id_a = Identity::generate();
    let token_a = authenticate_http(&base, &id_a).await;
    let id_b = Identity::generate();
    let token_b = authenticate_http(&base, &id_b).await;
    let ch = create_channel(&base, &token_a, "enc-gate").await;

    let (mut tx_a, mut rx_a) = connect_ws(&base, &token_a).await;
    send_ws(&mut tx_a, join_msg(&id_a, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_a, "voice_joined").await;

    let (mut tx_b, mut rx_b) = connect_ws(&base, &token_b).await;
    let offer = |hex: &str| {
        json!({
            "type": "voice_key_offer",
            "channel_id": ch.id,
            "bundles": [{ "recipient_pubkey": id_a.public_key_hex(),
                "recipient_device_id": device_of(&id_a).1, "ciphertext_hex": hex, "nonce_hex": "02" }]
        })
    };
    send_ws(&mut tx_b, offer("aa")).await;
    send_ws(&mut tx_b, join_msg(&id_b, &ch.id)).await;
    let _ = next_msg_of_type(&mut rx_b, "voice_joined").await;
    send_ws(&mut tx_b, offer("bb")).await;

    let msg = next_msg_of_type(&mut rx_a, "voice_key_received").await;
    assert_eq!(
        msg["ciphertext_hex"], "bb",
        "the offer sent from outside never arrived"
    );
}
