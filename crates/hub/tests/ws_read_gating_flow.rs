//! H1 regression: explicit WS `Subscribe` to a channel the caller can't
//! effectively READ_MESSAGES must be rejected, not silently subscribed.
//! See docs/docs/security-audit-2026-07-04.md H1.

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

/// Boot a real TCP listener on a random port and return the base URL.
/// Mirrors `screen_share_flow.rs`'s `start_hub` -- a real socket is needed
/// because `tokio_tungstenite` speaks actual TCP, unlike `wavvon_test_server`.
async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "ws-gate-test".to_string(),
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

/// Denies `permission` for `@everyone` on `channel_id` via the
/// channel-permission-overwrites admin route (§3.6).
async fn deny_everyone(base: &str, owner_token: &str, channel_id: &str, permission: &str) {
    let resp = reqwest::Client::new()
        .put(format!(
            "{base}/channels/{channel_id}/permissions/builtin-everyone"
        ))
        .bearer_auth(owner_token)
        .json(&json!({ "allow": [], "deny": [permission] }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

async fn send_message(base: &str, token: &str, channel_id: &str, content: &str) {
    let resp = reqwest::Client::new()
        .post(format!("{base}/channels/{channel_id}/messages"))
        .bearer_auth(token)
        .json(&json!({ "content": content }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success());
}

type WsSink = futures_util::stream::SplitSink<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
    TsMessage,
>;
type WsStream = futures_util::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
>;

/// Connect a WS client and return the split stream.
async fn connect_ws(base: &str, token: &str) -> (WsSink, WsStream) {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws.split()
}

async fn send_text(tx: &mut WsSink, msg: Value) {
    tx.send(TsMessage::Text(msg.to_string().into()))
        .await
        .unwrap();
}

/// Reads WS frames until one that isn't a connect-time housekeeping frame
/// (hello / presence) is found, or the timeout elapses.
async fn next_meaningful_frame(rx: &mut WsStream, timeout: std::time::Duration) -> Option<Value> {
    loop {
        let msg = match tokio::time::timeout(timeout, rx.next()).await {
            Ok(Some(Ok(m))) => m,
            _ => return None,
        };
        if let TsMessage::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            match v["type"].as_str() {
                Some("hello") | Some("member_online") | Some("member_offline") => continue,
                _ => return Some(v),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// A member denied `read_messages` on a channel sends an explicit
/// `Subscribe` for it -- the hub must reject the subscribe (no channel
/// data leaks) rather than silently adding it to the connection's
/// subscribed set.
#[tokio::test]
async fn subscribe_to_denied_channel_is_rejected_and_no_events_leak() {
    let (base, _state, _guard) = start_hub().await;

    let owner_id = Identity::generate();
    let member_id = Identity::generate();
    let owner_token = authenticate_http(&base, &owner_id).await;
    let member_token = authenticate_http(&base, &member_id).await;

    let secret = create_channel(&base, &owner_token, "secret").await;
    deny_everyone(&base, &owner_token, &secret.id, "messages.read").await;

    let (mut member_tx, mut member_rx) = connect_ws(&base, &member_token).await;

    // Explicit Subscribe to the hidden channel.
    send_text(
        &mut member_tx,
        json!({ "type": "subscribe", "channel_id": secret.id }),
    )
    .await;

    // The hub must respond with an error frame, not silently subscribe.
    let frame = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(15))
        .await
        .expect("expected an error frame for the denied subscribe");
    assert_eq!(frame["type"], "error");

    // Now the owner (admin) posts a message into the hidden channel. If the
    // Subscribe had gone through, the member would receive a `message`
    // event for it. It must not arrive within a generous timeout.
    send_message(&base, &owner_token, &secret.id, "should not leak").await;

    let leaked = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(2)).await;
    assert!(
        leaked.is_none(),
        "denied Subscribe must not receive channel events, got: {leaked:?}"
    );
}

/// Sanity check: a legitimate Subscribe to a readable channel still works
/// and delivers events (guards against over-tightening the gate).
#[tokio::test]
async fn subscribe_to_readable_channel_still_delivers_events() {
    let (base, _state, _guard) = start_hub().await;

    let owner_id = Identity::generate();
    let member_id = Identity::generate();
    let owner_token = authenticate_http(&base, &owner_id).await;
    let member_token = authenticate_http(&base, &member_id).await;

    let open = create_channel(&base, &owner_token, "open").await;

    let (mut member_tx, mut member_rx) = connect_ws(&base, &member_token).await;
    send_text(
        &mut member_tx,
        json!({ "type": "subscribe", "channel_id": open.id }),
    )
    .await;

    send_message(&base, &owner_token, &open.id, "hello everyone").await;

    let frame = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(15))
        .await
        .expect("expected the chat message to be delivered");
    assert_eq!(frame["type"], "message");
    assert_eq!(frame["channel_id"], open.id);
}

// ---------------------------------------------------------------------------
// ping / pong — the round-trip probe behind the client's latency readout
// ---------------------------------------------------------------------------

/// Echoed verbatim and with no hub-side state, so the client can time the
/// round trip against its own clock. The nonce matters: a hub that replied
/// with anything else would let a client pair a reply with the wrong probe and
/// report a latency it never measured.
#[tokio::test]
async fn ping_is_answered_with_the_same_nonce() {
    let (base, _state, _guard) = start_hub().await;
    let member = Identity::generate();
    let token = authenticate_http(&base, &member).await;
    let (mut tx, mut rx) = connect_ws(&base, &token).await;

    send_text(
        &mut tx,
        json!({ "type": "ping", "nonce": 1_787_000_000_123i64 }),
    )
    .await;

    let frame = next_meaningful_frame(&mut rx, std::time::Duration::from_secs(5))
        .await
        .expect("a pong should arrive");
    assert_eq!(frame["type"], "pong");
    assert_eq!(frame["nonce"], 1_787_000_000_123i64);
}

/// Two probes in flight at once come back distinguishable and in order. A
/// client sampling every couple of seconds on a slow link will have overlapping
/// probes, and pairing them up is the whole point of carrying a nonce.
#[tokio::test]
async fn concurrent_pings_come_back_distinguishable() {
    let (base, _state, _guard) = start_hub().await;
    let member = Identity::generate();
    let token = authenticate_http(&base, &member).await;
    let (mut tx, mut rx) = connect_ws(&base, &token).await;

    send_text(&mut tx, json!({ "type": "ping", "nonce": 11 })).await;
    send_text(&mut tx, json!({ "type": "ping", "nonce": 22 })).await;

    let mut seen = Vec::new();
    for _ in 0..2 {
        let frame = next_meaningful_frame(&mut rx, std::time::Duration::from_secs(5))
            .await
            .expect("both pongs should arrive");
        assert_eq!(frame["type"], "pong");
        seen.push(frame["nonce"].as_i64().unwrap());
    }
    assert_eq!(seen, vec![11, 22]);
}

/// A negative nonce is still echoed rather than rejected or clamped: the hub
/// treats it as opaque, which is what lets a client use whatever clock or
/// counter it likes.
#[tokio::test]
async fn ping_nonce_is_opaque_to_the_hub() {
    let (base, _state, _guard) = start_hub().await;
    let member = Identity::generate();
    let token = authenticate_http(&base, &member).await;
    let (mut tx, mut rx) = connect_ws(&base, &token).await;

    send_text(&mut tx, json!({ "type": "ping", "nonce": -7 })).await;

    let frame = next_meaningful_frame(&mut rx, std::time::Duration::from_secs(5))
        .await
        .expect("a pong should arrive");
    assert_eq!(frame["nonce"], -7);
}

/// Lists the channels the token's owner can see.
async fn list_channels(base: &str, token: &str) -> Vec<ChannelResponse> {
    reqwest::Client::new()
        .get(format!("{base}/channels"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// The split that must not be got wrong (permissions.md §3, Voice).
///
/// A channel denied `read_messages` but still carrying `voice.join` is a
/// channel you may talk in and not read. It has to reach the channel list or
/// the permission is inert and nothing renders — and it must never be
/// auto-subscribed, or the messages ride the socket to someone with no right
/// to them.
///
/// Both halves are asserted here on purpose: widening the WS side to match
/// the list side is the plausible mistake, and it is silent, because nobody
/// inspects the events they should not have received.
#[tokio::test]
async fn a_talk_only_channel_is_listed_but_never_auto_subscribed() {
    let (base, _state, _guard) = start_hub().await;

    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let channel = create_channel(&base, &owner_token, "talk-only").await;
    deny_everyone(&base, &owner_token, &channel.id, "messages.read").await;

    // Listed: `voice.join` is seeded on builtin-everyone and nothing denied
    // it here, so the channel is still reachable for joining.
    let listed = list_channels(&base, &member_token).await;
    assert!(
        listed.iter().any(|c| c.id == channel.id),
        "a channel the member may join must still be listed"
    );

    // Not subscribed: the member's socket must stay silent when a message
    // lands in it.
    let (_tx, mut rx) = connect_ws(&base, &member_token).await;
    send_message(&base, &owner_token, &channel.id, "members only").await;

    let leaked = next_meaningful_frame(&mut rx, std::time::Duration::from_millis(600)).await;
    assert!(
        leaked.is_none(),
        "talk-only channel leaked a frame over the socket: {leaked:?}"
    );
}

/// The opposite direction of the same independence: deny `voice.join` and
/// leave `read_messages`, and the channel is a normal readable channel that
/// happens to be closed for voice. It must still be listed — on the read
/// condition this time — and its messages must still arrive.
#[tokio::test]
async fn denying_voice_join_leaves_the_text_channel_working() {
    let (base, _state, _guard) = start_hub().await;

    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let channel = create_channel(&base, &owner_token, "no-voice").await;
    deny_everyone(&base, &owner_token, &channel.id, "voice.join").await;

    let listed = list_channels(&base, &member_token).await;
    assert!(
        listed.iter().any(|c| c.id == channel.id),
        "denying voice must not hide the text"
    );

    let (_tx, mut rx) = connect_ws(&base, &member_token).await;
    send_message(&base, &owner_token, &channel.id, "still readable").await;

    let frame = next_meaningful_frame(&mut rx, std::time::Duration::from_secs(15))
        .await
        .expect("a readable channel must still deliver its messages");
    assert_eq!(frame["type"], "message");
    assert_eq!(frame["channel_id"], channel.id);
}

/// Reads frames until one of `want` arrives, or the timeout elapses. Returns
/// the frame's type so a caller can assert which of two outcomes happened.
async fn next_frame_of(
    rx: &mut WsStream,
    want: &[&str],
    timeout: std::time::Duration,
) -> Option<Value> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(std::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let frame = next_meaningful_frame(rx, remaining).await?;
        if want.contains(&frame["type"].as_str().unwrap_or_default()) {
            return Some(frame);
        }
    }
}

/// The gate itself. Voice admission used to *be* read admission, so the only
/// way to keep someone out of a call was to hide the channel — which took the
/// text with it. These are the two cases that were not expressible before.
#[tokio::test]
async fn voice_admission_is_independent_of_read_in_both_directions() {
    let (base, _state, _guard) = start_hub().await;

    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;

    // A lobby anyone may talk in that carries no readable text.
    let lobby = create_channel(&base, &owner_token, "lobby").await;
    deny_everyone(&base, &owner_token, &lobby.id, "messages.read").await;

    let talker = Identity::generate();
    let talker_token = authenticate_http(&base, &talker).await;
    let (mut tx, mut rx) = connect_ws(&base, &talker_token).await;
    send_text(
        &mut tx,
        json!({ "type": "voice_join", "channel_id": lobby.id, "udp_port": 0 }),
    )
    .await;
    let frame = next_frame_of(
        &mut rx,
        &["voice_joined", "error"],
        std::time::Duration::from_secs(15),
    )
    .await
    .expect("the hub answered neither way");
    assert_eq!(
        frame["type"], "voice_joined",
        "no read must not mean no voice: {frame:?}"
    );

    // A channel everyone reads and posts in, where only a role may join.
    let raid = create_channel(&base, &owner_token, "raid").await;
    deny_everyone(&base, &owner_token, &raid.id, "voice.join").await;

    let reader = Identity::generate();
    let reader_token = authenticate_http(&base, &reader).await;
    let (mut tx2, mut rx2) = connect_ws(&base, &reader_token).await;
    send_text(
        &mut tx2,
        json!({ "type": "voice_join", "channel_id": raid.id, "udp_port": 0 }),
    )
    .await;
    let frame = next_frame_of(
        &mut rx2,
        &["voice_joined", "error"],
        std::time::Duration::from_secs(15),
    )
    .await
    .expect("the hub answered neither way");
    assert_eq!(
        frame["type"], "error",
        "denying voice.join must keep them out of the call: {frame:?}"
    );
    assert_eq!(frame["context"], "voice_join");
}

/// #319: revoking read on a channel reaches a socket already subscribed to it.
/// The socket stays open (a permission tweak must not drop everyone's calls)
/// but stops receiving the channel.
#[tokio::test]
async fn revoking_read_reaches_an_open_socket() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member_token = authenticate_http(&base, &Identity::generate()).await;
    let room = create_channel(&base, &owner_token, "soon-private").await;

    let (mut member_tx, mut member_rx) = connect_ws(&base, &member_token).await;
    send_text(
        &mut member_tx,
        json!({ "type": "subscribe", "channel_id": room.id }),
    )
    .await;
    send_message(&base, &owner_token, &room.id, "before").await;
    let first = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(15))
        .await
        .expect("the channel is readable at first");
    assert_eq!(first["type"], "message");

    deny_everyone(&base, &owner_token, &room.id, "messages.read").await;
    let notice = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(5))
        .await
        .expect("the socket is told its access changed");
    assert_eq!(notice["type"], "access_changed");

    send_message(&base, &owner_token, &room.id, "after").await;
    let leaked = next_meaningful_frame(&mut member_rx, std::time::Duration::from_secs(2)).await;
    assert!(
        leaked.is_none(),
        "a revoked channel kept flowing: {leaked:?}"
    );
}

/// Moderates `member` while they sit in a voice room, then checks they are out
/// of the room and that the same socket still answers.
async fn moderated_in_voice(path: impl Fn(&str) -> String, body_key: &str) {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;
    let room = create_channel(&base, &owner_token, "room").await;

    let (mut tx, mut rx) = connect_ws(&base, &member_token).await;
    send_text(
        &mut tx,
        json!({ "type": "voice_join", "channel_id": room.id, "udp_port": 0 }),
    )
    .await;
    let joined = next_frame_of(
        &mut rx,
        &["voice_joined", "error"],
        std::time::Duration::from_secs(15),
    )
    .await
    .expect("the hub answered neither way");
    assert_eq!(joined["type"], "voice_joined", "{joined:?}");

    let r = reqwest::Client::new()
        .post(format!("{base}{}", path(&room.id)))
        .bearer_auth(&owner_token)
        .json(&json!({ body_key: member.public_key_hex(), "reason": "test" }))
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "{}", r.status());

    let pk = member.public_key_hex();
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        let present = state
            .voice_channels
            .read()
            .await
            .get(&room.id)
            .is_some_and(|p| p.contains_key(&pk));
        if !present {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the member stayed in the voice room"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }

    send_text(&mut tx, json!({ "type": "ping", "nonce": 7 })).await;
    let pong = next_frame_of(&mut rx, &["pong"], std::time::Duration::from_secs(5)).await;
    assert!(pong.is_some(), "the member's socket was closed");
}

/// #490: a voice mute takes the member out of voice and nothing else. It used
/// to close every socket of theirs, disconnecting them from the whole hub.
#[tokio::test(flavor = "multi_thread")]
async fn a_voice_mute_leaves_the_socket_open() {
    moderated_in_voice(|_| "/moderation/voice-mutes".into(), "target_public_key").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_voice_mute_leaves_the_socket_open() {
    moderated_in_voice(|ch| format!("/channels/{ch}/voice-mutes"), "pubkey").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_channel_ban_leaves_the_socket_open() {
    moderated_in_voice(|ch| format!("/channels/{ch}/bans"), "pubkey").await;
}

/// #489: a voice kick takes the member out of one room and nothing else. The
/// socket stays open, the member is told, and may rejoin at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_voice_kick_leaves_the_room_and_keeps_the_member() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let pk = member.public_key_hex();
    let member_token = authenticate_http(&base, &member).await;
    let room = create_channel(&base, &owner_token, "room").await;
    let client = reqwest::Client::new();
    let kick_url = format!("{base}/channels/{}/voice-kick/{pk}", room.id);

    let absent = client
        .post(&kick_url)
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(absent, 409, "nobody in the room to kick");

    let (mut tx, mut rx) = connect_ws(&base, &member_token).await;
    let join = json!({ "type": "voice_join", "channel_id": room.id, "udp_port": 0 });
    send_text(&mut tx, join.clone()).await;
    let joined = next_frame_of(
        &mut rx,
        &["voice_joined", "error"],
        std::time::Duration::from_secs(15),
    )
    .await
    .expect("the hub answered neither way");
    assert_eq!(joined["type"], "voice_joined", "{joined:?}");

    let self_kick = client
        .post(&kick_url)
        .bearer_auth(&member_token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(self_kick, 403, "a voice kick needs voice.kick");

    let r = client
        .post(&kick_url)
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 204);

    let kicked = next_frame_of(
        &mut rx,
        &["voice_kicked"],
        std::time::Duration::from_secs(5),
    )
    .await
    .expect("the member was not told");
    assert_eq!(kicked["channel_id"], room.id.as_str());
    assert!(
        !state
            .voice_channels
            .read()
            .await
            .get(&room.id)
            .is_some_and(|p| p.contains_key(&pk)),
        "the member stayed in the voice room"
    );

    send_text(&mut tx, join).await;
    let rejoined = next_frame_of(
        &mut rx,
        &["voice_joined", "error"],
        std::time::Duration::from_secs(15),
    )
    .await
    .expect("the hub answered neither way");
    assert_eq!(
        rejoined["type"], "voice_joined",
        "a voice kick is not a ban: {rejoined:?}"
    );
}
