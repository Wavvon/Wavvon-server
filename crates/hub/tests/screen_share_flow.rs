use std::sync::Arc;

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TsMessage;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

/// Boot a real TCP listener on a random port and return the base URL.
use crate::common;

async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "ss-test".to_string(),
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
        .json(&json!({ "name": name }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Connect a WS client and return the split stream.
async fn connect_ws(
    base: &str,
    token: &str,
) -> (
    futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        TsMessage,
    >,
    futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws.split()
}

async fn send_text(
    tx: &mut futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        TsMessage,
    >,
    msg: Value,
) {
    tx.send(TsMessage::Text(msg.to_string().into()))
        .await
        .unwrap();
}

async fn next_text(
    rx: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) -> Value {
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(15), rx.next())
            .await
            .expect("timed out waiting for WS message")
            .unwrap()
            .unwrap();
        if let TsMessage::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            // Skip hello and presence frames the hub broadcasts on connect/disconnect.
            match v["type"].as_str() {
                Some("hello") | Some("member_online") | Some("member_offline") => continue,
                _ => {}
            }
            return v;
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

/// Happy path: sharer sends start + stop; viewer is told of both.
#[tokio::test]
async fn screen_share_start_stop_fan_out() {
    let (base, _state, _guard) = start_hub().await;

    let sharer_id = Identity::generate();
    let viewer_id = Identity::generate();

    let sharer_token = authenticate_http(&base, &sharer_id).await;
    let viewer_token = authenticate_http(&base, &viewer_id).await;

    let ch = create_channel(&base, &sharer_token, "general").await;

    // Connect both
    let (mut sharer_tx, _sharer_rx) = connect_ws(&base, &sharer_token).await;
    let (mut viewer_tx, mut viewer_rx) = connect_ws(&base, &viewer_token).await;

    // Viewer subscribes first
    send_text(
        &mut viewer_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;

    // Sharer subscribes too (so chat events reach them) then starts the share
    send_text(
        &mut sharer_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    send_text(
        &mut sharer_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "stream-1",
            "kind": "screen",
            "mime": "video/webm;codecs=vp8,opus",
            "has_audio": true,
        }),
    )
    .await;

    // Viewer should receive screen_share_started
    let started = next_text(&mut viewer_rx).await;
    assert_eq!(started["type"], "screen_share_started");
    assert_eq!(started["stream_id"], "stream-1");
    assert_eq!(started["kind"], "screen");
    assert_eq!(started["has_audio"], true);

    // Sharer sends stop
    send_text(
        &mut sharer_tx,
        json!({
            "type": "screen_share_stop",
            "channel_id": ch.id,
            "stream_id": "stream-1",
        }),
    )
    .await;

    let stopped = next_text(&mut viewer_rx).await;
    assert_eq!(stopped["type"], "screen_share_stopped");
    assert_eq!(stopped["stream_id"], "stream-1");
}

/// Co-op multi-stream: multiple users can share simultaneously in the same channel.
/// Each gets their own slot keyed by (channel_id, pubkey); a viewer sees both.
#[tokio::test]
async fn multiple_concurrent_sharers_allowed() {
    let (base, _state, _guard) = start_hub().await;

    let alice = Identity::generate();
    let bob = Identity::generate();
    let viewer_id = Identity::generate();

    let alice_token = authenticate_http(&base, &alice).await;
    let bob_token = authenticate_http(&base, &bob).await;
    let viewer_token = authenticate_http(&base, &viewer_id).await;

    let ch = create_channel(&base, &alice_token, "general").await;

    let (mut alice_tx, _alice_rx) = connect_ws(&base, &alice_token).await;
    let (mut bob_tx, _bob_rx) = connect_ws(&base, &bob_token).await;
    let (mut viewer_tx, mut viewer_rx) = connect_ws(&base, &viewer_token).await;

    send_text(
        &mut viewer_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;

    // Alice starts sharing
    send_text(
        &mut alice_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    send_text(
        &mut alice_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "alice-stream",
            "kind": "screen",
            "mime": "video/webm",
            "has_audio": false,
        }),
    )
    .await;

    // Viewer sees Alice start
    let alice_start = next_text(&mut viewer_rx).await;
    assert_eq!(alice_start["type"], "screen_share_started");
    assert_eq!(alice_start["stream_id"], "alice-stream");

    // Bob subscribes and starts sharing in the same channel — must succeed
    send_text(
        &mut bob_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    send_text(
        &mut bob_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "bob-stream",
            "kind": "screen",
            "mime": "video/webm",
            "has_audio": false,
        }),
    )
    .await;

    // Viewer sees Bob start — no error expected
    let bob_start = next_text(&mut viewer_rx).await;
    assert_eq!(
        bob_start["type"], "screen_share_started",
        "Bob should be allowed to share alongside Alice"
    );
    assert_eq!(bob_start["stream_id"], "bob-stream");
}

/// Wait for a text frame of the given `type`, skipping everything else.
async fn wait_for_type(
    rx: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    ty: &str,
) -> Value {
    loop {
        let v = next_text(rx).await;
        if v["type"] == ty {
            return v;
        }
    }
}

async fn revoke_from_everyone(state: &AppState, perm: &str) {
    sqlx::query(
        "DELETE FROM role_permissions WHERE role_id = 'builtin-everyone' AND permission = $1",
    )
    .bind(perm)
    .execute(&state.db)
    .await
    .unwrap();
}

/// `voice.screen_share` is its own grant (#277): revoked from @everyone, a
/// member who may still join voice is refused a share, and nobody sees it.
#[tokio::test]
async fn screen_share_needs_its_own_permission() {
    let (base, state, _guard) = start_hub().await;
    // The owner bypasses every check, so the act is a second member's.
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let ch = create_channel(&base, &owner_token, "general").await;
    let sharer_token = authenticate_http(&base, &Identity::generate()).await;
    revoke_from_everyone(&state, "voice.screen_share").await;

    let (mut tx, mut rx) = connect_ws(&base, &sharer_token).await;
    send_text(&mut tx, json!({ "type": "subscribe", "channel_id": ch.id })).await;
    send_text(
        &mut tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "s-denied",
            "kind": "screen",
            "mime": "video/webm",
            "has_audio": false,
        }),
    )
    .await;

    let err = wait_for_type(&mut rx, "error").await;
    assert_eq!(err["context"], "screen_share_start");
    assert!(state.screen_shares.read().await.is_empty());
}

/// `voice.camera` likewise (#277): in the call, but refused a camera.
#[tokio::test]
async fn camera_needs_its_own_permission() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let room: ChannelResponse = reqwest::Client::new()
        .post(format!("{base}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "room", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = authenticate_http(&base, &Identity::generate()).await;
    revoke_from_everyone(&state, "voice.camera").await;

    let (mut tx, mut rx) = connect_ws(&base, &token).await;
    send_text(
        &mut tx,
        json!({ "type": "voice_join", "channel_id": room.id, "udp_port": 0 }),
    )
    .await;
    wait_for_type(&mut rx, "voice_joined").await;
    send_text(
        &mut tx,
        json!({ "type": "video_enable", "channel_id": room.id }),
    )
    .await;

    let err = wait_for_type(&mut rx, "error").await;
    assert_eq!(err["context"], "video_enable");
    assert!(state
        .video_channels
        .read()
        .await
        .get(&room.id)
        .is_none_or(|set| set.is_empty()));
}

/// #278: a hub caps the quality a share may declare. The cap is public on
/// `/info`, a share above it is refused, one within it or declaring nothing
/// (an older client) goes ahead.
#[tokio::test]
async fn stream_limits_are_public_and_enforced() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let ch = create_channel(&base, &owner_token, "general").await;
    let http = reqwest::Client::new();

    let res = http
        .patch(format!("{base}/hub"))
        .bearer_auth(&owner_token)
        .json(&json!({ "stream_limits": { "max_height": 1080, "max_fps": 60 } }))
        .send()
        .await
        .unwrap();
    assert!(res.status().is_success(), "{}", res.status());
    let info: Value = http
        .get(format!("{base}/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        info["stream_limits"],
        json!({ "max_height": 1080, "max_fps": 60 })
    );

    let token = authenticate_http(&base, &Identity::generate()).await;
    let (mut tx, mut rx) = connect_ws(&base, &token).await;
    let start = |id: &str, extra: Value| {
        let mut m = json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": id,
            "kind": "screen",
            "mime": "video/webm",
            "has_audio": false,
        });
        m.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        m
    };

    send_text(&mut tx, start("s-4k", json!({ "height": 2160, "fps": 60 }))).await;
    let err = wait_for_type(&mut rx, "error").await;
    assert_eq!(err["context"], "screen_share_start");
    assert!(state.screen_shares.read().await.is_empty());

    send_text(&mut tx, start("s-ok", json!({ "height": 1080, "fps": 60 }))).await;
    send_text(&mut tx, start("s-old", json!({}))).await;
    let st = &state;
    common::eventually("both shares registered", || async move {
        let shares = st.screen_shares.read().await;
        let streams: Vec<&String> = shares.values().flat_map(|a| a.streams.keys()).collect();
        streams.iter().any(|s| *s == "s-ok") && streams.iter().any(|s| *s == "s-old")
    })
    .await;
    let shares = state.screen_shares.read().await;
    let streams: Vec<&String> = shares.values().flat_map(|a| a.streams.keys()).collect();
    assert!(streams.iter().any(|s| *s == "s-ok"), "{streams:?}");
    assert!(streams.iter().any(|s| *s == "s-old"), "{streams:?}");
}

/// #296: video signaling is relayed only between members of the voice call,
/// and an offer only from someone whose camera is on.
#[tokio::test]
async fn video_offers_need_the_call_and_a_camera() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let room: ChannelResponse = reqwest::Client::new()
        .post(format!("{base}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "room", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let alice = Identity::generate();
    let carol = Identity::generate();
    let (mut alice_tx, mut alice_rx) =
        connect_ws(&base, &authenticate_http(&base, &alice).await).await;
    let (mut carol_tx, mut carol_rx) =
        connect_ws(&base, &authenticate_http(&base, &carol).await).await;
    let (mut bob_tx, mut bob_rx) = connect_ws(
        &base,
        &authenticate_http(&base, &Identity::generate()).await,
    )
    .await;
    let (mut mallory_tx, _mallory_rx) = connect_ws(
        &base,
        &authenticate_http(&base, &Identity::generate()).await,
    )
    .await;

    for (tx, rx, camera) in [
        (&mut alice_tx, &mut alice_rx, true),
        (&mut carol_tx, &mut carol_rx, true),
        (&mut bob_tx, &mut bob_rx, false),
    ] {
        send_text(
            tx,
            json!({ "type": "voice_join", "channel_id": room.id, "udp_port": 0 }),
        )
        .await;
        wait_for_type(rx, "voice_joined").await;
        if camera {
            send_text(tx, json!({ "type": "video_enable", "channel_id": room.id })).await;
        }
    }
    let (st, room_id) = (&state, &room.id);
    let cams = [alice.public_key_hex(), carol.public_key_hex()];
    let cams = &cams;
    common::eventually("both cameras enabled", || async move {
        st.video_channels
            .read()
            .await
            .get(room_id)
            .is_some_and(|set| cams.iter().all(|pk| set.contains(pk)))
    })
    .await;

    let offer = |sdp: &str| json!({ "type": "video_offer", "channel_id": room.id, "to_pubkey": alice.public_key_hex(), "sdp": sdp });
    send_text(&mut mallory_tx, offer("from-outside-the-call")).await;
    send_text(&mut bob_tx, offer("camera-off")).await;
    send_text(&mut carol_tx, offer("legit")).await;

    let got = wait_for_type(&mut alice_rx, "video_offer_in").await;
    assert_eq!(got["sdp"], "legit");
    assert_eq!(got["from_pubkey"], carol.public_key_hex());
}

/// A room-only share (`audience: "room"`) is announced and listed to the
/// members of the voice room and to nobody else who can see the channel.
#[tokio::test]
async fn a_room_only_share_stays_in_the_room() {
    let (base, state, _guard) = start_hub().await;
    let sharer_id = Identity::generate();
    let inside_id = Identity::generate();
    let outside_id = Identity::generate();
    let sharer_token = authenticate_http(&base, &sharer_id).await;
    let inside_token = authenticate_http(&base, &inside_id).await;
    let outside_token = authenticate_http(&base, &outside_id).await;
    let ch = create_channel(&base, &sharer_token, "room").await;

    state
        .voice_channels
        .write()
        .await
        .entry(ch.id.clone())
        .or_default()
        .insert(inside_id.public_key_hex(), None);

    let (mut sharer_tx, _sharer_rx) = connect_ws(&base, &sharer_token).await;
    let (mut inside_tx, mut inside_rx) = connect_ws(&base, &inside_token).await;
    let (mut outside_tx, mut outside_rx) = connect_ws(&base, &outside_token).await;
    for tx in [&mut sharer_tx, &mut inside_tx, &mut outside_tx] {
        send_text(tx, json!({ "type": "subscribe", "channel_id": ch.id })).await;
    }
    send_text(
        &mut sharer_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "room-1",
            "kind": "screen",
            "mime": "video/webm;codecs=vp8",
            "has_audio": false,
            "audience": "room",
        }),
    )
    .await;

    let started = wait_for_type(&mut inside_rx, "screen_share_started").await;
    assert_eq!(started["stream_id"], "room-1");

    // The outsider asks for the hub-wide list: the stream is not in it, and
    // no announcement came before the answer.
    send_text(&mut outside_tx, json!({ "type": "stream_list" })).await;
    loop {
        let v = next_text(&mut outside_rx).await;
        assert_ne!(
            v["type"], "screen_share_started",
            "an outsider was told: {v}"
        );
        if v["type"] == "hub_streams" {
            assert_eq!(v["streams"].as_array().unwrap().len(), 0, "{v}");
            break;
        }
    }
}

/// Subscribing to the channel after a room-only share started announces it
/// to the room's members only.
#[tokio::test]
async fn a_late_subscriber_outside_the_room_gets_no_room_only_share() {
    let (base, state, _guard) = start_hub().await;
    let sharer_id = Identity::generate();
    let outside_id = Identity::generate();
    let sharer_token = authenticate_http(&base, &sharer_id).await;
    let outside_token = authenticate_http(&base, &outside_id).await;
    // Connected before the channel exists, so the explicit subscribe below
    // is this socket's first subscription to it.
    let (mut outside_tx, mut outside_rx) = connect_ws(&base, &outside_token).await;
    // A pong means the socket finished its setup, subscriptions included.
    send_text(&mut outside_tx, json!({ "type": "ping", "nonce": 1 })).await;
    wait_for_type(&mut outside_rx, "pong").await;
    let ch = create_channel(&base, &sharer_token, "room-late").await;

    let (mut sharer_tx, _sharer_rx) = connect_ws(&base, &sharer_token).await;
    send_text(
        &mut sharer_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    send_text(
        &mut sharer_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "room-late-1",
            "kind": "screen",
            "mime": "video/webm;codecs=vp8",
            "has_audio": false,
            "audience": "room",
        }),
    )
    .await;
    // The share is registered before the outsider subscribes.
    let mut registered = false;
    for _ in 0..100 {
        if state
            .screen_shares
            .read()
            .await
            .keys()
            .any(|(c, _)| c == &ch.id)
        {
            registered = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    assert!(registered, "the room-only share never started");

    send_text(
        &mut outside_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    send_text(&mut outside_tx, json!({ "type": "stream_list" })).await;
    loop {
        let v = next_text(&mut outside_rx).await;
        assert_ne!(
            v["type"], "screen_share_started",
            "an outsider was told: {v}"
        );
        if v["type"] == "hub_streams" {
            break;
        }
    }
}

/// A sharer whose socket closes takes its streams with it, and the channel
/// is told: a viewer would otherwise keep a tile for a stream nobody sends.
#[tokio::test]
async fn a_sharer_disconnecting_announces_its_streams_ended() {
    let (base, state, _guard) = start_hub().await;
    let sharer_id = Identity::generate();
    let viewer_id = Identity::generate();
    let sharer_token = authenticate_http(&base, &sharer_id).await;
    let viewer_token = authenticate_http(&base, &viewer_id).await;
    let ch = create_channel(&base, &sharer_token, "gone").await;

    let (mut viewer_tx, mut viewer_rx) = connect_ws(&base, &viewer_token).await;
    send_text(
        &mut viewer_tx,
        json!({ "type": "subscribe", "channel_id": ch.id }),
    )
    .await;
    let (mut sharer_tx, sharer_rx) = connect_ws(&base, &sharer_token).await;
    send_text(
        &mut sharer_tx,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": "gone-1",
            "kind": "screen",
            "mime": "video/vp8",
            "has_audio": false,
        }),
    )
    .await;
    let started = wait_for_type(&mut viewer_rx, "screen_share_started").await;
    assert_eq!(started["stream_id"], "gone-1");

    sharer_tx.close().await.unwrap();
    drop(sharer_rx);
    let stopped = wait_for_type(&mut viewer_rx, "screen_share_stopped").await;
    assert_eq!(stopped["stream_id"], "gone-1");
    assert_eq!(stopped["sharer_pubkey"], sharer_id.public_key_hex());
    assert!(
        !state
            .screen_shares
            .read()
            .await
            .keys()
            .any(|(c, _)| c == &ch.id),
        "the stream outlived its sharer's socket"
    );
}
