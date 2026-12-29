//! Integration coverage for screen-share streams over WebRTC
//! (screen-share-sfu.md): a sharer publishes a stream to the hub, a viewer
//! opens it, and the hub forwards the publisher's frames and asks it for a
//! keyframe when the viewer connects — real str0m peers over real UDP.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use str0m::change::{SdpAnswer, SdpPendingOffer};
use str0m::media::{Direction, MediaKind, MediaTime, Mid};
use str0m::net::{Protocol, Receive};
use str0m::{Candidate, Event, Input, Output, Rtc};
use tokio::net::UdpSocket;
use tokio_tungstenite::tungstenite::Message as TsMessage;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;
    let state = Arc::new(AppState {
        hub_name: "stream-rtc-test".to_string(),
        ..common::base_state(db)
    });
    wavvon_hub::voice_rtc::start(state.clone(), 0, vec![])
        .await
        .expect("voice WebRTC relay should start");

    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (format!("http://127.0.0.1:{http_port}"), state, guard)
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

async fn create_voice_channel(base: &str, token: &str, name: &str) -> ChannelResponse {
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

type Ws =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn connect_ws(base: &str, token: &str) -> Ws {
    let url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    tokio_tungstenite::connect_async(&url).await.unwrap().0
}

async fn next_of_type(ws: &mut Ws, kind: &str) -> Value {
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Ok(TsMessage::Text(raw))) = ws.next().await {
                let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                if v["type"] == kind {
                    return v;
                }
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{kind} not received"))
}

async fn join_voice(ws: &mut Ws, channel_id: &str) -> String {
    next_of_type(ws, "hello").await;
    ws.send(TsMessage::Text(
        json!({ "type": "voice_join", "channel_id": channel_id })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    next_of_type(ws, "voice_joined").await["voice_token"]
        .as_str()
        .unwrap()
        .to_string()
}

/// The start of a VP8 keyframe (frame tag, start code, 640x480), padded.
fn vp8_frame() -> Vec<u8> {
    let mut frame = vec![0x50, 0x2a, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x02, 0xe0, 0x01];
    frame.resize(1200, 0x11);
    frame
}

#[derive(Default)]
struct Seen {
    frames: usize,
    keyframe_requests: usize,
}

/// A browser-shaped peer with one VP8 video line: send-only for a
/// publisher, receive-only for a viewer.
struct MediaPeer {
    rtc: Rtc,
    socket: UdpSocket,
    local: SocketAddr,
    mid: Mid,
    pending: Option<SdpPendingOffer>,
    sent: u64,
}

impl MediaPeer {
    async fn new(direction: Direction) -> (Self, String) {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let local = socket.local_addr().unwrap();
        let mut rtc = Rtc::builder()
            .clear_codecs()
            .enable_vp8(true)
            .build(Instant::now());
        rtc.add_local_candidate(Candidate::host(local, "udp").unwrap());
        let mut change = rtc.sdp_api();
        let mid = change.add_media(MediaKind::Video, direction, None, None, None);
        let (offer, pending) = change.apply().expect("an offer");
        (
            MediaPeer {
                rtc,
                socket,
                local,
                mid,
                pending: Some(pending),
                sent: 0,
            },
            offer.to_sdp_string(),
        )
    }

    fn accept(&mut self, sdp: &str) {
        let answer = SdpAnswer::from_sdp_string(sdp).expect("a valid answer");
        let pending = self.pending.take().unwrap();
        self.rtc.sdp_api().accept_answer(pending, answer).unwrap();
    }

    fn send_frame(&mut self) {
        let Some(writer) = self.rtc.writer(self.mid) else {
            return;
        };
        let Some(pt) = writer.payload_params().next().map(|p| p.pt()) else {
            return;
        };
        self.sent += 1;
        let _ = writer.write(
            pt,
            Instant::now(),
            MediaTime::from_90khz(self.sent * 3000),
            vp8_frame(),
        );
    }

    /// Runs the peer for `budget`, counting what it received.
    async fn pump(&mut self, budget: Duration, seen: &mut Seen) {
        let end = Instant::now() + budget;
        let mut buf = vec![0u8; 2000];
        while Instant::now() < end {
            let deadline = loop {
                match self.rtc.poll_output().unwrap() {
                    Output::Timeout(t) => break t.min(end),
                    Output::Transmit(t) => {
                        let _ = self.socket.send_to(&t.contents, t.destination).await;
                    }
                    Output::Event(Event::MediaData(_)) => seen.frames += 1,
                    Output::Event(Event::KeyframeRequest(_)) => seen.keyframe_requests += 1,
                    Output::Event(_) => {}
                }
            };
            let wait = deadline.saturating_duration_since(Instant::now());
            if let Ok(Ok((n, source))) =
                tokio::time::timeout(wait, self.socket.recv_from(&mut buf)).await
            {
                if let Ok(contents) = buf[..n].try_into() {
                    let input = Input::Receive(
                        Instant::now(),
                        Receive {
                            proto: Protocol::Udp,
                            source,
                            destination: self.local,
                            contents,
                        },
                    );
                    let _ = self.rtc.handle_input(input);
                }
            }
            let _ = self.rtc.handle_input(Input::Timeout(Instant::now()));
        }
    }
}

async fn send(ws: &mut Ws, value: Value) {
    ws.send(TsMessage::Text(value.to_string().into()))
        .await
        .unwrap();
}

async fn start_stream(ws: &mut Ws, channel_id: &str, stream_id: &str) {
    send(
        ws,
        json!({
            "type": "screen_share_start",
            "channel_id": channel_id,
            "stream_id": stream_id,
            "kind": "screen",
            "mime": "video/webm",
            "has_audio": false,
        }),
    )
    .await;
}

/// Sends an offer and returns the answering message, an answer or an error.
async fn offer(ws: &mut Ws, kind: &str, stream_id: &str, sdp: &str) -> Value {
    send(
        ws,
        json!({ "type": kind, "stream_id": stream_id, "sdp": sdp }),
    )
    .await;
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Some(Ok(TsMessage::Text(raw))) = ws.next().await {
                let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                let t = v["type"].as_str().unwrap_or("");
                if (t.ends_with("_answer") || t == "stream_rtc_error")
                    && v["stream_id"] == stream_id
                {
                    return v;
                }
            }
        }
    })
    .await
    .expect("no answer to the stream offer")
}

/// The publisher's frames reach a viewer through the hub, and the viewer
/// connecting makes the hub ask the publisher for a keyframe.
#[tokio::test]
async fn a_published_stream_reaches_its_viewer_with_a_keyframe_request() {
    let (base, _state, _guard) = start_hub().await;
    let a = Identity::generate();
    let b = Identity::generate();
    let token_a = authenticate_http(&base, &a).await;
    let token_b = authenticate_http(&base, &b).await;
    let ch = create_voice_channel(&base, &token_a, "sfu").await;
    let mut ws_a = connect_ws(&base, &token_a).await;
    join_voice(&mut ws_a, &ch.id).await;
    let mut ws_b = connect_ws(&base, &token_b).await;
    join_voice(&mut ws_b, &ch.id).await;

    let stream_id = uuid::Uuid::new_v4().to_string();
    start_stream(&mut ws_a, &ch.id, &stream_id).await;
    let (mut publisher, sdp) = MediaPeer::new(Direction::SendOnly).await;
    let answer = offer(&mut ws_a, "stream_publish_offer", &stream_id, &sdp).await;
    assert_eq!(answer["type"], "stream_publish_answer", "{answer}");
    publisher.accept(answer["sdp"].as_str().unwrap());

    let (mut viewer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let answer = offer(&mut ws_b, "stream_view_offer", &stream_id, &sdp).await;
    assert_eq!(answer["type"], "stream_view_answer", "{answer}");
    viewer.accept(answer["sdp"].as_str().unwrap());

    let mut at_publisher = Seen::default();
    let mut at_viewer = Seen::default();
    for _ in 0..150 {
        publisher.send_frame();
        tokio::join!(
            publisher.pump(Duration::from_millis(33), &mut at_publisher),
            viewer.pump(Duration::from_millis(33), &mut at_viewer)
        );
        if at_viewer.frames >= 5 && at_publisher.keyframe_requests >= 1 {
            break;
        }
    }
    assert!(
        at_viewer.frames >= 5,
        "the viewer got {} frames",
        at_viewer.frames
    );
    assert!(
        at_publisher.keyframe_requests >= 1,
        "the hub never asked the publisher for a keyframe"
    );
}

/// Only the sharer's own session publishes a stream, and an unknown stream
/// cannot be opened; both answer with an error and open nothing.
#[tokio::test]
async fn a_stream_offer_from_the_wrong_member_or_for_no_stream_is_refused() {
    let (base, _state, _guard) = start_hub().await;
    let a = Identity::generate();
    let b = Identity::generate();
    let token_a = authenticate_http(&base, &a).await;
    let token_b = authenticate_http(&base, &b).await;
    let ch = create_voice_channel(&base, &token_a, "sfu-refused").await;
    let mut ws_a = connect_ws(&base, &token_a).await;
    join_voice(&mut ws_a, &ch.id).await;
    let mut ws_b = connect_ws(&base, &token_b).await;
    join_voice(&mut ws_b, &ch.id).await;

    let stream_id = uuid::Uuid::new_v4().to_string();
    start_stream(&mut ws_a, &ch.id, &stream_id).await;
    // Ordered behind the start on A's socket, so the stream exists by now.
    let (_own, sdp) = MediaPeer::new(Direction::SendOnly).await;
    let own = offer(&mut ws_a, "stream_publish_offer", &stream_id, &sdp).await;
    assert_eq!(own["type"], "stream_publish_answer", "{own}");

    let (_peer, sdp) = MediaPeer::new(Direction::SendOnly).await;
    let refused = offer(&mut ws_b, "stream_publish_offer", &stream_id, &sdp).await;
    assert_eq!(refused["type"], "stream_rtc_error", "{refused}");

    let (_peer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let unknown = uuid::Uuid::new_v4().to_string();
    let refused = offer(&mut ws_b, "stream_view_offer", &unknown, &sdp).await;
    assert_eq!(refused["type"], "stream_rtc_error", "{refused}");
}

/// Ending a stream closes its connections: the viewer stops receiving even
/// while the publisher keeps sending.
#[tokio::test]
async fn ending_a_stream_stops_what_its_viewer_receives() {
    let (base, _state, _guard) = start_hub().await;
    let a = Identity::generate();
    let b = Identity::generate();
    let token_a = authenticate_http(&base, &a).await;
    let token_b = authenticate_http(&base, &b).await;
    let ch = create_voice_channel(&base, &token_a, "sfu-end").await;
    let mut ws_a = connect_ws(&base, &token_a).await;
    join_voice(&mut ws_a, &ch.id).await;
    let mut ws_b = connect_ws(&base, &token_b).await;
    join_voice(&mut ws_b, &ch.id).await;

    let stream_id = uuid::Uuid::new_v4().to_string();
    start_stream(&mut ws_a, &ch.id, &stream_id).await;
    let (mut publisher, sdp) = MediaPeer::new(Direction::SendOnly).await;
    let answer = offer(&mut ws_a, "stream_publish_offer", &stream_id, &sdp).await;
    publisher.accept(answer["sdp"].as_str().unwrap());
    let (mut viewer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let answer = offer(&mut ws_b, "stream_view_offer", &stream_id, &sdp).await;
    viewer.accept(answer["sdp"].as_str().unwrap());

    let mut ignored = Seen::default();
    let mut at_viewer = Seen::default();
    for _ in 0..150 {
        publisher.send_frame();
        tokio::join!(
            publisher.pump(Duration::from_millis(33), &mut ignored),
            viewer.pump(Duration::from_millis(33), &mut at_viewer)
        );
        if at_viewer.frames >= 3 {
            break;
        }
    }
    assert!(at_viewer.frames >= 3, "the stream never reached the viewer");

    send(
        &mut ws_a,
        json!({ "type": "screen_share_stop", "channel_id": ch.id, "stream_id": stream_id }),
    )
    .await;
    // The hub sweeps its stream connections once a second.
    let mut draining = Seen::default();
    for _ in 0..60 {
        publisher.send_frame();
        tokio::join!(
            publisher.pump(Duration::from_millis(33), &mut ignored),
            viewer.pump(Duration::from_millis(33), &mut draining)
        );
    }
    let mut after = Seen::default();
    for _ in 0..30 {
        publisher.send_frame();
        tokio::join!(
            publisher.pump(Duration::from_millis(33), &mut ignored),
            viewer.pump(Duration::from_millis(33), &mut after)
        );
    }
    assert_eq!(after.frames, 0, "the viewer still receives an ended stream");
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

/// Watching needs the access the channel gives to the room itself (reading
/// it or joining its voice), and a room-only stream is for the room: anyone
/// else is answered as if the stream were not there.
#[tokio::test]
async fn a_viewer_needs_the_channel_and_for_a_room_only_stream_the_room() {
    let (base, state, _guard) = start_hub().await;
    let sharer = Identity::generate();
    let token_sharer = authenticate_http(&base, &sharer).await;
    let ch = create_voice_channel(&base, &token_sharer, "sfu-access").await;
    let mut ws_sharer = connect_ws(&base, &token_sharer).await;
    join_voice(&mut ws_sharer, &ch.id).await;

    let room_only = uuid::Uuid::new_v4().to_string();
    send(
        &mut ws_sharer,
        json!({
            "type": "screen_share_start",
            "channel_id": ch.id,
            "stream_id": room_only,
            "kind": "screen",
            "mime": "video/vp8",
            "has_audio": false,
            "audience": "room",
        }),
    )
    .await;
    let hub_wide = uuid::Uuid::new_v4().to_string();
    start_stream(&mut ws_sharer, &ch.id, &hub_wide).await;
    // Ordered behind both starts on the sharer's socket.
    let (_own, sdp) = MediaPeer::new(Direction::SendOnly).await;
    let own = offer(&mut ws_sharer, "stream_publish_offer", &hub_wide, &sdp).await;
    assert_eq!(own["type"], "stream_publish_answer", "{own}");

    // In the channel but not in the room: the hub-wide stream opens, the
    // room-only one does not.
    let outsider = Identity::generate();
    let mut ws_outsider = connect_ws(&base, &authenticate_http(&base, &outsider).await).await;
    let (_peer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let open = offer(&mut ws_outsider, "stream_view_offer", &hub_wide, &sdp).await;
    assert_eq!(open["type"], "stream_view_answer", "{open}");
    let (_peer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let refused = offer(&mut ws_outsider, "stream_view_offer", &room_only, &sdp).await;
    assert_eq!(refused["type"], "stream_rtc_error", "{refused}");

    // In the room: the room-only stream opens.
    let member = Identity::generate();
    let mut ws_member = connect_ws(&base, &authenticate_http(&base, &member).await).await;
    join_voice(&mut ws_member, &ch.id).await;
    let (_peer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let open = offer(&mut ws_member, "stream_view_offer", &room_only, &sdp).await;
    assert_eq!(open["type"], "stream_view_answer", "{open}");

    // Neither reading the channel nor joining its voice: nothing opens.
    revoke_from_everyone(&state, "messages.read").await;
    revoke_from_everyone(&state, "voice.join").await;
    let stranger = Identity::generate();
    let mut ws_stranger = connect_ws(&base, &authenticate_http(&base, &stranger).await).await;
    let (_peer, sdp) = MediaPeer::new(Direction::RecvOnly).await;
    let refused = offer(&mut ws_stranger, "stream_view_offer", &hub_wide, &sdp).await;
    assert_eq!(refused["type"], "stream_rtc_error", "{refused}");
}
