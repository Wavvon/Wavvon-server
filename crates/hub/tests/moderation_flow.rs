use std::sync::Arc;

use serde_json::json;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::routes::moderation_models::{
    BanResponse, ChannelBanByPubkeyResponse, ChannelVoiceMuteResponse, RaiseHandResponse,
};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

#[tokio::test]
async fn ban_blocks_authentication() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let user2 = Identity::generate();
    let _token2 = common::authenticate(&server, &user2).await;

    // Owner bans user2
    let resp = server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "target_public_key": user2.public_key_hex(),
            "reason": "spamming",
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);

    // user2 tries to authenticate again — should be rejected
    let pub_key = user2.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        user2.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn mute_blocks_sending_messages() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    // Create a channel
    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "general" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // user2 can send before mute
    let resp = server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "hello" }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);

    // Owner mutes user2
    server
        .post("/moderation/mutes")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "target_public_key": user2.public_key_hex(),
        }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // user2 can't send while muted
    let resp = server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "still here" }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);

    // Owner unmutes
    server
        .delete(&format!("/moderation/mutes/{}", user2.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // user2 can send again
    let resp = server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "im back" }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
}

#[tokio::test]
async fn cannot_moderate_higher_priority_user() {
    let server = common::setup().await;

    // Owner is first user (gets Owner role)
    let owner = Identity::generate();
    let _owner_token = common::authenticate(&server, &owner).await;

    // user2 (only @everyone) tries to ban owner
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    let resp = server
        .post("/moderation/bans")
        .authorization_bearer(&token2)
        .json(&json!({
            "target_public_key": owner.public_key_hex(),
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn unban_allows_reauth() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let user2 = Identity::generate();
    common::authenticate(&server, &user2).await;

    // Ban then unban
    server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": user2.public_key_hex() }))
        .await;

    server
        .delete(&format!("/moderation/bans/{}", user2.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // user2 can authenticate again
    let token2 = common::authenticate(&server, &user2).await;
    assert!(!token2.is_empty());
}

#[tokio::test]
async fn list_bans() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let user2 = Identity::generate();
    common::authenticate(&server, &user2).await;

    server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "target_public_key": user2.public_key_hex(),
            "reason": "testing",
        }))
        .await;

    let resp = server
        .get("/moderation/bans")
        .authorization_bearer(&owner_token)
        .await;
    resp.assert_status_ok();
    let bans: Vec<BanResponse> = resp.json();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].target_public_key, user2.public_key_hex());
    assert_eq!(bans[0].reason, Some("testing".to_string()));
}

#[tokio::test]
async fn channel_ban_blocks_messages() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    // Create channel
    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "general" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // user2 can send before channel ban
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "hello" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Ban user2 from channel
    server
        .post(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&owner_token)
        .json(&json!({ "pubkey": user2.public_key_hex() }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // user2 can't send to that channel
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "blocked" }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    // Unban
    server
        .delete(&format!(
            "/channels/{}/bans/{}",
            channel.id,
            user2.public_key_hex()
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // user2 can send again
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "im back" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
}

// --- WebSocket-level voice moderation enforcement ---

use futures_util::{SinkExt, StreamExt};
use tokio_tungstenite::tungstenite::Message as WsMessage;

/// Spin up a real listener so we can connect a WebSocket client to it.
async fn spawn_real_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;
    let state = Arc::new(common::base_state(db));
    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    (format!("http://127.0.0.1:{port}"), state, guard)
}

async fn http_authenticate(hub_url: &str, identity: &Identity) -> String {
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
    let signature = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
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

/// Send a voice_join over WS, return the first server frame as JSON.
async fn ws_voice_join_and_recv(hub_url: &str, token: &str, channel_id: &str) -> serde_json::Value {
    ws_voice_join_while_open(hub_url, token, channel_id, || async {})
        .await
        .0
}

/// The same join, with the socket held open while `body` runs. Voice session
/// state — the talk-power verdict among it — lives only as long as the
/// connection, and the shared teardown clears it the moment the stream drops,
/// so a test that wants to look at it has to look from inside.
async fn ws_voice_join_while_open<F, Fut, T>(
    hub_url: &str,
    token: &str,
    channel_id: &str,
    body: F,
) -> (serde_json::Value, T)
where
    F: FnOnce() -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let frame = ws_voice_join_inner(hub_url, token, channel_id).await;
    let out = body().await;
    (frame.0, out)
}

/// Returns the join answer and the live socket halves; the caller drops them.
#[allow(clippy::type_complexity)]
async fn ws_voice_join_inner(
    hub_url: &str,
    token: &str,
    channel_id: &str,
) -> (
    serde_json::Value,
    futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        WsMessage,
    >,
    futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) {
    let ws_url = hub_url
        .replace("http://", "ws://")
        .replace("https://", "wss://");
    let url = format!("{ws_url}/ws?token={token}");
    let (ws_stream, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    let (mut tx, mut rx) = ws_stream.split();

    // Consume the `hello` frame the hub sends on connect.
    let hello: serde_json::Value = next_json(&mut rx).await;
    assert_eq!(hello["type"], "hello", "first frame should be hello");

    tx.send(WsMessage::Text(
        json!({ "type": "voice_join", "channel_id": channel_id, "udp_port": 12345 })
            .to_string()
            .into(),
    ))
    .await
    .unwrap();
    // Wait for the answer to `voice_join` specifically, rather than skipping a
    // denylist of frames that happen to be noisy today.
    //
    // This used to skip `member_online`/`member_offline` and return the next
    // frame of any kind, which made all four callers fail intermittently under
    // `--test-threads=4`: the hub pushes unsolicited frames on connect (roster,
    // in-progress screen shares), and under load they land *after* the `hello`
    // read instead of before it, so the test asserted on one of those. A
    // denylist grows a hole every time the hub learns to push something new;
    // an allowlist of the two frames a join can answer with does not.
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "no voice_joined or error frame within 20s of voice_join"
        );
        let v = next_json(&mut rx).await;
        if matches!(v["type"].as_str(), Some("voice_joined") | Some("error")) {
            return (v, tx, rx);
        }
    }
}

/// The next *application* frame, as JSON.
///
/// Skips WebSocket control frames, which is the whole reason this exists: the
/// hub sends keepalive `Ping`s (see `connection.rs`'s `KEEPALIVE_DEADLINE`), and
/// every caller here used to panic with "expected text frame, got Ping([])" the
/// moment one landed mid-wait. Harmless at low load and reliably fatal under
/// `--test-threads=4`, which is exactly the shape of an intermittent failure
/// nobody can reproduce on demand.
async fn next_json<S>(rx: &mut S) -> serde_json::Value
where
    S: futures_util::Stream<Item = Result<WsMessage, tokio_tungstenite::tungstenite::Error>>
        + Unpin,
{
    loop {
        let frame = tokio::time::timeout(std::time::Duration::from_secs(20), rx.next())
            .await
            .expect("timed out waiting for a WebSocket frame")
            .expect("WebSocket stream ended")
            .expect("WebSocket error");
        match frame {
            WsMessage::Text(text) => {
                return serde_json::from_str(&text)
                    .unwrap_or_else(|e| panic!("frame was not JSON: {e}: {text}"))
            }
            // Ping/Pong/Close/Binary are protocol traffic, not answers.
            WsMessage::Close(_) => panic!("hub closed the socket while we were waiting"),
            _ => continue,
        }
    }
}

#[tokio::test]
async fn voice_mute_blocks_voice_join() {
    let (hub_url, _state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    // Owner first to get the Owner role + permissions
    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    // Victim joins second (gets only @everyone)
    let victim = Identity::generate();
    let victim_token = http_authenticate(&hub_url, &victim).await;

    // Create a channel
    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "general" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Owner voice-mutes the victim
    client
        .post(format!("{hub_url}/moderation/voice-mutes"))
        .bearer_auth(&owner_token)
        .json(&json!({ "target_public_key": victim.public_key_hex() }))
        .send()
        .await
        .unwrap();

    // Victim attempts to join voice — should get an error frame, not voice_joined
    let frame = ws_voice_join_and_recv(&hub_url, &victim_token, &channel.id).await;
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["context"], "voice_join");
    assert!(frame["message"].as_str().unwrap().contains("muted"));
}

#[tokio::test]
async fn talk_power_lets_a_low_power_member_listen_but_not_speak() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    // Owner sets up the channel + talk power
    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    // Random user with only @everyone (priority 0)
    let randuser = Identity::generate();
    let rand_token = http_authenticate(&hub_url, &randuser).await;

    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "vip-only", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Require talk power 100 — only the Owner role qualifies
    client
        .post(format!("{hub_url}/channels/{}/talk-power", channel.id))
        .bearer_auth(&owner_token)
        .json(&json!({ "min_talk_power": 100 }))
        .send()
        .await
        .unwrap();

    // Sanity: confirm the row landed
    let stored: i64 =
        sqlx::query_scalar("SELECT min_talk_power FROM channel_settings WHERE channel_id = $1")
            .bind(&channel.id)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored, 100);

    // Below the threshold the member still gets in — the gate is on speaking,
    // not on entering (#34). Refusing the join meant the quiet half of a
    // moderated channel could not even hear it.
    let rand_pk = randuser.public_key_hex();
    let st = state.clone();
    let (frame, blocked) = ws_voice_join_while_open(&hub_url, &rand_token, &channel.id, || {
        let st = st.clone();
        let pk = rand_pk.clone();
        async move { st.voice_talk_blocked.read().await.contains(&pk) }
    })
    .await;
    assert_eq!(
        frame["type"], "voice_joined",
        "the join itself is not gated"
    );
    assert!(blocked, "but the relay must drop what they send");

    // The owner is not blocked: they pass as the property they are, rather
    // than because priority stood in for talk power. `builtin-owner` carries
    // no talk_power row at all, so reading that column alone would have
    // silenced the owner in their own channel.
    let owner_pk = owner.public_key_hex();
    let st = state.clone();
    let (frame, blocked) = ws_voice_join_while_open(&hub_url, &owner_token, &channel.id, || {
        let st = st.clone();
        let pk = owner_pk.clone();
        async move { st.voice_talk_blocked.read().await.contains(&pk) }
    })
    .await;
    assert_eq!(frame["type"], "voice_joined");
    assert!(!blocked, "the owner is never off air in their own channel");
}

// ---------------------------------------------------------------------------
// Channel bans at /channels/:id/bans — the only channel-ban API since the
// duplicate /moderation/channels/:id/bans routes were folded in (2026-08-08).
// ---------------------------------------------------------------------------

/// The two former route families disagreed about `reason`: the
/// /moderation/... one wrote it, the /channels/... one hardcoded NULL on
/// insert, so a ban placed with a reason lost it as soon as anyone re-banned
/// through the other door. One handler now, and it round-trips the reason.
#[tokio::test]
async fn channel_ban_round_trips_reason() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let user2 = Identity::generate();
    let _ = common::authenticate(&server, &user2).await;

    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "reason-chan" }))
        .await;
    let channel: ChannelResponse = resp.json();

    let resp = server
        .post(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&owner_token)
        .json(&json!({ "pubkey": user2.public_key_hex(), "reason": "spamming" }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let ban: ChannelBanByPubkeyResponse = resp.json();
    assert_eq!(ban.reason.as_deref(), Some("spamming"));

    let resp = server
        .get(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&owner_token)
        .await;
    resp.assert_status_ok();
    let bans: Vec<ChannelBanByPubkeyResponse> = resp.json();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].reason.as_deref(), Some("spamming"));
    assert!(bans[0].banned_at > 0);
}

#[tokio::test]
async fn channel_ban_v2_blocks_messages_and_list() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "testchan" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // user2 can post before ban
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "hello" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Ban user2 via new route
    let resp = server
        .post(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&owner_token)
        .json(&json!({ "pubkey": user2.public_key_hex() }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let ban: ChannelBanByPubkeyResponse = resp.json();
    assert_eq!(ban.pubkey, user2.public_key_hex());
    assert_eq!(ban.channel_id, channel.id);

    // user2 can't post to that channel
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "blocked" }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    // List bans
    let resp = server
        .get(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&owner_token)
        .await;
    resp.assert_status_ok();
    let bans: Vec<ChannelBanByPubkeyResponse> = resp.json();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].pubkey, user2.public_key_hex());

    // Unban
    server
        .delete(&format!(
            "/channels/{}/bans/{}",
            channel.id,
            user2.public_key_hex()
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // user2 can post again
    server
        .post(&format!("/channels/{}/messages", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "content": "back" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
}

#[tokio::test]
async fn channel_ban_v2_rejected_without_permission() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "perm-test-chan" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // user2 (only @everyone) tries to ban owner via new route — should be 403
    server
        .post(&format!("/channels/{}/bans", channel.id))
        .authorization_bearer(&token2)
        .json(&json!({ "pubkey": owner.public_key_hex() }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// Task #7 — Per-channel voice mutes at /channels/:id/voice-mutes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn channel_voice_mute_blocks_voice_join() {
    let (hub_url, _state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let victim = Identity::generate();
    let victim_token = http_authenticate(&hub_url, &victim).await;

    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "voice-ch", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Mute victim in this channel
    let resp = client
        .post(format!("{hub_url}/channels/{}/voice-mutes", channel.id))
        .bearer_auth(&owner_token)
        .json(&json!({ "pubkey": victim.public_key_hex() }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status().as_u16(), 201);
    let mute: ChannelVoiceMuteResponse = resp.json().await.unwrap();
    assert_eq!(mute.pubkey, victim.public_key_hex());

    // Victim can't join voice in that channel
    let frame = ws_voice_join_and_recv(&hub_url, &victim_token, &channel.id).await;
    assert_eq!(frame["type"], "error");
    assert_eq!(frame["context"], "voice_join");
    assert!(frame["message"].as_str().unwrap().contains("muted"));

    // List mutes
    let mutes: Vec<ChannelVoiceMuteResponse> = client
        .get(format!("{hub_url}/channels/{}/voice-mutes", channel.id))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mutes.len(), 1);
    assert_eq!(mutes[0].pubkey, victim.public_key_hex());

    // Unmute
    client
        .delete(format!(
            "{hub_url}/channels/{}/voice-mutes/{}",
            channel.id,
            victim.public_key_hex()
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();

    // Victim can join again
    let frame = ws_voice_join_and_recv(&hub_url, &victim_token, &channel.id).await;
    assert_eq!(frame["type"], "voice_joined");
}

// ---------------------------------------------------------------------------
// Task #8 — Talk power: PATCH /channels/:id min_talk_power + raise-hand
// ---------------------------------------------------------------------------

#[tokio::test]
async fn patch_channel_sets_min_talk_power() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "vchan", "channel_type": "voice" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // PATCH to set min_talk_power
    server
        .patch(&format!("/channels/{}", channel.id))
        .authorization_bearer(&owner_token)
        .json(&json!({ "min_talk_power": 50 }))
        .await
        .assert_status_ok();

    // Verify via direct DB check is not needed — the WS enforcement test proves it works
}

#[tokio::test]
async fn raise_hand_and_lower_hand_flow() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let user2 = Identity::generate();
    let token2 = common::authenticate(&server, &user2).await;

    let resp = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "handchan" }))
        .await;
    let channel: ChannelResponse = resp.json();

    // user2 raises hand
    let resp = server
        .post(&format!("/channels/{}/raise-hand", channel.id))
        .authorization_bearer(&token2)
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let rh: RaiseHandResponse = resp.json();
    assert_eq!(rh.pubkey, user2.public_key_hex());
    assert_eq!(rh.channel_id, channel.id);

    // List raised hands (admin)
    let resp = server
        .get(&format!("/channels/{}/raise-hands", channel.id))
        .authorization_bearer(&owner_token)
        .await;
    resp.assert_status_ok();
    let hands: Vec<RaiseHandResponse> = resp.json();
    assert_eq!(hands.len(), 1);
    assert_eq!(hands[0].pubkey, user2.public_key_hex());

    // Admin lowers hand
    server
        .delete(&format!(
            "/channels/{}/raise-hand/{}",
            channel.id,
            user2.public_key_hex()
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // List should now be empty
    let resp = server
        .get(&format!("/channels/{}/raise-hands", channel.id))
        .authorization_bearer(&owner_token)
        .await;
    let hands: Vec<RaiseHandResponse> = resp.json();
    assert!(hands.is_empty());
}

#[tokio::test]
async fn the_floor_is_granted_never_taken() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;
    let user2 = Identity::generate();
    let user2_token = http_authenticate(&hub_url, &user2).await;

    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "tp-hand-chan", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Set min_talk_power on the channel via PATCH
    client
        .patch(format!("{hub_url}/channels/{}", channel.id))
        .bearer_auth(&owner_token)
        .json(&json!({ "min_talk_power": 100 }))
        .send()
        .await
        .unwrap();

    // Confirm min_talk_power was written to the channels table
    let stored: i64 = sqlx::query_scalar("SELECT min_talk_power FROM channels WHERE id = $1")
        .bind(&channel.id)
        .fetch_one(&state.db)
        .await
        .unwrap();
    assert_eq!(stored, 100);

    let user2_pk = user2.public_key_hex();

    // Raising a hand is a request and nothing more (#35). It used to clear
    // the threshold on its own, with no permission check anywhere on the
    // route, so every member granted themselves the floor — and the refusal
    // named the call to make.
    client
        .post(format!("{hub_url}/channels/{}/raise-hand", channel.id))
        .bearer_auth(&user2_token)
        .send()
        .await
        .unwrap();

    let st = state.clone();
    let pk = user2_pk.clone();
    let (frame, blocked) = ws_voice_join_while_open(&hub_url, &user2_token, &channel.id, || {
        let st = st.clone();
        async move { st.voice_talk_blocked.read().await.contains(&pk) }
    })
    .await;
    assert_eq!(frame["type"], "voice_joined");
    assert!(blocked, "asking for the floor is not being given it");

    // The first socket's `leave_voice` runs after the socket closes; if it
    // lands after the next join it takes the member out of the room and the
    // grant below answers 409 (#434). Wait for the leave first.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while state
        .voice_channels
        .read()
        .await
        .get(&channel.id)
        .is_some_and(|room| room.contains_key(&user2_pk))
    {
        assert!(
            tokio::time::Instant::now() < deadline,
            "first voice session never left"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // Nor can they hand it to themselves through the grant route: that one
    // wants moderation.mute, which is the same permission that silences.
    let st = state.clone();
    let pk = user2_pk.clone();
    let client2 = client.clone();
    let cid = channel.id.clone();
    let tok = user2_token.clone();
    let owner_tok = owner_token.clone();
    let hub = hub_url.clone();
    let (_frame, (self_grant, granted, after)) =
        ws_voice_join_while_open(&hub_url, &user2_token, &channel.id, || {
            let st = st.clone();
            async move {
                let self_grant = client2
                    .post(format!("{hub}/channels/{cid}/talk-grants/{pk}"))
                    .bearer_auth(&tok)
                    .send()
                    .await
                    .unwrap()
                    .status();

                let granted = client2
                    .post(format!("{hub}/channels/{cid}/talk-grants/{pk}"))
                    .bearer_auth(&owner_tok)
                    .send()
                    .await
                    .unwrap()
                    .status();

                let after = st.voice_talk_blocked.read().await.contains(&pk);
                (self_grant, granted, after)
            }
        })
        .await;

    assert_eq!(self_grant, 403, "the floor is granted, never taken");
    assert_eq!(granted, 204);
    assert!(!after, "the moderator grant puts them on air");

    // And the answered request leaves the queue rather than sitting on every
    // moderator list for the rest of the channel life.
    let pending: Vec<serde_json::Value> = client
        .get(format!("{hub_url}/channels/{}/raise-hands", channel.id))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        pending.is_empty(),
        "an answered request is not still pending"
    );
}

/// A user whose master key appears in `federated_bans` must not be able to
/// post messages even when they hold a valid session token obtained before
/// the ban was applied. This directly exercises the `is_federated_banned`
/// helper added in this changeset.
#[tokio::test]
async fn federated_ban_blocks_message_posting() {
    // Use spawn_real_hub so we have access to the DB to insert the ban row.
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;

    let user = Identity::generate();
    let user_token = http_authenticate(&hub_url, &user).await;

    // Create a channel.
    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "general" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // User can post before the federated ban.
    let pre_ban = client
        .post(format!("{hub_url}/channels/{}/messages", channel.id))
        .bearer_auth(&user_token)
        .json(&json!({ "content": "hello before ban", "attachments": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(pre_ban.status(), 201);

    // Insert a row directly into `federated_bans`, simulating what the
    // banlist_worker does when a peer hub subscribes a ban.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO federated_bans
             (source_hub_pubkey, target_master_pubkey, reason, added_at, synced_at)
         VALUES ('peer-hub-pubkey', $1, 'test', $2, $3)",
    )
    .bind(user.public_key_hex())
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .expect("insert into federated_bans");

    // The user's active token must now be rejected at the message endpoint.
    let post_ban = client
        .post(format!("{hub_url}/channels/{}/messages", channel.id))
        .bearer_auth(&user_token)
        .json(&json!({ "content": "should be blocked", "attachments": [] }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        post_ban.status(),
        403,
        "federally banned user must not post messages"
    );
}

// ---------------------------------------------------------------------------
// Membership semantics: kick/ban remove the member from /users
// ---------------------------------------------------------------------------

#[tokio::test]
async fn kicked_user_leaves_the_member_list_and_can_rejoin() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let target = Identity::generate();
    let target_token = common::authenticate(&server, &target).await;
    let target_pk = target.public_key_hex();

    // Present in /users before the kick.
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(users
        .as_array()
        .unwrap()
        .iter()
        .any(|u| u["public_key"].as_str() == Some(target_pk.as_str())));

    server
        .post("/moderation/kick")
        .authorization_bearer(&owner_token)
        .json(&serde_json::json!({ "target_public_key": target_pk }))
        .await
        .assert_status_ok();

    // Gone from /users; their session token is dead.
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(
        !users
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["public_key"].as_str() == Some(target_pk.as_str())),
        "kicked user must not appear in /users"
    );
    server
        .get("/me")
        .authorization_bearer(&target_token)
        .await
        .assert_status_unauthorized();

    // Not banned: re-auth works and restores membership.
    let _new_token = common::authenticate(&server, &target).await;
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(
        users
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["public_key"].as_str() == Some(target_pk.as_str())),
        "re-authenticated (kicked, not banned) user re-joins the member list"
    );
}

#[tokio::test]
async fn banned_user_leaves_the_member_list_and_cannot_return() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let target = Identity::generate();
    let _target_token = common::authenticate(&server, &target).await;
    let target_pk = target.public_key_hex();

    server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&serde_json::json!({ "target_public_key": target_pk, "reason": "test ban" }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Gone from /users.
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(
        !users
            .as_array()
            .unwrap()
            .iter()
            .any(|u| u["public_key"].as_str() == Some(target_pk.as_str())),
        "banned user must not appear in /users"
    );

    // Re-auth is refused entirely (existing ban gate at verify).
    let resp = server
        .post("/auth/challenge")
        .json(&serde_json::json!({ "public_key": target_pk }))
        .await;
    resp.assert_status_ok();
    let challenge: serde_json::Value = resp.json();
    let ch = challenge["challenge"].as_str().unwrap();
    let sig = target
        .sign(&wavvon_identity::auth_challenge_signing_bytes(&hex::decode(ch).unwrap()).unwrap());
    server
        .post("/auth/verify")
        .json(&serde_json::json!({
            "public_key": target_pk,
            "challenge": ch,
            "signature": hex::encode(sig.to_bytes()),
        }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
}

/// The list dialect on `/moderation/bans`: `limit` bounds the page and the
/// `cursor` resumes strictly past it, so walking pages sees every ban exactly
/// once. Worth a test because the keyset predicate resolves the cursor with a
/// subquery against the same table — a wrong comparison there silently drops
/// or repeats rows rather than erroring.
#[tokio::test]
async fn bans_page_by_cursor_without_gaps_or_repeats() {
    let server = common::setup().await;

    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let mut banned: Vec<String> = Vec::new();
    for _ in 0..5 {
        let victim = Identity::generate();
        // `bans.target_public_key` is a foreign key: the victim has to have
        // met the hub before it can ban them.
        let _ = common::authenticate(&server, &victim).await;
        let pubkey = victim.public_key_hex();
        let resp = server
            .post("/moderation/bans")
            .authorization_bearer(&owner_token)
            .json(&json!({ "target_public_key": pubkey, "reason": "test" }))
            .await;
        resp.assert_status(axum::http::StatusCode::CREATED);
        banned.push(pubkey);
    }

    let mut seen: Vec<String> = Vec::new();
    let mut cursor: Option<String> = None;
    for _ in 0..10 {
        let mut path = "/moderation/bans?limit=2".to_string();
        if let Some(c) = &cursor {
            path.push_str(&format!("&cursor={c}"));
        }
        let page: Vec<BanResponse> = server
            .get(&path)
            .authorization_bearer(&owner_token)
            .await
            .json();
        let short = page.len() < 2;
        cursor = page.last().map(|b| b.target_public_key.clone());
        seen.extend(page.into_iter().map(|b| b.target_public_key));
        if short || cursor.is_none() {
            break;
        }
    }

    let mut unique = seen.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), seen.len(), "paging repeated a ban: {seen:?}");

    let mut expected = banned;
    expected.sort();
    assert_eq!(unique, expected, "paging dropped a ban");
}

/// Voice lives in voice channels (Wavvon-server#188): a join in a text
/// channel is refused, a text channel switches to voice and back keeping its
/// id, a forum cannot, and the AFK channel must be a voice channel.
#[tokio::test]
async fn voice_is_joined_only_in_voice_channels() {
    let (hub_url, _state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();
    let owner = Identity::generate();
    let token = http_authenticate(&hub_url, &owner).await;

    let create = |body: serde_json::Value| {
        let client = client.clone();
        let (hub_url, token) = (hub_url.clone(), token.clone());
        async move {
            client
                .post(format!("{hub_url}/channels"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .json::<ChannelResponse>()
                .await
                .unwrap()
        }
    };
    let text = create(json!({ "name": "chat" })).await;
    let forum = create(json!({ "name": "board", "channel_type": "forum" })).await;

    let frame = ws_voice_join_and_recv(&hub_url, &token, &text.id).await;
    assert_eq!(frame["type"], "error", "{frame}");
    assert!(
        frame["message"].as_str().unwrap().contains("no voice"),
        "{frame}"
    );

    let patch = |id: String, body: serde_json::Value| {
        let client = client.clone();
        let (hub_url, token) = (hub_url.clone(), token.clone());
        async move {
            client
                .patch(format!("{hub_url}/channels/{id}"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };
    assert_eq!(
        patch(forum.id.clone(), json!({ "channel_type": "voice" })).await,
        400
    );

    let afk = |id: &str| {
        client
            .patch(format!("{hub_url}/hub"))
            .bearer_auth(&token)
            .json(&json!({ "afk_channel_id": id }))
            .send()
    };
    assert_eq!(afk(&text.id).await.unwrap().status().as_u16(), 400);

    assert!(patch(text.id.clone(), json!({ "channel_type": "voice" })).await < 300);
    let frame = ws_voice_join_and_recv(&hub_url, &token, &text.id).await;
    assert_eq!(frame["type"], "voice_joined", "{frame}");
    assert!(afk(&text.id).await.unwrap().status().is_success());
}

/// #310: a temporary-ban or timeout permission cannot replace a permanent
/// ban or mute with a timed one, which would lift it early.
#[tokio::test]
async fn a_weaker_permission_cannot_shorten_a_permanent_sanction() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let moderator = Identity::generate();
    let mod_token = common::authenticate(&server, &moderator).await;
    let target = Identity::generate();
    let _ = common::authenticate(&server, &target).await;

    let role: serde_json::Value = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "name": "Junior",
            "permissions": ["moderation.ban.temporary", "moderation.timeout"],
            "priority": 500
        }))
        .await
        .json();
    server
        .put(&format!(
            "/users/{}/roles/{}",
            moderator.public_key_hex(),
            role["id"].as_str().unwrap()
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_success();

    let target_key = target.public_key_hex();
    server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": target_key }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    server
        .post("/moderation/mutes")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": target_key }))
        .await
        .assert_status_success();

    server
        .post("/moderation/bans")
        .authorization_bearer(&mod_token)
        .json(&json!({ "target_public_key": target_key, "duration_seconds": 60 }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
    server
        .post("/moderation/timeout")
        .authorization_bearer(&mod_token)
        .json(&json!({ "target_public_key": target_key, "duration_seconds": 60 }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    let bans: Vec<BanResponse> = server
        .get("/moderation/bans")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(bans
        .iter()
        .any(|b| b.target_public_key == target_key && b.expires_at.is_none()));
}

/// The stage is the room's: only `voice.stage` pins (grantable on one room),
/// everyone reads the same pins, and a pin goes with the person when they
/// leave the room.
#[tokio::test]
async fn voice_pins_are_the_rooms_and_last_one_session() {
    let (hub_url, state, _guard) = spawn_real_hub().await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = http_authenticate(&hub_url, &owner).await;
    let user2 = Identity::generate();
    let user2_token = http_authenticate(&hub_url, &user2).await;
    let user2_pk = user2.public_key_hex();

    let channel: ChannelResponse = client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "pins-chan", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Nobody in the room: there is no stage to put them on.
    let absent = client
        .post(format!(
            "{hub_url}/channels/{}/voice-pins/{user2_pk}",
            channel.id
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .status();
    assert_eq!(absent, 409, "a pin is a place on a live stage");

    let client2 = client.clone();
    let cid = channel.id.clone();
    let pk = user2_pk.clone();
    let tok = user2_token.clone();
    let owner_tok = owner_token.clone();
    let hub = hub_url.clone();
    let (_frame, (self_pin, pinned, listed, self_unpin, granted_pin)) =
        ws_voice_join_while_open(&hub_url, &user2_token, &channel.id, || async move {
            let self_pin = client2
                .post(format!("{hub}/channels/{cid}/voice-pins/{pk}"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .status();
            let pinned = client2
                .post(format!("{hub}/channels/{cid}/voice-pins/{pk}"))
                .bearer_auth(&owner_tok)
                .send()
                .await
                .unwrap()
                .status();
            let listed: serde_json::Value = client2
                .get(format!("{hub}/channels/{cid}/voice-pins"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            // Stepping off the stage is anyone's own choice.
            let self_unpin = client2
                .delete(format!("{hub}/channels/{cid}/voice-pins/{pk}"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .status();
            // The stage of this one room handed to everyone: no moderation
            // power needed. Back on, so leaving has a pin to take away.
            client2
                .put(format!("{hub}/channels/{cid}/permissions/builtin-everyone"))
                .bearer_auth(&owner_tok)
                .json(&json!({ "allow": ["voice.stage"], "deny": [] }))
                .send()
                .await
                .unwrap()
                .error_for_status()
                .unwrap();
            let granted_pin = client2
                .post(format!("{hub}/channels/{cid}/voice-pins/{pk}"))
                .bearer_auth(&tok)
                .send()
                .await
                .unwrap()
                .status();
            (self_pin, pinned, listed, self_unpin, granted_pin)
        })
        .await;

    assert_eq!(self_pin, 403, "pinning needs voice.stage");
    assert_eq!(pinned, 204);
    assert_eq!(
        listed,
        json!({ "public_keys": [user2_pk.clone()], "can_pin": false }),
        "every viewer reads the same stage, and learns they cannot pin"
    );
    assert_eq!(self_unpin, 204);
    assert_eq!(
        granted_pin, 204,
        "voice.stage granted on the room is enough"
    );

    // The socket closed: the leave takes the pin with it, and the empty room
    // keeps no stage at all.
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    while state.voice_pins.read().await.contains_key(&channel.id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the stage outlived the session"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }

    // A room the member cannot see tells them nothing about its stage or its
    // raised hands (#475).
    client
        .put(format!(
            "{hub_url}/channels/{}/permissions/builtin-everyone",
            channel.id
        ))
        .bearer_auth(&owner_token)
        .json(&json!({ "allow": [], "deny": ["voice.join", "messages.read"] }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    for path in ["voice-pins", "raise-hands"] {
        let status = client
            .get(format!("{hub_url}/channels/{}/{path}", channel.id))
            .bearer_auth(&user2_token)
            .send()
            .await
            .unwrap()
            .status();
        assert_eq!(status, 404, "{path} answered for a hidden room");
    }
}

#[tokio::test]
async fn ban_and_mute_check_the_caller_before_looking_up_the_target() {
    let server = common::setup().await;
    let _owner_token = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    let unknown = Identity::generate().public_key_hex();

    for path in ["/moderation/bans", "/moderation/mutes"] {
        let resp = server
            .post(path)
            .authorization_bearer(&member_token)
            .json(&json!({ "target_public_key": unknown }))
            .await;
        resp.assert_status(axum::http::StatusCode::FORBIDDEN);
    }
}

#[tokio::test]
async fn ban_and_mute_accept_uppercase_keys_and_store_lowercase() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let victim = Identity::generate();
    let _victim_token = common::authenticate(&server, &victim).await;
    let upper = victim.public_key_hex().to_ascii_uppercase();

    let resp = server
        .post("/moderation/mutes")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": upper }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["target_public_key"], victim.public_key_hex());

    let resp = server
        .post("/moderation/bans")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": upper }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let bans: Vec<BanResponse> = server
        .get("/moderation/bans")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(bans.len(), 1);
    assert_eq!(bans[0].target_public_key, victim.public_key_hex());
}

#[tokio::test]
async fn timeout_and_kick_accept_uppercase_keys_like_ban_and_mute() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let victim = Identity::generate();
    let _victim_token = common::authenticate(&server, &victim).await;
    let upper = victim.public_key_hex().to_ascii_uppercase();

    let resp = server
        .post("/moderation/timeout")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": upper, "duration_seconds": 600 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["target_public_key"], victim.public_key_hex());

    let stored: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM mutes WHERE target_public_key = $1")
        .bind(victim.public_key_hex())
        .fetch_one(&server.state().db)
        .await
        .unwrap();
    assert_eq!(stored, 1, "the timeout is stored under the lowercase key");

    server
        .post("/moderation/kick")
        .authorization_bearer(&owner_token)
        .json(&json!({ "target_public_key": upper }))
        .await
        .assert_status_success();
    let still_member: bool =
        sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = $1")
            .bind(victim.public_key_hex())
            .fetch_one(&server.state().db)
            .await
            .unwrap();
    assert!(!still_member, "an uppercase key kicks the same member");
}
