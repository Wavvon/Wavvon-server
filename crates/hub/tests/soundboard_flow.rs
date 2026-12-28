//! Soundboard (soundboard.md §1): upload/list/delete clip metadata + audio
//! bytes, hard caps, and the `played` attribution event with its
//! channel-scoped `use_soundboard` gate.

use std::sync::Arc;

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TsMessage;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

/// Boot a real TCP listener on a random port. A real socket is needed
/// because the `played` test exercises `tokio_tungstenite` over the main
/// chat WS, which (like `screen_share_flow.rs`/`ws_read_gating_flow.rs`)
/// `wavvon_test_server`'s in-process harness can't drive.
async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "soundboard-test".to_string(),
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

async fn create_role(base: &str, token: &str, name: &str, permissions: &[&str]) -> String {
    let resp: Value = reqwest::Client::new()
        .post(format!("{base}/roles"))
        .bearer_auth(token)
        .json(&json!({ "name": name, "permissions": permissions, "priority": 1 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    resp["id"].as_str().unwrap().to_string()
}

async fn assign_role(base: &str, token: &str, pubkey: &str, role_id: &str) {
    let resp = reqwest::Client::new()
        .put(format!("{base}/users/{pubkey}/roles/{role_id}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "assign_role failed: {}",
        resp.status()
    );
}

async fn deny_channel_permission(
    base: &str,
    token: &str,
    channel_id: &str,
    role_id: &str,
    perm: &str,
) {
    let resp = reqwest::Client::new()
        .put(format!(
            "{base}/channels/{channel_id}/permissions/{role_id}"
        ))
        .bearer_auth(token)
        .json(&json!({ "allow": [], "deny": [perm] }))
        .send()
        .await
        .unwrap();
    assert!(
        resp.status().is_success(),
        "deny_channel_permission failed: {}",
        resp.status()
    );
}

// ---------------------------------------------------------------------------
// Minimal, hand-built Ogg Opus fixtures. Real audio content isn't needed --
// only the structural shape the server validator checks: a well-formed Ogg
// page sequence whose first page carries an OpusHead identification header,
// with the final page's granule position encoding total duration.
// ---------------------------------------------------------------------------

fn ogg_page(granule: i64, seq: u32, payload: &[u8]) -> Vec<u8> {
    assert!(
        payload.len() < 255,
        "test fixture uses single-segment lacing only"
    );
    let mut page = Vec::new();
    page.extend_from_slice(b"OggS");
    page.push(0); // version
    page.push(0); // header_type (unused by the validator)
    page.extend_from_slice(&granule.to_le_bytes());
    page.extend_from_slice(&1u32.to_le_bytes()); // bitstream serial number
    page.extend_from_slice(&seq.to_le_bytes()); // page sequence number
    page.extend_from_slice(&0u32.to_le_bytes()); // CRC (unchecked by the validator)
    page.push(1); // number of segments
    page.push(payload.len() as u8); // single-segment lacing value
    page.extend_from_slice(payload);
    page
}

pub(crate) fn build_ogg_opus(duration_ms: i64) -> Vec<u8> {
    let mut head_payload = Vec::new();
    head_payload.extend_from_slice(b"OpusHead");
    head_payload.push(1); // version
    head_payload.push(1); // channel count
    head_payload.extend_from_slice(&0u16.to_le_bytes()); // pre-skip
    head_payload.extend_from_slice(&48_000u32.to_le_bytes()); // input sample rate
    head_payload.extend_from_slice(&0i16.to_le_bytes()); // output gain
    head_payload.push(0); // channel mapping family

    let mut tags_payload = Vec::new();
    tags_payload.extend_from_slice(b"OpusTags");
    tags_payload.extend_from_slice(&0u32.to_le_bytes()); // vendor string length
    tags_payload.extend_from_slice(&0u32.to_le_bytes()); // comment list length

    let granule = (duration_ms * 48_000) / 1000;
    let data_payload = vec![0u8; 20]; // opaque "opus packet" bytes

    let mut out = Vec::new();
    out.extend(ogg_page(0, 0, &head_payload));
    out.extend(ogg_page(-1, 1, &tags_payload));
    out.extend(ogg_page(granule, 2, &data_payload));
    out
}

pub(crate) async fn upload_clip(
    base: &str,
    token: &str,
    name: &str,
    emoji: Option<&str>,
    audio: Vec<u8>,
) -> reqwest::Response {
    let mut form = reqwest::multipart::Form::new().text("name", name.to_string());
    if let Some(e) = emoji {
        form = form.text("emoji", e.to_string());
    }
    let part = reqwest::multipart::Part::bytes(audio)
        .file_name("clip.ogg")
        .mime_str("audio/ogg")
        .unwrap();
    form = form.part("audio", part);

    reqwest::Client::new()
        .post(format!("{base}/soundboard"))
        .bearer_auth(token)
        .multipart(form)
        .send()
        .await
        .unwrap()
}

// ---------------------------------------------------------------------------
// Upload / list / audio bytes
// ---------------------------------------------------------------------------

#[tokio::test]
async fn upload_happy_path_lists_and_serves_audio() {
    let (base, _state, _guard) = start_hub().await;
    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;

    let audio = build_ogg_opus(3_000);
    let resp = upload_clip(&base, &owner_token, "Airhorn", Some("📯"), audio.clone()).await;
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    let clip: Value = resp.json().await.unwrap();
    assert_eq!(clip["name"], "Airhorn");
    assert_eq!(clip["emoji"], "📯");
    assert_eq!(clip["duration_ms"], 3_000);
    assert_eq!(clip["size_bytes"], audio.len());
    let clip_id = clip["id"].as_str().unwrap().to_string();

    let list: Vec<Value> = reqwest::Client::new()
        .get(format!("{base}/soundboard"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list.iter().any(|c| c["id"] == clip_id));

    let audio_resp = reqwest::Client::new()
        .get(format!("{base}/soundboard/{clip_id}/audio"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(audio_resp.status(), reqwest::StatusCode::OK);
    let content_type = audio_resp
        .headers()
        .get(reqwest::header::CONTENT_TYPE)
        .unwrap()
        .to_str()
        .unwrap()
        .to_string();
    assert_eq!(content_type, "audio/ogg");
    let bytes = audio_resp.bytes().await.unwrap();
    assert_eq!(bytes.as_ref(), audio.as_slice());
}

#[tokio::test]
async fn upload_rejects_uploader_without_manage_soundboard() {
    let (base, _state, _guard) = start_hub().await;
    let _owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let resp = upload_clip(&base, &member_token, "Nope", None, build_ogg_opus(1_000)).await;
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn upload_rejects_oversize_file() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;

    // Content doesn't need to be valid Ogg -- the size cap is enforced
    // during multipart read, before format validation runs.
    let oversized = vec![0u8; 512 * 1024 + 1];
    let resp = upload_clip(&base, &owner_token, "TooBig", None, oversized).await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_rejects_too_long_duration() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;

    let resp = upload_clip(&base, &owner_token, "TooLong", None, build_ogg_opus(12_000)).await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn upload_rejects_bad_format() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;

    let resp = upload_clip(
        &base,
        &owner_token,
        "NotOgg",
        None,
        b"definitely not ogg".to_vec(),
    )
    .await;
    assert_eq!(resp.status(), reqwest::StatusCode::BAD_REQUEST);
}

/// There is no count cap: how many clips a hub holds is its operator's call
/// (#448). The list pages in the hub's dialect, by name, without gaps or
/// repeats.
#[tokio::test]
async fn no_clip_cap_and_the_list_pages() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;

    for i in 0..51 {
        let resp = upload_clip(
            &base,
            &owner_token,
            &format!("clip-{i:02}"),
            None,
            build_ogg_opus(500),
        )
        .await;
        assert_eq!(
            resp.status(),
            reqwest::StatusCode::CREATED,
            "clip {i} should upload"
        );
    }

    let client = reqwest::Client::new();
    let mut names = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let mut url = format!("{base}/soundboard?limit=20");
        if let Some(c) = &cursor {
            url.push_str(&format!("&cursor={c}"));
        }
        let page: Vec<Value> = client
            .get(url)
            .bearer_auth(&owner_token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        if page.is_empty() {
            break;
        }
        cursor = page.last().map(|c| c["id"].as_str().unwrap().to_string());
        names.extend(page.iter().map(|c| c["name"].as_str().unwrap().to_string()));
    }
    let expected: Vec<String> = (0..51).map(|i| format!("clip-{i:02}")).collect();
    assert_eq!(names, expected);
}

// ---------------------------------------------------------------------------
// Delete
// ---------------------------------------------------------------------------

#[tokio::test]
async fn delete_clip_removes_metadata_and_audio() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;

    let resp = upload_clip(&base, &owner_token, "Bye", None, build_ogg_opus(1_000)).await;
    let clip: Value = resp.json().await.unwrap();
    let clip_id = clip["id"].as_str().unwrap().to_string();

    let del = reqwest::Client::new()
        .delete(format!("{base}/soundboard/{clip_id}"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), reqwest::StatusCode::NO_CONTENT);

    let list: Vec<Value> = reqwest::Client::new()
        .get(format!("{base}/soundboard"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(!list.iter().any(|c| c["id"] == clip_id));

    let audio_resp = reqwest::Client::new()
        .get(format!("{base}/soundboard/{clip_id}/audio"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(audio_resp.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn delete_clip_rejects_uploader_without_manage_soundboard() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member_token = authenticate_http(&base, &Identity::generate()).await;

    let resp = upload_clip(
        &base,
        &owner_token,
        "Protected",
        None,
        build_ogg_opus(1_000),
    )
    .await;
    let clip: Value = resp.json().await.unwrap();
    let clip_id = clip["id"].as_str().unwrap().to_string();

    let del = reqwest::Client::new()
        .delete(format!("{base}/soundboard/{clip_id}"))
        .bearer_auth(&member_token)
        .send()
        .await
        .unwrap();
    assert_eq!(del.status(), reqwest::StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// /played — attribution broadcast + channel-scoped use_soundboard gate
// ---------------------------------------------------------------------------

async fn connect_ws(
    base: &str,
    token: &str,
) -> tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>> {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    ws
}

#[tokio::test]
async fn played_broadcasts_soundboard_played_to_channel() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let ch = create_channel(&base, &owner_token, "played-broadcast").await;
    let role_id = create_role(&base, &owner_token, "Speaker", &["voice.soundboard.use"]).await;
    assign_role(&base, &owner_token, &member.public_key_hex(), &role_id).await;

    let resp = upload_clip(
        &base,
        &owner_token,
        "Airhorn",
        Some("📯"),
        build_ogg_opus(1_000),
    )
    .await;
    let clip: Value = resp.json().await.unwrap();
    let clip_id = clip["id"].as_str().unwrap().to_string();

    // Connect after the role is assigned so auto-subscribe sees current
    // readable channels; drain frames until "hello" so we know we're past
    // connection setup.
    let ws = connect_ws(&base, &member_token).await;
    let (_tx, mut rx) = ws.split();
    loop {
        let msg = tokio::time::timeout(std::time::Duration::from_secs(2), rx.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let TsMessage::Text(t) = msg {
            if serde_json::from_str::<Value>(&t).unwrap()["type"] == "hello" {
                break;
            }
        }
    }

    let played = reqwest::Client::new()
        .post(format!("{base}/soundboard/{clip_id}/played"))
        .bearer_auth(&member_token)
        .json(&json!({ "channel_id": ch.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(played.status(), reqwest::StatusCode::NO_CONTENT);

    let event = tokio::time::timeout(std::time::Duration::from_secs(15), async {
        loop {
            let msg = rx.next().await.unwrap().unwrap();
            if let TsMessage::Text(t) = msg {
                let v: Value = serde_json::from_str(&t).unwrap();
                if v["type"] == "soundboard_played" {
                    return v;
                }
            }
        }
    })
    .await
    .expect("expected a soundboard_played event before timeout");

    assert_eq!(event["channel_id"], ch.id);
    assert_eq!(event["clip_id"], clip_id);
    assert_eq!(event["clip_name"], "Airhorn");
    assert_eq!(event["emoji"], "📯");
    assert_eq!(event["public_key"], member.public_key_hex());
}

#[tokio::test]
async fn played_denied_by_channel_scoped_use_soundboard_deny() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let ch = create_channel(&base, &owner_token, "played-denied").await;
    let role_id = create_role(&base, &owner_token, "Speaker2", &["voice.soundboard.use"]).await;
    assign_role(&base, &owner_token, &member.public_key_hex(), &role_id).await;

    let resp = upload_clip(&base, &owner_token, "Trombone", None, build_ogg_opus(1_000)).await;
    let clip: Value = resp.json().await.unwrap();
    let clip_id = clip["id"].as_str().unwrap().to_string();

    // Deny use_soundboard for this role specifically on this channel --
    // the hub-wide grant from the role still applies elsewhere.
    deny_channel_permission(
        &base,
        &owner_token,
        &ch.id,
        &role_id,
        "voice.soundboard.use",
    )
    .await;

    let played = reqwest::Client::new()
        .post(format!("{base}/soundboard/{clip_id}/played"))
        .bearer_auth(&member_token)
        .json(&json!({ "channel_id": ch.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(played.status(), reqwest::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn played_rejects_member_without_use_soundboard() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member_token = authenticate_http(&base, &Identity::generate()).await;

    let ch = create_channel(&base, &owner_token, "played-no-perm").await;
    let resp = upload_clip(&base, &owner_token, "Silence", None, build_ogg_opus(1_000)).await;
    let clip: Value = resp.json().await.unwrap();
    let clip_id = clip["id"].as_str().unwrap().to_string();

    let played = reqwest::Client::new()
        .post(format!("{base}/soundboard/{clip_id}/played"))
        .bearer_auth(&member_token)
        .json(&json!({ "channel_id": ch.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(played.status(), reqwest::StatusCode::FORBIDDEN);
}

/// A hub starts with a default soundboard, installed once (#447): six clips
/// with an emoji and no uploader, reported as "". A deleted default does not
/// come back on the next start.
#[tokio::test]
async fn default_soundboard_is_installed_once() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let client = reqwest::Client::new();
    let list = |client: reqwest::Client, token: String| {
        let base = base.clone();
        async move {
            client
                .get(format!("{base}/soundboard"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .json::<Vec<Value>>()
                .await
                .unwrap()
        }
    };

    wavvon_hub::routes::soundboard::seed_default_clips(&state.db)
        .await
        .unwrap();
    let clips = list(client.clone(), owner_token.clone()).await;
    assert_eq!(clips.len(), 6);
    assert!(clips
        .iter()
        .all(|c| c["uploader"] == "" && c["emoji"].is_string()));

    let first = clips[0]["id"].as_str().unwrap().to_string();
    let deleted = client
        .delete(format!("{base}/soundboard/{first}"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(deleted.status(), reqwest::StatusCode::NO_CONTENT);

    wavvon_hub::routes::soundboard::seed_default_clips(&state.db)
        .await
        .unwrap();
    assert_eq!(list(client, owner_token).await.len(), 5);
}

async fn patch_clip_secs(base: &str, token: &str, secs: i64) -> reqwest::Response {
    reqwest::Client::new()
        .patch(format!("{base}/soundboard/settings"))
        .bearer_auth(token)
        .json(&json!({ "max_clip_secs": secs }))
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn clip_limit_defaults_and_follows_the_setting() {
    let (base, _state, _guard) = start_hub().await;
    let owner = authenticate_http(&base, &Identity::generate()).await;
    let member = authenticate_http(&base, &Identity::generate()).await;

    let get = |token: String| {
        let base = base.clone();
        async move {
            reqwest::Client::new()
                .get(format!("{base}/soundboard/settings"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .json::<Value>()
                .await
                .unwrap()
        }
    };
    let s = get(member.clone()).await;
    assert_eq!(s["max_clip_secs"], 10);
    assert_eq!(s["max_clip_bytes"], 512 * 1024);

    assert_eq!(
        upload_clip(&base, &owner, "Long", None, build_ogg_opus(30_000))
            .await
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );

    assert!(patch_clip_secs(&base, &owner, 40)
        .await
        .status()
        .is_success());
    let s = get(member).await;
    assert_eq!(s["max_clip_secs"], 40);
    assert_eq!(s["max_clip_bytes"], 4 * 512 * 1024);
    assert_eq!(
        upload_clip(&base, &owner, "Long", None, build_ogg_opus(30_000))
            .await
            .status(),
        reqwest::StatusCode::CREATED
    );
    assert_eq!(
        upload_clip(&base, &owner, "Longer", None, build_ogg_opus(45_000))
            .await
            .status(),
        reqwest::StatusCode::BAD_REQUEST
    );

    assert!(patch_clip_secs(&base, &owner, 2)
        .await
        .status()
        .is_success());
    let list: Value = reqwest::Client::new()
        .get(format!("{base}/soundboard"))
        .bearer_auth(&owner)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(list
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c["name"] == "Long" && c["duration_ms"] == 30_000));
}

#[tokio::test]
async fn clip_limit_setting_is_bounded_and_manager_only() {
    let (base, _state, _guard) = start_hub().await;
    let owner = authenticate_http(&base, &Identity::generate()).await;
    let member = authenticate_http(&base, &Identity::generate()).await;

    for bad in [0, 61, -5] {
        assert_eq!(
            patch_clip_secs(&base, &owner, bad).await.status(),
            reqwest::StatusCode::BAD_REQUEST
        );
    }
    assert_eq!(
        patch_clip_secs(&base, &member, 20).await.status(),
        reqwest::StatusCode::FORBIDDEN
    );
}

// ---------------------------------------------------------------------------
// PATCH /soundboard/:id — the clip's icon
// ---------------------------------------------------------------------------

async fn patch_clip(base: &str, token: &str, id: &str, body: Value) -> reqwest::Response {
    reqwest::Client::new()
        .patch(format!("{base}/soundboard/{id}"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap()
}

#[tokio::test]
async fn a_clip_icon_is_changed_and_cleared_in_place() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let clip: Value = upload_clip(
        &base,
        &owner_token,
        "Horn",
        Some("📯"),
        build_ogg_opus(1_000),
    )
    .await
    .json()
    .await
    .unwrap();
    let id = clip["id"].as_str().unwrap();

    let r = patch_clip(&base, &owner_token, id, json!({ "emoji": "🚀" })).await;
    assert_eq!(r.status(), reqwest::StatusCode::OK);
    let updated: Value = r.json().await.unwrap();
    assert_eq!(updated["id"], clip["id"]);
    assert_eq!(updated["name"], "Horn");
    assert_eq!(updated["emoji"], "🚀");
    assert_eq!(updated["duration_ms"], clip["duration_ms"]);

    let r = patch_clip(&base, &owner_token, id, json!({ "emoji": null })).await;
    assert_eq!(r.json::<Value>().await.unwrap()["emoji"], Value::Null);
    let r = patch_clip(&base, &owner_token, id, json!({ "emoji": "🎉" })).await;
    assert_eq!(r.json::<Value>().await.unwrap()["emoji"], "🎉");
    let r = patch_clip(&base, &owner_token, id, json!({ "emoji": "" })).await;
    assert_eq!(r.json::<Value>().await.unwrap()["emoji"], Value::Null);

    let list: Vec<Value> = reqwest::Client::new()
        .get(format!("{base}/soundboard"))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let listed = list.iter().find(|c| c["id"] == clip["id"]).unwrap();
    assert_eq!(listed["emoji"], Value::Null);

    let r = patch_clip(
        &base,
        &owner_token,
        "no-such-clip",
        json!({ "emoji": "🚀" }),
    )
    .await;
    assert_eq!(r.status(), reqwest::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn changing_a_clip_icon_needs_manage_soundboard() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate_http(&base, &Identity::generate()).await;
    let member_token = authenticate_http(&base, &Identity::generate()).await;
    let clip: Value = upload_clip(
        &base,
        &owner_token,
        "Horn",
        Some("📯"),
        build_ogg_opus(1_000),
    )
    .await
    .json()
    .await
    .unwrap();
    let id = clip["id"].as_str().unwrap();

    let r = patch_clip(&base, &member_token, id, json!({ "emoji": "🚀" })).await;
    assert_eq!(r.status(), reqwest::StatusCode::FORBIDDEN);
}
