use std::sync::Arc;

use futures_util::StreamExt;
use serde_json::json;
use tokio_tungstenite::tungstenite::Message;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

// A socket is authenticated once, at the handshake, so deleting a banned or
// kicked member's sessions logged nobody out of a tab already connected: it
// kept receiving every channel they could read, and stayed in voice.
//
// Multi-thread: the closed socket's cleanup runs on the hub's tasks, and on
// a single-threaded test runtime they wait behind the database teardown,
// which then waits for them -- a minute of pool timeout per test.

async fn start_hub() -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;
    let state = Arc::new(common::base_state(db));
    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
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

/// True once the server closes the socket, false if it is still open after
/// a few seconds.
async fn closed_by_server(
    base: &str,
    token: &str,
    act: impl std::future::Future<Output = ()>,
) -> bool {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (mut ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let _ = ws.next().await;
    act.await;
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match ws.next().await {
                None | Some(Err(_)) | Some(Ok(Message::Close(_))) => return,
                Some(Ok(_)) => {}
            }
        }
    })
    .await
    .is_ok()
}

async fn moderate(path: &str) {
    let (base, _state, _guard) = start_hub().await;
    let owner = Identity::generate();
    let owner_token = authenticate(&base, &owner).await;
    let member = Identity::generate();
    let member_token = authenticate(&base, &member).await;

    let client = reqwest::Client::new();
    let body = json!({ "target_public_key": member.public_key_hex(), "reason": "test" });
    let closed = closed_by_server(&base, &member_token, async {
        let r = client
            .post(format!("{base}{path}"))
            .bearer_auth(&owner_token)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{path}: {}", r.status());
    })
    .await;
    assert!(closed, "{path} left the member's socket open");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_ban_closes_the_members_open_socket() {
    moderate("/moderation/bans").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_kick_closes_the_members_open_socket() {
    moderate("/moderation/kick").await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revocation_closes_the_devices_open_socket() {
    let (base, _state, _guard) = start_hub().await;
    let device = Identity::generate();
    let token = authenticate(&base, &device).await;
    let master = device.master().unwrap();
    let (master_pk, device_pk) = (master.public_key_hex(), device.public_key_hex());

    let client = reqwest::Client::new();
    let bytes = wavvon_identity::SubkeyCert::signing_bytes(
        &master_pk,
        &device_pk,
        "phone",
        1_700_000_000,
        None,
        &[],
    );
    let cert = wavvon_identity::SubkeyCert {
        master_pubkey: master_pk.clone(),
        subkey_pubkey: device_pk.clone(),
        device_label: "phone".to_string(),
        issued_at: 1_700_000_000,
        not_after: None,
        fallback_hubs: vec![],
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    };
    let r = client
        .post(format!("{base}/identity/{master_pk}/devices"))
        .bearer_auth(&token)
        .json(&cert)
        .send()
        .await
        .unwrap();
    assert!(r.status().is_success(), "devices: {}", r.status());

    let bytes = wavvon_identity::RevocationEntry::signing_bytes(&master_pk, &device_pk, 1);
    let revocation = wavvon_identity::RevocationEntry {
        master_pubkey: master_pk.clone(),
        subkey_pubkey: device_pk,
        revoked_at: 1,
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    };
    let closed = closed_by_server(&base, &token, async {
        let r = client
            .post(format!("{base}/identity/{master_pk}/revocations"))
            .json(&revocation)
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "revocations: {}", r.status());
    })
    .await;
    assert!(closed, "the revocation left the device's socket open");
}

// A federated hard-reject ends the live sessions the way a local ban does
// (#487). Before, only new logins and message submission were refused: an
// open tab kept reading every channel and stayed in voice.

async fn banlist_server(issuer: &Identity, target: &str) -> String {
    let payload = json!({
        "issuer_pubkey": issuer.public_key_hex(),
        "issued_at": 1,
        "entries": [{ "master_pubkey": target, "reason": "spam", "added_at": 1 }],
    });
    let sig = issuer.sign(serde_json::to_string(&payload).unwrap().as_bytes());
    let body = json!({ "payload": payload, "signature": hex::encode(sig.to_bytes()) });
    let app = axum::Router::new().route(
        "/federation/banlist",
        axum::routing::get(move || {
            let b = body.clone();
            async move { axum::Json(b) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

async fn assert_token_refused(base: &str, token: &str) {
    let r = reqwest::Client::new()
        .get(format!("{base}/me"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        r.status(),
        401,
        "the member's session outlived the hard-reject"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_hard_reject_sync_closes_the_members_open_socket() {
    let (base, state, _guard) = start_hub().await;
    let _owner = authenticate(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let token = authenticate(&base, &member).await;

    let issuer = Identity::generate();
    let url = banlist_server(&issuer, &member.public_key_hex()).await;
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at) VALUES ($1, 'hard-reject', 0)",
    )
    .bind(&url)
    .execute(&state.db)
    .await
    .unwrap();

    let closed = closed_by_server(&base, &token, async {
        wavvon_hub::banlist_worker::sync_one_source(&state, &url).await;
    })
    .await;
    assert!(closed, "a hard-reject sync left the member's socket open");
    assert_token_refused(&base, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn switching_a_source_to_hard_reject_closes_the_members_open_socket() {
    let (base, state, _guard) = start_hub().await;
    let owner_token = authenticate(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let token = authenticate(&base, &member).await;

    let issuer = Identity::generate().public_key_hex();
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at, issuer_pubkey)
         VALUES ('https://source.example', 'soft-flag', 0, $1)",
    )
    .bind(&issuer)
    .execute(&state.db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO federated_bans (source_hub_pubkey, target_master_pubkey, added_at, synced_at)
         VALUES ($1, $2, 0, 0)",
    )
    .bind(&issuer)
    .bind(member.public_key_hex())
    .execute(&state.db)
    .await
    .unwrap();

    let client = reqwest::Client::new();
    let closed = closed_by_server(&base, &token, async {
        let r = client
            .patch(format!("{base}/admin/banlist/sources"))
            .bearer_auth(&owner_token)
            .json(&json!({ "url": "https://source.example", "policy": "hard-reject" }))
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
    })
    .await;
    assert!(
        closed,
        "switching to hard-reject left the member's socket open"
    );
    assert_token_refused(&base, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_blacklist_override_closes_the_members_open_socket() {
    let (base, _state, _guard) = start_hub().await;
    let owner_token = authenticate(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let token = authenticate(&base, &member).await;

    let client = reqwest::Client::new();
    let closed = closed_by_server(&base, &token, async {
        let r = client
            .post(format!("{base}/admin/banlist/overrides"))
            .bearer_auth(&owner_token)
            .json(
                &json!({ "target_pubkey": member.public_key_hex(), "override_type": "blacklist" }),
            )
            .send()
            .await
            .unwrap();
        assert!(r.status().is_success(), "{}", r.status());
    })
    .await;
    assert!(closed, "a blacklist override left the member's socket open");
    assert_token_refused(&base, &token).await;
}

#[tokio::test(flavor = "multi_thread")]
async fn a_soft_flag_source_leaves_the_member_connected() {
    let (base, state, _guard) = start_hub().await;
    let _owner = authenticate(&base, &Identity::generate()).await;
    let member = Identity::generate();
    let token = authenticate(&base, &member).await;

    let issuer = Identity::generate();
    let url = banlist_server(&issuer, &member.public_key_hex()).await;
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at) VALUES ($1, 'soft-flag', 0)",
    )
    .bind(&url)
    .execute(&state.db)
    .await
    .unwrap();

    let closed = closed_by_server(&base, &token, async {
        wavvon_hub::banlist_worker::sync_one_source(&state, &url).await;
    })
    .await;
    assert!(!closed, "a soft-flag entry closed the member's socket");
}
