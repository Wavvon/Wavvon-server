//! Roles changing (created, assigned, removed) broadcast a `roles_updated` WS
//! event hub-wide, so a member's client learns a role it was just given
//! without a reload (Wavvon-server#586).
use std::sync::Arc;

use futures_util::StreamExt;
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TsMessage;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

/// Boot a real TCP listener on a random port -- a real socket is needed
/// because `tokio_tungstenite` speaks actual TCP, unlike `wavvon_test_server`.
/// Mirrors `squad_rooms_flow.rs`'s `start_hub`.
async fn start_hub() -> (String, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: "roles-updated-test".to_string(),
        ..common::base_state(db)
    });

    let app = server::create_router(state);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });

    (url, guard)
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

async fn connect_ws(
    base: &str,
    token: &str,
) -> futures_util::stream::SplitStream<
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>,
> {
    let ws_url = format!("{}/ws?token={}", base.replace("http://", "ws://"), token);
    let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
    let (_tx, rx) = ws.split();
    rx
}

async fn next_frame_of_type(
    rx: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
    want: &str,
    timeout: std::time::Duration,
) -> Option<Value> {
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let msg = match tokio::time::timeout(remaining, rx.next()).await {
            Ok(Some(Ok(m))) => m,
            _ => return None,
        };
        if let TsMessage::Text(t) = msg {
            let v: Value = serde_json::from_str(&t).unwrap();
            if v["type"] == want {
                return Some(v);
            }
        }
    }
}

fn drain(
    rx: &mut futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
) -> impl std::future::Future<Output = ()> + '_ {
    async move {
        while tokio::time::timeout(std::time::Duration::from_millis(200), rx.next())
            .await
            .is_ok()
        {}
    }
}

#[tokio::test]
async fn creating_assigning_and_removing_a_role_broadcast_roles_updated() {
    let (base, _guard) = start_hub().await;
    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let mut rx = connect_ws(&base, &member_token).await;
    drain(&mut rx).await;
    let http = reqwest::Client::new();

    let role: Value = http
        .post(format!("{base}/roles"))
        .bearer_auth(&owner_token)
        .json(&json!({ "name": "Raiders", "permissions": [], "priority": 3 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let role_id = role["id"].as_str().unwrap().to_string();
    assert!(
        next_frame_of_type(&mut rx, "roles_updated", std::time::Duration::from_secs(15))
            .await
            .is_some(),
        "creating a role must announce roles_updated"
    );

    let resp = http
        .put(format!(
            "{base}/users/{}/roles/{role_id}",
            member.public_key_hex()
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{resp:?}");
    assert!(
        next_frame_of_type(&mut rx, "roles_updated", std::time::Duration::from_secs(15))
            .await
            .is_some(),
        "assigning a role must announce roles_updated"
    );

    // Removing closes the member's sockets so access is computed again; a
    // second watcher (the owner) still hears it.
    let mut owner_rx = connect_ws(&base, &owner_token).await;
    drain(&mut owner_rx).await;
    let resp = http
        .delete(format!(
            "{base}/users/{}/roles/{role_id}",
            member.public_key_hex()
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{resp:?}");
    assert!(
        next_frame_of_type(
            &mut owner_rx,
            "roles_updated",
            std::time::Duration::from_secs(15)
        )
        .await
        .is_some(),
        "removing a role must announce roles_updated"
    );
}

#[tokio::test]
async fn a_refused_role_change_announces_nothing() {
    let (base, _guard) = start_hub().await;
    let owner = Identity::generate();
    let owner_token = authenticate_http(&base, &owner).await;
    let member = Identity::generate();
    let member_token = authenticate_http(&base, &member).await;

    let mut rx = connect_ws(&base, &owner_token).await;
    drain(&mut rx).await;
    let resp = reqwest::Client::new()
        .post(format!("{base}/roles"))
        .bearer_auth(&member_token)
        .json(&json!({ "name": "Sneaky", "permissions": [], "priority": 1 }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN);
    assert!(
        next_frame_of_type(&mut rx, "roles_updated", std::time::Duration::from_secs(2))
            .await
            .is_none(),
        "a refused change must not announce roles_updated"
    );
}
