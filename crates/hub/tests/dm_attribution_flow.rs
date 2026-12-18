//! Paired-device DM attribution & cert-chained verification
//! (docs/docs/decisions.md "Paired-device DMs attribute to canonical via
//! cert-chained envelopes").
//!
//! Covers: a paired device (subkey, no cert) attaching a `signer_cert` to an
//! encrypted 1:1 DM envelope attributes the stored/broadcast message to the
//! canonical (master) identity; the cert-less path is unchanged (regression);
//! a bad/mismatched cert is rejected; and a federated hub accepts + attributes
//! a `signer_cert`-bearing DM without a session.

use std::collections::HashMap;
use std::sync::Arc;

use serde_json::json;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::dm_models::ConversationResponse;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::{DeviceSubkey, Identity, MasterIdentity, SubkeyCert};
use wavvon_test_server::TestServer;

use crate::common;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn make_cert(master: &MasterIdentity, subkey_pubkey: &str, label: &str) -> SubkeyCert {
    let master_pubkey = master.public_key_hex();
    let issued_at = 1_700_000_000;
    let bytes =
        SubkeyCert::signing_bytes(&master_pubkey, subkey_pubkey, label, issued_at, None, &[]);
    let signature = hex::encode(master.sign(&bytes).to_bytes());
    SubkeyCert {
        master_pubkey,
        subkey_pubkey: subkey_pubkey.to_string(),
        device_label: label.to_string(),
        issued_at,
        not_after: None,
        fallback_hubs: vec![],
        signature,
    }
}

async fn auth_with_cert(
    server: &TestServer,
    subkey: &DeviceSubkey,
    cert: Option<&SubkeyCert>,
) -> String {
    let pub_key = subkey.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        subkey.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let mut body = json!({
        "public_key": pub_key,
        "challenge": challenge.challenge,
        "signature": hex::encode(signature.to_bytes()),
    });
    if let Some(cert) = cert {
        body["subkey_cert"] = serde_json::to_value(cert).unwrap();
    }

    let resp = server.post("/auth/verify").json(&body).await;
    resp.assert_status_ok();
    let verify: VerifyResponse = resp.json();
    verify.token
}

/// Build a valid v3 1:1 encrypted DM envelope signed by `signer` (the actual
/// signing key used) with `sender_pubkey` (the canonical identity the
/// envelope claims to be from) and an optional `signer_cert`. The slots are
/// opaque to the hub, so one for a made-up device stands in for them.
fn make_encrypted_envelope(
    signer: &dyn Fn(&[u8]) -> Vec<u8>,
    sender_pubkey: &str,
    conv_id: &str,
    signer_cert: Option<&SubkeyCert>,
) -> serde_json::Value {
    let message_id = uuid::Uuid::new_v4().to_string();
    let slots = vec![wavvon_identity::DmSlot {
        device_id: "11".repeat(16),
        dh_pubkey_hex: "aa".repeat(32),
        message_index: 0,
        prev_count: 0,
        key_ct_hex: "bb".repeat(48),
    }];
    let body_nonce_hex = "01".repeat(12);
    let body_ct_hex = "cc".repeat(20);
    let sender_device_id = "22".repeat(16);
    let signing_bytes = wavvon_identity::dm_v3_signing_bytes(
        conv_id,
        &message_id,
        &sender_device_id,
        &body_nonce_hex,
        &body_ct_hex,
        &slots,
    );

    let mut env = json!({
        "v": 3,
        "conv_id": conv_id,
        "message_id": message_id,
        "sender_pubkey": sender_pubkey,
        "sender_device_id": sender_device_id,
        "body_nonce_hex": body_nonce_hex,
        "body_ct_hex": body_ct_hex,
        "slots": slots,
        "signature_hex": hex::encode(signer(&signing_bytes)),
    });
    if let Some(cert) = signer_cert {
        env["signer_cert"] = serde_json::to_value(cert).unwrap();
    }
    env
}

// ---------------------------------------------------------------------------
// Happy path: paired device (subkey + cert) attributes to canonical
// ---------------------------------------------------------------------------

#[tokio::test]
async fn paired_device_encrypted_dm_attributes_to_canonical() {
    let server = common::setup().await;

    // Alice's master identity, paired "phone" subkey.
    let alice_master_identity = Identity::generate();
    let alice_master = alice_master_identity.master().unwrap();
    let phone = DeviceSubkey::generate("phone".into());
    let phone_cert = make_cert(&alice_master, &phone.public_key_hex(), "phone");
    let alice_token = auth_with_cert(&server, &phone, Some(&phone_cert)).await;
    let alice_canonical = alice_master.public_key_hex();

    let bob = Identity::generate();
    let bob_token = common::authenticate(&server, &bob).await;

    // Conversation between Alice's canonical identity and Bob.
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();
    assert!(
        conv.members.contains(&alice_canonical),
        "conversation should be keyed to Alice's canonical pubkey, not her subkey"
    );

    // Alice's phone signs the envelope with its own (subkey) key, attaches
    // its cert, but claims sender_pubkey = canonical (Mechanism B).
    let envelope = make_encrypted_envelope(
        &|msg| phone.sign(msg).to_bytes().to_vec(),
        &alice_canonical,
        &conv.id,
        Some(&phone_cert),
    );

    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let msg: serde_json::Value = resp.json();
    assert_eq!(
        msg["sender"], alice_canonical,
        "stored/broadcast sender must be the canonical identity, not the subkey"
    );

    // Bob reads it back — same attribution.
    let resp = server
        .get(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&bob_token)
        .await;
    resp.assert_status_ok();
    let messages: serde_json::Value = resp.json();
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["sender"], alice_canonical);
    assert_eq!(
        arr[0]["encrypted_envelope"]["signer_cert"]["subkey_pubkey"],
        phone.public_key_hex()
    );
}

// ---------------------------------------------------------------------------
// Regression: cert-less encrypted DM path is unchanged
// ---------------------------------------------------------------------------

#[tokio::test]
async fn certless_encrypted_dm_unchanged() {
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

    // No cert: primary device signs directly as its own (canonical) key.
    let envelope = make_encrypted_envelope(
        &|msg| alice.sign(msg).to_bytes().to_vec(),
        &alice.public_key_hex(),
        &conv.id,
        None,
    );

    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let msg: serde_json::Value = resp.json();
    assert_eq!(msg["sender"], alice.public_key_hex());
    assert!(msg["encrypted_envelope"]["signer_cert"].is_null());
}

// ---------------------------------------------------------------------------
// Rejections
// ---------------------------------------------------------------------------

#[tokio::test]
async fn dm_rejects_signer_cert_for_different_master() {
    let server = common::setup().await;

    let alice_master_identity = Identity::generate();
    let alice_master = alice_master_identity.master().unwrap();
    let phone = DeviceSubkey::generate("phone".into());
    let phone_cert = make_cert(&alice_master, &phone.public_key_hex(), "phone");
    let alice_token = auth_with_cert(&server, &phone, Some(&phone_cert)).await;
    let alice_canonical = alice_master.public_key_hex();

    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();

    // A validly-signed cert, but for a DIFFERENT master than the one bound
    // to this authenticated session — must not be accepted as attribution
    // proof for Alice's session.
    let other_master = Identity::generate().master().unwrap();
    let mismatched_cert = make_cert(&other_master, &phone.public_key_hex(), "phone");

    let envelope = make_encrypted_envelope(
        &|msg| phone.sign(msg).to_bytes().to_vec(),
        &alice_canonical,
        &conv.id,
        Some(&mismatched_cert),
    );

    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dm_rejects_tampered_signer_cert_signature() {
    let server = common::setup().await;

    let alice_master_identity = Identity::generate();
    let alice_master = alice_master_identity.master().unwrap();
    let phone = DeviceSubkey::generate("phone".into());
    let phone_cert = make_cert(&alice_master, &phone.public_key_hex(), "phone");
    let alice_token = auth_with_cert(&server, &phone, Some(&phone_cert)).await;
    let alice_canonical = alice_master.public_key_hex();

    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();

    // Tamper with the cert's device_label post-signing so its signature no
    // longer verifies.
    let mut tampered_cert = phone_cert.clone();
    tampered_cert.device_label = "tampered".to_string();

    let envelope = make_encrypted_envelope(
        &|msg| phone.sign(msg).to_bytes().to_vec(),
        &alice_canonical,
        &conv.id,
        Some(&tampered_cert),
    );

    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn dm_rejects_sender_pubkey_not_matching_session() {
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

    // Envelope signed correctly by Alice but claiming a different
    // sender_pubkey than the authenticated session.
    let impostor = Identity::generate();
    let envelope = make_encrypted_envelope(
        &|msg| alice.sign(msg).to_bytes().to_vec(),
        &impostor.public_key_hex(),
        &conv.id,
        None,
    );

    let resp = server
        .post(&format!("/conversations/{}/messages", conv.id))
        .authorization_bearer(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

// ---------------------------------------------------------------------------
// Federated: signer_cert accepted and attributed cross-hub
// ---------------------------------------------------------------------------

async fn start_real_hub_with_state(name: &str) -> (String, Arc<AppState>, common::TestDbGuard) {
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

async fn authenticate_http_with_cert(
    hub_url: &str,
    subkey: &DeviceSubkey,
    cert: Option<&SubkeyCert>,
) -> String {
    let client = reqwest::Client::new();
    let pub_key = subkey.public_key_hex();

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
        subkey.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let mut body = json!({
        "public_key": pub_key,
        "challenge": challenge.challenge,
        "signature": hex::encode(signature.to_bytes()),
    });
    if let Some(cert) = cert {
        body["subkey_cert"] = serde_json::to_value(cert).unwrap();
    }

    let verify: VerifyResponse = client
        .post(format!("{hub_url}/auth/verify"))
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    verify.token
}

/// Plain (cert-less) HTTP auth for a normal `Identity`. Mirrors
/// `dms_flow.rs::authenticate_http`.
async fn authenticate_http(hub_url: &str, identity: &Identity) -> String {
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

/// Poll the recipient hub until the federated DM lands (federated delivery
/// is asynchronous). Mirrors `dms_flow.rs::wait_for_federated_dms`.
async fn wait_for_federated_dms(
    client: &reqwest::Client,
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
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn federated_dm_with_signer_cert_accepted_and_attributed() {
    let (hub_a, _hub_a_state, _hub_a_guard) = start_real_hub_with_state("hub-a-attrib").await;
    let (hub_b, hub_b_state, _hub_b_guard) = start_real_hub_with_state("hub-b-attrib").await;
    let client = reqwest::Client::new();

    // Alice pairs a "phone" subkey to her master on Hub A.
    let alice_master_identity = Identity::generate();
    let alice_master = alice_master_identity.master().unwrap();
    let phone = DeviceSubkey::generate("phone".into());
    let phone_cert = make_cert(&alice_master, &phone.public_key_hex(), "phone");
    let alice_token = authenticate_http_with_cert(&hub_a, &phone, Some(&phone_cert)).await;
    let alice_canonical = alice_master.public_key_hex();

    let bob = Identity::generate();
    authenticate_http(&hub_b, &bob).await;

    // Hub B needs to know Bob's plain pubkey to route to — create the
    // cross-hub conversation from Hub A with Bob's real pubkey.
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
    assert!(resp.status().is_success(), "create conversation failed");
    let conv: ConversationResponse = resp.json().await.unwrap();

    // Hub B learns Alice's canonical→master binding via the local users
    // row (the simplest binding tier — mirrors how an already-known sender
    // resolves without a device-registry fetch). Since the canonical
    // identity IS its own subkey-0/entropy master in this test's setup,
    // master_pubkey == public_key here.
    sqlx::query(
        "INSERT INTO users (public_key, first_seen_at, last_seen_at, master_pubkey)
         VALUES ($1, 0, 0, $1) ON CONFLICT (public_key) DO UPDATE SET master_pubkey = $1",
    )
    .bind(&alice_canonical)
    .execute(&hub_b_state.db)
    .await
    .unwrap();

    // Alice's phone sends an encrypted DM signed by its own subkey, cert
    // attached, sender_pubkey = canonical.
    let envelope = make_encrypted_envelope(
        &|msg| phone.sign(msg).to_bytes().to_vec(),
        &alice_canonical,
        &conv.id,
        Some(&phone_cert),
    );
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&json!({ "encrypted_envelope": envelope }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    // Bob reads it from Hub B — attributed to Alice's canonical pubkey.
    let bob_token = authenticate_http(&hub_b, &bob).await;

    let messages = wait_for_federated_dms(&client, &hub_b, &bob_token, &conv.id, 1).await;
    let arr = messages.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    assert_eq!(arr[0]["sender"], alice_canonical);
}

/// #303: a federated DM cannot bind a master to one of this hub's members.
/// The attacker's master signs a cert naming the member as its subkey, serves
/// it from a "home hub" it controls, and sends a DM as the member through a
/// peer token. Before the fix the hub wrote that master into
/// `users.master_pubkey`, and sign-in then seated the attacker's devices as
/// the member.
#[tokio::test]
async fn a_federated_dm_cannot_bind_a_master_to_a_local_member() {
    let (hub, state, _guard) = start_real_hub_with_state("hub-303").await;
    let client = reqwest::Client::new();

    let member = Identity::generate();
    authenticate_http(&hub, &member).await;

    let attacker_identity = Identity::generate();
    let attacker_master = attacker_identity.master().unwrap();
    let device = DeviceSubkey::generate("evil".into());
    let device_cert = make_cert(&attacker_master, &device.public_key_hex(), "evil");
    let claim = make_cert(&attacker_master, &member.public_key_hex(), "claim");

    let devices = axum::Router::new().route(
        "/identity/{master}/devices",
        axum::routing::get(move || {
            let claim = claim.clone();
            async move { axum::Json(vec![claim]) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let evil_url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, devices).await.unwrap() });

    let peer = Identity::generate();
    let peer_token = {
        let challenge: ChallengeResponse = client
            .post(format!("{hub}/auth/challenge"))
            .json(&json!({ "public_key": peer.public_key_hex() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let bytes = hex::decode(&challenge.challenge).unwrap();
        let sig = peer.sign(&wavvon_identity::auth_challenge_signing_bytes(&bytes).unwrap());
        let verify: VerifyResponse = client
            .post(format!("{hub}/auth/verify"))
            .json(&json!({
                "public_key": peer.public_key_hex(),
                "challenge": challenge.challenge,
                "signature": hex::encode(sig.to_bytes()),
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

    let conv_id = "30330330330330330330330330330303";
    let content = "hello";
    let resp = client
        .post(format!("{hub}/federation/dm"))
        .bearer_auth(&peer_token)
        .json(&common::signed_fed_dm(
            |b| device.sign(b).to_bytes(),
            json!({
                "message_id": "30330330330330330330330330330304",
                "conversation_id": conv_id,
                "conv_type": "dm",
                "sender": member.public_key_hex(),
                "members": [member.public_key_hex(), peer.public_key_hex()],
                "content": content,
                "attachments": [],
                "signer_cert": device_cert,
                "sender_hub_url": evil_url,
                "created_at": wavvon_hub::auth::handlers::unix_timestamp(),
            }),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::UNAUTHORIZED);

    let bound: Option<String> =
        sqlx::query_scalar("SELECT master_pubkey FROM users WHERE public_key = $1")
            .bind(member.public_key_hex())
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(bound, None, "no master was bound to the member");
}
