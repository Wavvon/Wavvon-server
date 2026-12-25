use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::device_keys::DeviceKeysResponse;
use wavvon_hub::state::{AppState, DmEvent};
use wavvon_identity::dm::{device_dh_public, generate_device_dh_keypair, generate_device_id};
use wavvon_identity::{
    DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement, Identity, RevocationEntry, SubkeyCert,
};

use crate::common;

pub(crate) use crate::common::Owner;
pub(crate) use crate::common::T0;

/// A device: the key it signs with, its cert, and its DM key.
pub(crate) struct Device {
    pub(crate) signer: Identity,
    pub(crate) cert: SubkeyCert,
    pub(crate) device_id: String,
    pub(crate) dh_pub: String,
}

/// A new device of `owner`: a fresh signing key, certified by the controller.
pub(crate) fn device(owner: &Owner, label: &str) -> Device {
    let signer = Identity::generate();
    let (_, dh_pub) = generate_device_dh_keypair();
    Device {
        cert: owner.cert_for(&signer.public_key_hex(), label),
        signer,
        device_id: generate_device_id(),
        dh_pub: hex::encode(dh_pub),
    }
}

impl Device {
    pub(crate) fn record(&self, owner: &Owner, issued_at: u64) -> DeviceKeyRecord {
        let signer_pubkey = self.signer.public_key_hex();
        let sb = DeviceKeyRecord::signing_bytes(
            &owner.id,
            &self.device_id,
            &signer_pubkey,
            &self.dh_pub,
            "laptop",
            issued_at,
        );
        DeviceKeyRecord {
            identity_id: owner.id.clone(),
            device_id: self.device_id.clone(),
            signer_pubkey,
            dh_pubkey_hex: self.dh_pub.clone(),
            label: "laptop".into(),
            issued_at,
            signer_cert: self.cert.clone(),
            signature: hex::encode(self.signer.sign(&sb).to_bytes()),
        }
    }

    /// Idle policies are the controller's alone.
    pub(crate) fn policy(&self, owner: &Owner, days: u32, sequence: u64) -> DeviceIdlePolicy {
        let seq = owner.chain.sequence();
        let sb =
            DeviceIdlePolicy::signing_bytes(&owner.id, seq, &self.device_id, days, sequence, T0);
        DeviceIdlePolicy {
            identity_id: owner.id.clone(),
            control_seq: seq,
            device_id: self.device_id.clone(),
            max_idle_days: days,
            sequence,
            issued_at: T0,
            signature: owner.sign_hex(&sb),
        }
    }

    pub(crate) fn retirement(&self, owner: &Owner, by_controller: bool) -> DeviceKeyRetirement {
        let seq = owner.chain.sequence();
        let sb = DeviceKeyRetirement::signing_bytes(&owner.id, seq, &self.device_id, T0 + 5);
        let (signer_pubkey, signature) = if by_controller {
            (owner.controller.public_key_hex(), owner.sign_hex(&sb))
        } else {
            (
                self.signer.public_key_hex(),
                hex::encode(self.signer.sign(&sb).to_bytes()),
            )
        };
        DeviceKeyRetirement {
            identity_id: owner.id.clone(),
            control_seq: seq,
            device_id: self.device_id.clone(),
            retired_at: T0 + 5,
            signer_pubkey,
            signature,
        }
    }
}

/// A new identity whose master device signs in, so the hub knows the id and
/// holds its chain: writes for an identity the hub has never met are refused.
pub(crate) async fn join_and_link(server: &wavvon_test_server::TestServer) -> (Owner, String) {
    let owner = Owner::new();
    let token = common::join(server, &owner).await;
    (owner, token)
}

pub(crate) async fn put(
    server: &wavvon_test_server::TestServer,
    owner: &Owner,
    record: &DeviceKeyRecord,
    policy: Option<&DeviceIdlePolicy>,
) -> wavvon_test_server::TestResponse {
    server
        .put(&format!("/identity/{}/device-keys", owner.id))
        .json(&json!({ "record": record, "idle_policy": policy }))
        .await
}

async fn list(
    server: &wavvon_test_server::TestServer,
    owner: &Owner,
    token: Option<&str>,
) -> DeviceKeysResponse {
    let url = format!("/identity/{}/device-keys", owner.id);
    let req = server.get(&url);
    let resp = match token {
        Some(t) => req.authorization_bearer(t).await,
        None => req.await,
    };
    resp.assert_status_ok();
    resp.json()
}

#[tokio::test]
async fn a_device_publishes_its_record_and_anyone_reads_it() {
    let server = common::setup().await;
    let (owner, token) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");
    let record = laptop.record(&owner, T0 + 1);

    put(
        &server,
        &owner,
        &record,
        Some(&laptop.policy(&owner, 90, 1)),
    )
    .await
    .assert_status_ok();
    // Re-sending the same pair, as a client does on every connect, is fine.
    put(
        &server,
        &owner,
        &record,
        Some(&laptop.policy(&owner, 90, 1)),
    )
    .await
    .assert_status_ok();

    let anyone = list(&server, &owner, None).await;
    assert_eq!(anyone.devices.len(), 1);
    assert_eq!(anyone.devices[0].record, record);
    assert_eq!(
        anyone.devices[0]
            .idle_policy
            .as_ref()
            .unwrap()
            .max_idle_days,
        90
    );
    assert!(
        anyone.devices[0].last_seen_at.is_none(),
        "last_seen_at is for the owner's sessions only"
    );
    assert_eq!(
        anyone.control.len(),
        1,
        "the answer carries the chain its records verify under"
    );

    let own = list(&server, &owner, Some(&token)).await;
    assert!(own.devices[0].last_seen_at.is_some());
}

#[tokio::test]
async fn a_device_key_answers_for_its_identity() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");
    let record = laptop.record(&owner, T0 + 1);
    put(&server, &owner, &record, None).await.assert_status_ok();

    // A conversation can name a device by its subkey: the hub answers for the
    // identity that certified it.
    let subkey = owner.master_device.public_key_hex();
    assert_ne!(subkey, owner.id);
    let resp = server.get(&format!("/identity/{subkey}/device-keys")).await;
    resp.assert_status_ok();
    let got: DeviceKeysResponse = resp.json();
    assert_eq!(got.devices.len(), 1);
    assert_eq!(got.devices[0].record, record);
}

#[tokio::test]
async fn a_record_is_refused_when_its_chain_or_target_is_wrong() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");

    let mut forged = laptop.record(&owner, T0);
    forged.dh_pubkey_hex = hex::encode(device_dh_public(&[9u8; 32]));
    put(&server, &owner, &forged, None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // An identity this hub has never met: no chain here, no member.
    let stranger = Owner::new();
    let theirs = device(&stranger, "x");
    put(&server, &stranger, &theirs.record(&stranger, T0), None)
        .await
        .assert_status(StatusCode::CONFLICT);

    // A cert of another identity does not chain to this one.
    server
        .put(&format!("/identity/{}/device-keys", stranger.id))
        .json(&json!({ "record": laptop.record(&owner, T0) }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // A record certified under a key that never was the controller.
    let impostor = Owner::new();
    let mut fake = device(&owner, "fake");
    fake.cert = SubkeyCert::issue(
        &impostor.controller,
        &owner.id,
        0,
        &fake.signer.public_key_hex(),
        "fake",
        T0,
        None,
        vec![],
    );
    put(&server, &owner, &fake.record(&owner, T0), None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_device_key_never_changes() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let mut laptop = device(&owner, "laptop");
    put(&server, &owner, &laptop.record(&owner, T0), None)
        .await
        .assert_status_ok();

    laptop.dh_pub = hex::encode(device_dh_public(&[7u8; 32]));
    let resp = put(&server, &owner, &laptop.record(&owner, T0 + 1), None).await;
    resp.assert_status(StatusCode::CONFLICT);
    assert_eq!(resp.text(), "device_key_changed");
}

#[tokio::test]
async fn retirement_by_the_device_or_the_controller_ends_it_for_good() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let a = device(&owner, "a");
    let b = device(&owner, "b");
    put(&server, &owner, &a.record(&owner, T0), None)
        .await
        .assert_status_ok();
    put(&server, &owner, &b.record(&owner, T0), None)
        .await
        .assert_status_ok();

    let url = |d: &Device| format!("/identity/{}/device-keys/{}/retire", owner.id, d.device_id);
    server
        .post(&url(&a))
        .json(&a.retirement(&owner, false))
        .await
        .assert_status_ok();
    server
        .post(&url(&b))
        .json(&b.retirement(&owner, true))
        .await
        .assert_status_ok();

    let after = list(&server, &owner, None).await;
    assert!(after.devices.is_empty());
    assert_eq!(after.retirements.len(), 2);

    let again = put(&server, &owner, &a.record(&owner, T0 + 9), None).await;
    again.assert_status(StatusCode::CONFLICT);
    assert_eq!(again.text(), "device_retired");

    // A retirement signed by somebody else is refused.
    let c = device(&owner, "c");
    put(&server, &owner, &c.record(&owner, T0), None)
        .await
        .assert_status_ok();
    let stranger = device(&owner, "s");
    let mut forged = stranger.retirement(&owner, false);
    forged.device_id = c.device_id.clone();
    server
        .post(&url(&c))
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(list(&server, &owner, None).await.devices.len(), 1);
}

#[tokio::test]
async fn a_revoked_subkey_retires_every_record_it_signed() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;

    let phone = device(&owner, "phone");
    put(&server, &owner, &phone.record(&owner, T0), None)
        .await
        .assert_status_ok();
    assert_eq!(list(&server, &owner, None).await.devices.len(), 1);

    server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&RevocationEntry::issue(
            &owner.controller,
            &owner.id,
            owner.chain.sequence(),
            &phone.signer.public_key_hex(),
            T0 + 9,
        ))
        .await
        .assert_status_ok();

    assert!(list(&server, &owner, None).await.devices.is_empty());
    put(&server, &owner, &phone.record(&owner, T0 + 10), None)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_idle_policy_is_the_controllers_and_the_highest_sequence_wins() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");
    put(
        &server,
        &owner,
        &laptop.record(&owner, T0),
        Some(&laptop.policy(&owner, 90, 1)),
    )
    .await
    .assert_status_ok();

    let url = format!(
        "/identity/{}/device-keys/{}/idle-policy",
        owner.id, laptop.device_id
    );
    server
        .put(&url)
        .json(&laptop.policy(&owner, 30, 2))
        .await
        .assert_status_ok();
    server
        .put(&url)
        .json(&laptop.policy(&owner, 7, 2))
        .await
        .assert_status(StatusCode::CONFLICT);
    server
        .put(&url)
        .json(&laptop.policy(&owner, 0, 3))
        .await
        .assert_status_ok();
    assert_eq!(
        list(&server, &owner, None).await.devices[0]
            .idle_policy
            .as_ref()
            .unwrap()
            .max_idle_days,
        0
    );

    // A device cannot set its own limit: only the controller signs one.
    let sb = DeviceIdlePolicy::signing_bytes(
        &owner.id,
        owner.chain.sequence(),
        &laptop.device_id,
        7,
        9,
        T0,
    );
    let mut by_device = laptop.policy(&owner, 7, 9);
    by_device.signature = hex::encode(laptop.signer.sign(&sb).to_bytes());
    server
        .put(&url)
        .json(&by_device)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_policy_from_before_a_transfer_is_dropped_and_can_be_replaced() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");
    put(
        &server,
        &owner,
        &laptop.record(&owner, T0),
        Some(&laptop.policy(&owner, 7, 1)),
    )
    .await
    .assert_status_ok();

    let moved = owner.transfer_with(&[laptop.signer.public_key_hex()]);
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&moved.records())
        .await
        .assert_status_ok();

    // The era-0 policy is not carried, so it is neither served nor applied.
    let after = list(&server, &owner, None).await;
    assert!(after.devices[0].idle_policy.is_none());
    let state = server.state();
    set_last_seen(state, &laptop.device_id, 1).await;
    wavvon_hub::device_keys_worker::detach_idle(state).await;
    assert!(list(&server, &owner, None).await.detached.is_empty());

    // The new controller's policy at the same sequence number is accepted.
    let url = format!(
        "/identity/{}/device-keys/{}/idle-policy",
        owner.id, laptop.device_id
    );
    server
        .put(&url)
        .json(&laptop.policy(&moved, 30, 1))
        .await
        .assert_status_ok();
    assert_eq!(
        list(&server, &owner, None).await.devices[0]
            .idle_policy
            .as_ref()
            .unwrap()
            .max_idle_days,
        30
    );
}

#[tokio::test]
async fn a_device_the_chain_no_longer_admits_is_not_listed() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let laptop = device(&owner, "laptop");
    put(&server, &owner, &laptop.record(&owner, T0), None)
        .await
        .assert_status_ok();
    assert_eq!(list(&server, &owner, None).await.devices.len(), 1);

    // The new head carries the master device only, as a recovery does with
    // the device that recovered: the laptop is cut off without a revocation.
    let mut moved = owner.transfer();
    moved.anchor(vec![]);
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&moved.records())
        .await
        .assert_status_ok();
    assert!(list(&server, &owner, None).await.devices.is_empty());

    let phone = device(&moved, "phone");
    put(&server, &moved, &phone.record(&moved, T0 + 2), None)
        .await
        .assert_status_ok();
    let after = list(&server, &owner, None).await.devices;
    assert_eq!(after.len(), 1);
    assert_eq!(after[0].record.device_id, phone.device_id);
}

async fn set_last_seen(state: &AppState, device_id: &str, at: i64) {
    sqlx::query("UPDATE device_keys SET last_seen_at = $2 WHERE device_id = $1")
        .bind(device_id)
        .bind(at)
        .execute(&state.db)
        .await
        .unwrap();
}

#[tokio::test]
async fn an_unused_device_is_detached_and_a_never_policy_is_left_alone() {
    let server = common::setup().await;
    let (owner, _) = join_and_link(&server).await;
    let idle = device(&owner, "idle");
    let never = device(&owner, "never");
    let fresh = device(&owner, "fresh");
    put(
        &server,
        &owner,
        &idle.record(&owner, T0),
        Some(&idle.policy(&owner, 7, 1)),
    )
    .await
    .assert_status_ok();
    put(
        &server,
        &owner,
        &never.record(&owner, T0),
        Some(&never.policy(&owner, 0, 1)),
    )
    .await
    .assert_status_ok();
    put(
        &server,
        &owner,
        &fresh.record(&owner, T0),
        Some(&fresh.policy(&owner, 7, 1)),
    )
    .await
    .assert_status_ok();

    let now = wavvon_hub::auth::handlers::unix_timestamp();
    let state = server.state();
    set_last_seen(state, &idle.device_id, now - 8 * 86400).await;
    set_last_seen(state, &never.device_id, now - 400 * 86400).await;
    set_last_seen(state, &fresh.device_id, now - 6 * 86400).await;

    let mut events = state.dm_tx.subscribe();
    wavvon_hub::device_keys_worker::detach_idle(state).await;

    let after = list(&server, &owner, None).await;
    let live: Vec<&str> = after
        .devices
        .iter()
        .map(|d| d.record.device_id.as_str())
        .collect();
    assert!(live.contains(&never.device_id.as_str()));
    assert!(live.contains(&fresh.device_id.as_str()));
    assert!(!live.contains(&idle.device_id.as_str()));
    assert_eq!(after.detached.len(), 1);
    assert_eq!(after.detached[0].record.device_id, idle.device_id);

    match events.try_recv() {
        Ok(DmEvent::DevicesChanged { master: m, .. }) => assert_eq!(m, owner.id),
        other => panic!("expected a DevicesChanged event, got {:?}", other.is_ok()),
    }

    // A detached device never comes back as itself.
    let again = put(&server, &owner, &idle.record(&owner, T0 + 50), None).await;
    again.assert_status(StatusCode::CONFLICT);
    assert_eq!(again.text(), "device_detached");
}

#[tokio::test]
async fn seen_is_accepted_from_the_devices_own_session_only() {
    let server = common::setup().await;
    let owner = Owner::new();
    let laptop = device(&owner, "laptop");
    let token =
        common::authenticate_device(&server, &laptop.signer, &laptop.cert, &owner.records()).await;
    put(&server, &owner, &laptop.record(&owner, T0), None)
        .await
        .assert_status_ok();
    set_last_seen(server.state(), &laptop.device_id, 1_000).await;

    let url = format!(
        "/identity/{}/device-keys/{}/seen",
        owner.id, laptop.device_id
    );
    server
        .post(&url)
        .authorization_bearer(&token)
        .await
        .assert_status_ok();
    let seen: i64 = sqlx::query_scalar("SELECT last_seen_at FROM device_keys WHERE device_id = $1")
        .bind(&laptop.device_id)
        .fetch_one(&server.state().db)
        .await
        .unwrap();
    assert!(seen > 1_000);

    let other = Identity::generate();
    let other_token = common::authenticate(&server, &other).await;
    server
        .post(&url)
        .authorization_bearer(&other_token)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .post(&url)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn an_identity_this_hub_does_not_know_needs_a_known_hub_to_ask() {
    let server = common::setup().await;
    let stranger = Owner::new();
    let url = format!("/identity/{}/device-keys", stranger.id);
    server.get(&url).await.assert_status(StatusCode::NOT_FOUND);
    server
        .get(&format!("{url}?hub=http://127.0.0.1:1"))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_change_is_announced_to_the_conversations_the_identity_is_in() {
    let server = common::setup().await;
    let (owner, my_token) = join_and_link(&server).await;
    let friend = Identity::generate();
    common::authenticate(&server, &friend).await;
    server
        .post("/conversations")
        .authorization_bearer(&my_token)
        .json(&json!({ "members": [friend.public_key_hex()] }))
        .await
        .assert_status_success();

    let mut events = server.state().dm_tx.subscribe();
    let laptop = device(&owner, "laptop");
    put(&server, &owner, &laptop.record(&owner, T0), None)
        .await
        .assert_status_ok();
    match events.try_recv() {
        Ok(DmEvent::DevicesChanged {
            master: m,
            audience,
        }) => {
            assert_eq!(m, owner.id);
            assert!(audience.contains(&friend.public_key_hex()));
            assert!(audience.contains(&owner.id));
        }
        _ => panic!("expected a DevicesChanged event"),
    }
}

pub(crate) async fn start_real_hub(name: &str) -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = common::create_test_db().await;
    let state = Arc::new(AppState {
        hub_name: name.to_string(),
        ..common::base_state(db)
    });
    let app = wavvon_hub::server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    *state.canonical_url.write().await = Some(url.clone());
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

/// Signs in over real HTTP as a device of `owner`, presenting the chain.
pub(crate) async fn http_device_token(
    hub: &str,
    signer: &dyn common::DeviceKey,
    cert: &SubkeyCert,
    records: &[wavvon_identity::ControlRecord],
) -> String {
    let client = reqwest::Client::new();
    let challenge: Value = client
        .post(format!("{hub}/auth/challenge"))
        .json(&json!({ "public_key": signer.pubkey() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c = challenge["challenge"].as_str().unwrap();
    let sig = signer.sign_hex(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(c).unwrap()).unwrap(),
    );
    let v: Value = client
        .post(format!("{hub}/auth/verify"))
        .json(&json!({
            "public_key": signer.pubkey(),
            "challenge": c,
            "signature": sig,
            "subkey_cert": cert,
            "control_chain": records,
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["token"].as_str().unwrap().to_string()
}

pub(crate) async fn http_token(hub: &str, identity: &Identity) -> String {
    let client = reqwest::Client::new();
    let challenge: Value = client
        .post(format!("{hub}/auth/challenge"))
        .json(&json!({ "public_key": identity.public_key_hex() }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let c = challenge["challenge"].as_str().unwrap();
    let sig = identity
        .sign(&wavvon_identity::auth_challenge_signing_bytes(&hex::decode(c).unwrap()).unwrap());
    let v: Value = client
        .post(format!("{hub}/auth/verify"))
        .json(&json!({
            "public_key": identity.public_key_hex(),
            "challenge": c,
            "signature": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["token"].as_str().unwrap().to_string()
}

/// The owner's master device joins `hub` and the owner publishes a home-hub
/// list naming `hubs` there.
pub(crate) async fn join_and_designate(hub: &str, owner: &Owner, hubs: &[String]) {
    let client = reqwest::Client::new();
    http_device_token(
        hub,
        &owner.master_device,
        &owner.master_cert(),
        &owner.records(),
    )
    .await;
    client
        .post(format!("{hub}/identity/{}/designation", owner.id))
        .json(&wavvon_identity::HomeHubList::issue(
            &owner.controller,
            &owner.id,
            owner.chain.sequence(),
            hubs.to_vec(),
            T0,
            1,
        ))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
}

/// The identity's other home hub learns a record, a retirement and the newest
/// `last_seen_at` without the client writing to it.
#[tokio::test]
async fn home_hubs_replicate_records_retirements_and_last_seen() {
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let owner = Owner::new();
    let hubs = vec![hub_a.clone(), hub_b.clone()];
    for hub in [&hub_a, &hub_b] {
        join_and_designate(hub, &owner, &hubs).await;
    }

    let laptop = device(&owner, "laptop");
    let gone = device(&owner, "gone");
    for d in [&laptop, &gone] {
        client
            .put(format!("{hub_a}/identity/{}/device-keys", owner.id))
            .json(&json!({ "record": d.record(&owner, T0) }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    client
        .post(format!(
            "{hub_a}/identity/{}/device-keys/{}/retire",
            owner.id, gone.device_id
        ))
        .json(&gone.retirement(&owner, true))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let now = wavvon_hub::auth::handlers::unix_timestamp();
    set_last_seen(&state_a, &laptop.device_id, now).await;

    wavvon_hub::device_keys_worker::tick(&state_b).await;

    let on_b: DeviceKeysResponse = client
        .get(format!("{hub_b}/identity/{}/device-keys", owner.id))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(on_b.devices.len(), 1);
    assert_eq!(on_b.devices[0].record.device_id, laptop.device_id);
    assert_eq!(on_b.retirements.len(), 1);

    let seen_b: i64 =
        sqlx::query_scalar("SELECT last_seen_at FROM device_keys WHERE device_id = $1")
            .bind(&laptop.device_id)
            .fetch_one(&state_b.db)
            .await
            .unwrap();
    assert!(
        seen_b >= now,
        "B keeps the maximum of the two hubs' last_seen_at"
    );
}

#[tokio::test]
async fn a_remote_identitys_devices_are_read_from_its_home_hubs() {
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    // The identity lives on hub A only; hub B is the asker.
    let owner = Owner::new();
    join_and_designate(&hub_a, &owner, std::slice::from_ref(&hub_a)).await;
    let laptop = device(&owner, "laptop");

    let url = format!("{hub_b}/identity/{}/device-keys?hub={hub_a}", owner.id);
    // B only follows a hint that names a hub it already knows.
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    // B has talked to the identity (a DM leaves a stub member row): that does
    // not make B the place its devices live, and the hint is still followed
    // (#704).
    sqlx::query("INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ($1, 0, 0)")
        .bind(&owner.id)
        .execute(&state_b.db)
        .await
        .unwrap();
    let plain = format!("{hub_b}/identity/{}/device-keys", owner.id);
    let none: DeviceKeysResponse = client
        .get(&plain)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(none.devices.is_empty(), "nowhere to look yet");
    // A DM from the identity's hub recorded where it lives: B looks there
    // with no hint at all, which is how a reader asks for a sender's devices.
    sqlx::query("INSERT INTO conversations (id, created_at) VALUES ('c', 0)")
        .execute(&state_b.db)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO conversation_members (conversation_id, public_key, joined_at, hub_url)
         VALUES ('c', $1, 0, $2)",
    )
    .bind(&owner.id)
    .bind(&hub_a)
    .execute(&state_b.db)
    .await
    .unwrap();
    let empty: DeviceKeysResponse = client
        .get(&plain)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(empty.devices.is_empty());
    // The first device is seen at once: an empty list is not kept.
    client
        .put(format!("{hub_a}/identity/{}/device-keys", owner.id))
        .json(&json!({ "record": laptop.record(&owner, T0) }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let found: DeviceKeysResponse = client
        .get(&plain)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(found.devices.len(), 1);
    sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ('p', 'a', $1, 0)")
        .bind(&hub_a)
        .execute(&state_b.db)
        .await
        .unwrap();
    let got: DeviceKeysResponse = client.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(got.devices.len(), 1);
    assert_eq!(got.devices[0].record, laptop.record(&owner, T0));
    assert_eq!(got.control.len(), 1, "the chain the records verified under");

    // Cached for ten minutes: it survives the source going away.
    sqlx::query("DELETE FROM device_keys")
        .execute(&state_a.db)
        .await
        .unwrap();
    let cached: DeviceKeysResponse = client.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(cached.devices.len(), 1);
}

/// Every hub a person is on is told their home hub list. One that is not in it
/// asks a hub that is, and keeps what it has for when none answers.
#[tokio::test]
async fn a_hub_outside_the_home_hub_list_asks_a_home_hub() {
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    *state_a.canonical_url.write().await = Some(hub_a.clone());
    *state_b.canonical_url.write().await = Some(hub_b.clone());
    let client = reqwest::Client::new();

    // On both hubs, at home on A.
    let owner = Owner::new();
    for hub in [&hub_a, &hub_b] {
        join_and_designate(hub, &owner, std::slice::from_ref(&hub_a)).await;
    }
    // A loopback address is only asked when it is a hub B already talks to.
    sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ('p', 'a', $1, 0)")
        .bind(&hub_a)
        .execute(&state_b.db)
        .await
        .unwrap();
    let reader = wavvon_identity::Identity::generate();
    let token = crate::dms_flow::authenticate_http(&hub_b, &reader).await;
    let read = || async {
        client
            .get(format!("{hub_b}/identity/{}/device-keys", owner.id))
            .bearer_auth(&token)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap()
            .json::<DeviceKeysResponse>()
            .await
            .unwrap()
    };
    assert!(read().await.devices.is_empty());
    let laptop = device(&owner, "laptop");
    client
        .put(format!("{hub_a}/identity/{}/device-keys", owner.id))
        .json(&json!({ "record": laptop.record(&owner, T0) }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    assert_eq!(read().await.devices.len(), 1);

    // Both home hubs hang now: the lookup waits once, not once per hub and
    // request, and answers with the last list it got, so a message can still
    // be sealed. With none it says why.
    let mut hanging = Vec::new();
    for i in 0..2 {
        let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", socket.local_addr().unwrap());
        sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ($1, 'h', $2, 0)")
            .bind(format!("hanging-{i}"))
            .bind(&url)
            .execute(&state_b.db)
            .await
            .unwrap();
        hanging.push((socket, url));
    }
    let urls: Vec<&String> = hanging.iter().map(|(_, url)| url).collect();
    sqlx::query("UPDATE home_hub_designations SET hubs_json = $1 WHERE identity_id = $2")
        .bind(json!(urls).to_string())
        .bind(&owner.id)
        .execute(&state_b.db)
        .await
        .unwrap();
    let long_ago = std::time::Instant::now() - wavvon_hub::routes::device_keys::REMOTE_CACHE_TTL;
    for entry in state_b.remote_device_keys.write().await.values_mut() {
        entry.0 = long_ago;
    }
    let started = std::time::Instant::now();
    assert_eq!(read().await.devices.len(), 1);
    assert!(started.elapsed().as_secs() < 9, "{:?}", started.elapsed());

    state_b.remote_device_keys.write().await.clear();
    let started = std::time::Instant::now();
    let refused = client
        .get(format!("{hub_b}/identity/{}/device-keys", owner.id))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert!(started.elapsed().as_secs() < 9, "{:?}", started.elapsed());
    assert_eq!(refused.status(), reqwest::StatusCode::BAD_GATEWAY);
}

/// A member's session lets a lookup follow a hint to a hub this one does not
/// federate with, but never to a private or loopback address: the hint is the
/// member's choice, and the request is this hub's.
#[tokio::test]
async fn a_members_hint_cannot_point_the_hub_at_its_own_network() {
    let server = common::setup().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let hits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let counter = hits.clone();
    tokio::spawn(async move {
        while let Ok((_s, _)) = listener.accept().await {
            counter.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        }
    });

    let member = Identity::generate();
    let token = common::authenticate(&server, &member).await;
    let someone = Identity::generate();
    server
        .get(&format!(
            "/identity/{}/device-keys?hub={target}",
            someone.public_key_hex()
        ))
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    assert_eq!(hits.load(std::sync::atomic::Ordering::SeqCst), 0);
}
