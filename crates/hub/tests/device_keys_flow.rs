use std::sync::Arc;

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::device_keys::DeviceKeysResponse;
use wavvon_hub::state::{AppState, DmEvent};
use wavvon_identity::dm::{device_dh_public, generate_device_dh_keypair, generate_device_id};
use wavvon_identity::{
    DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement, Identity, MasterIdentity,
    RevocationEntry, SubkeyCert,
};

use crate::common;

pub(crate) const T0: u64 = 1_700_000_000;

pub(crate) fn cert(master: &MasterIdentity, subkey: &str, label: &str) -> SubkeyCert {
    let master_pubkey = master.public_key_hex();
    let bytes = SubkeyCert::signing_bytes(&master_pubkey, subkey, label, T0, None, &[]);
    SubkeyCert {
        master_pubkey,
        subkey_pubkey: subkey.to_string(),
        device_label: label.to_string(),
        issued_at: T0,
        not_after: None,
        fallback_hubs: vec![],
        signature: hex::encode(master.sign(&bytes).to_bytes()),
    }
}

/// Another install of the same phrase: the same subkey 0.
pub(crate) fn same_key(id: &Identity) -> Identity {
    Identity::from_recovery_phrase(&id.recovery_phrase()).unwrap()
}

/// A device: the key it signs with, its cert, and its DM key.
pub(crate) struct Device {
    pub(crate) signer: Identity,
    pub(crate) cert: SubkeyCert,
    pub(crate) device_id: String,
    pub(crate) dh_pub: String,
}

pub(crate) fn device(master: &MasterIdentity, signer: Identity, label: &str) -> Device {
    let (_, dh_pub) = generate_device_dh_keypair();
    Device {
        cert: cert(master, &signer.public_key_hex(), label),
        signer,
        device_id: generate_device_id(),
        dh_pub: hex::encode(dh_pub),
    }
}

impl Device {
    pub(crate) fn record(&self, master: &MasterIdentity, issued_at: u64) -> DeviceKeyRecord {
        let master_pubkey = master.public_key_hex();
        let signer_pubkey = self.signer.public_key_hex();
        let sb = DeviceKeyRecord::signing_bytes(
            &master_pubkey,
            &self.device_id,
            &signer_pubkey,
            &self.dh_pub,
            "laptop",
            issued_at,
        );
        DeviceKeyRecord {
            master_pubkey,
            device_id: self.device_id.clone(),
            signer_pubkey,
            dh_pubkey_hex: self.dh_pub.clone(),
            label: "laptop".into(),
            issued_at,
            signer_cert: self.cert.clone(),
            signature: hex::encode(self.signer.sign(&sb).to_bytes()),
        }
    }

    fn policy(&self, master: &MasterIdentity, days: u32, sequence: u64) -> DeviceIdlePolicy {
        let master_pubkey = master.public_key_hex();
        let sb =
            DeviceIdlePolicy::signing_bytes(&master_pubkey, &self.device_id, days, sequence, T0);
        DeviceIdlePolicy {
            master_pubkey,
            device_id: self.device_id.clone(),
            max_idle_days: days,
            sequence,
            issued_at: T0,
            signer_pubkey: self.signer.public_key_hex(),
            signature: hex::encode(self.signer.sign(&sb).to_bytes()),
        }
    }

    fn retirement(&self, master: &MasterIdentity, by_master: bool) -> DeviceKeyRetirement {
        let master_pubkey = master.public_key_hex();
        let sb = DeviceKeyRetirement::signing_bytes(&master_pubkey, &self.device_id, T0 + 5);
        let (signer_pubkey, signature) = if by_master {
            (master_pubkey.clone(), master.sign(&sb))
        } else {
            (self.signer.public_key_hex(), self.signer.sign(&sb))
        };
        DeviceKeyRetirement {
            master_pubkey,
            device_id: self.device_id.clone(),
            retired_at: T0 + 5,
            signer_pubkey,
            signature: hex::encode(signature.to_bytes()),
        }
    }
}

/// The identity joins the hub and registers its self-cert, so the hub knows
/// the master: writes for a master the hub has never met are refused.
pub(crate) async fn join_and_link(
    server: &wavvon_test_server::TestServer,
    identity: &Identity,
) -> (MasterIdentity, String) {
    let master = identity.master().unwrap();
    let token = common::authenticate(server, identity).await;
    server
        .post(&format!("/identity/{}/devices", master.public_key_hex()))
        .authorization_bearer(&token)
        .json(&cert(&master, &identity.public_key_hex(), "Test device"))
        .await
        .assert_status_ok();
    (master, token)
}

pub(crate) async fn put(
    server: &wavvon_test_server::TestServer,
    master: &MasterIdentity,
    record: &DeviceKeyRecord,
    policy: Option<&DeviceIdlePolicy>,
) -> wavvon_test_server::TestResponse {
    server
        .put(&format!(
            "/identity/{}/device-keys",
            master.public_key_hex()
        ))
        .json(&json!({ "record": record, "idle_policy": policy }))
        .await
}

async fn list(
    server: &wavvon_test_server::TestServer,
    master: &MasterIdentity,
    token: Option<&str>,
) -> DeviceKeysResponse {
    let url = format!("/identity/{}/device-keys", master.public_key_hex());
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
    let me = Identity::generate();
    let (master, token) = join_and_link(&server, &me).await;
    let laptop = device(&master, same_key(&me), "laptop");
    let record = laptop.record(&master, T0 + 1);

    put(
        &server,
        &master,
        &record,
        Some(&laptop.policy(&master, 90, 1)),
    )
    .await
    .assert_status_ok();
    // Re-sending the same pair, as a client does on every connect, is fine.
    put(
        &server,
        &master,
        &record,
        Some(&laptop.policy(&master, 90, 1)),
    )
    .await
    .assert_status_ok();

    let anyone = list(&server, &master, None).await;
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

    let owner = list(&server, &master, Some(&token)).await;
    assert!(owner.devices[0].last_seen_at.is_some());
}

#[tokio::test]
async fn a_roster_pubkey_answers_for_its_master() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let laptop = device(&master, same_key(&me), "laptop");
    let record = laptop.record(&master, T0 + 1);
    put(&server, &master, &record, None)
        .await
        .assert_status_ok();

    // A conversation names the member by its roster key, which is not the master.
    assert_ne!(me.public_key_hex(), master.public_key_hex());
    let resp = server
        .get(&format!("/identity/{}/device-keys", me.public_key_hex()))
        .await;
    resp.assert_status_ok();
    let got: DeviceKeysResponse = resp.json();
    assert_eq!(got.devices.len(), 1);
    assert_eq!(got.devices[0].record, record);
}

#[tokio::test]
async fn a_record_is_refused_when_its_chain_or_target_is_wrong() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let laptop = device(&master, same_key(&me), "laptop");

    let mut forged = laptop.record(&master, T0);
    forged.dh_pubkey_hex = hex::encode(device_dh_public(&[9u8; 32]));
    put(&server, &master, &forged, None)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let stranger_master = Identity::generate().master().unwrap();
    let stranger = device(&stranger_master, Identity::generate(), "x");
    put(
        &server,
        &stranger_master,
        &stranger.record(&stranger_master, T0),
        None,
    )
    .await
    .assert_status(StatusCode::FORBIDDEN);

    server
        .put(&format!(
            "/identity/{}/device-keys",
            stranger_master.public_key_hex()
        ))
        .json(&json!({ "record": laptop.record(&master, T0) }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_device_key_never_changes() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let mut laptop = device(&master, same_key(&me), "laptop");
    put(&server, &master, &laptop.record(&master, T0), None)
        .await
        .assert_status_ok();

    laptop.dh_pub = hex::encode(device_dh_public(&[7u8; 32]));
    let resp = put(&server, &master, &laptop.record(&master, T0 + 1), None).await;
    resp.assert_status(StatusCode::CONFLICT);
    assert_eq!(resp.text(), "device_key_changed");
}

#[tokio::test]
async fn retirement_by_the_device_or_the_master_ends_it_for_good() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let a = device(&master, same_key(&me), "a");
    let b = device(&master, same_key(&me), "b");
    put(&server, &master, &a.record(&master, T0), None)
        .await
        .assert_status_ok();
    put(&server, &master, &b.record(&master, T0), None)
        .await
        .assert_status_ok();

    let url = |d: &Device| {
        format!(
            "/identity/{}/device-keys/{}/retire",
            master.public_key_hex(),
            d.device_id
        )
    };
    server
        .post(&url(&a))
        .json(&a.retirement(&master, false))
        .await
        .assert_status_ok();
    server
        .post(&url(&b))
        .json(&b.retirement(&master, true))
        .await
        .assert_status_ok();

    let after = list(&server, &master, None).await;
    assert!(after.devices.is_empty());
    assert_eq!(after.retirements.len(), 2);

    let again = put(&server, &master, &a.record(&master, T0 + 9), None).await;
    again.assert_status(StatusCode::CONFLICT);
    assert_eq!(again.text(), "device_retired");

    // A retirement signed by somebody else is refused.
    let c = device(&master, same_key(&me), "c");
    put(&server, &master, &c.record(&master, T0), None)
        .await
        .assert_status_ok();
    let stranger = device(&master, Identity::generate(), "s");
    let mut forged = stranger.retirement(&master, false);
    forged.device_id = c.device_id.clone();
    server
        .post(&url(&c))
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(list(&server, &master, None).await.devices.len(), 1);
}

#[tokio::test]
async fn a_revoked_subkey_retires_every_record_it_signed() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;

    let phone_key = Identity::generate();
    let phone_token = common::authenticate(&server, &phone_key).await;
    let phone_cert = cert(&master, &phone_key.public_key_hex(), "phone");
    server
        .post(&format!("/identity/{}/devices", master.public_key_hex()))
        .authorization_bearer(&phone_token)
        .json(&phone_cert)
        .await
        .assert_status_ok();
    let phone = device(&master, phone_key, "phone");
    put(&server, &master, &phone.record(&master, T0), None)
        .await
        .assert_status_ok();
    assert_eq!(list(&server, &master, None).await.devices.len(), 1);

    let sb = RevocationEntry::signing_bytes(
        &master.public_key_hex(),
        &phone.signer.public_key_hex(),
        T0 + 9,
    );
    server
        .post(&format!(
            "/identity/{}/revocations",
            master.public_key_hex()
        ))
        .json(&RevocationEntry {
            master_pubkey: master.public_key_hex(),
            subkey_pubkey: phone.signer.public_key_hex(),
            revoked_at: T0 + 9,
            signature: hex::encode(master.sign(&sb).to_bytes()),
        })
        .await
        .assert_status_ok();

    assert!(list(&server, &master, None).await.devices.is_empty());
    put(&server, &master, &phone.record(&master, T0 + 10), None)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn the_idle_policy_is_set_by_the_device_or_the_master_and_the_highest_sequence_wins() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let laptop = device(&master, same_key(&me), "laptop");
    put(
        &server,
        &master,
        &laptop.record(&master, T0),
        Some(&laptop.policy(&master, 90, 1)),
    )
    .await
    .assert_status_ok();

    let url = format!(
        "/identity/{}/device-keys/{}/idle-policy",
        master.public_key_hex(),
        laptop.device_id
    );
    server
        .put(&url)
        .json(&laptop.policy(&master, 30, 2))
        .await
        .assert_status_ok();
    server
        .put(&url)
        .json(&laptop.policy(&master, 7, 2))
        .await
        .assert_status(StatusCode::CONFLICT);

    let sb = DeviceIdlePolicy::signing_bytes(&master.public_key_hex(), &laptop.device_id, 0, 3, T0);
    let by_master = DeviceIdlePolicy {
        master_pubkey: master.public_key_hex(),
        device_id: laptop.device_id.clone(),
        max_idle_days: 0,
        sequence: 3,
        issued_at: T0,
        signer_pubkey: master.public_key_hex(),
        signature: hex::encode(master.sign(&sb).to_bytes()),
    };
    server.put(&url).json(&by_master).await.assert_status_ok();
    assert_eq!(
        list(&server, &master, None).await.devices[0]
            .idle_policy
            .as_ref()
            .unwrap()
            .max_idle_days,
        0
    );

    // Somebody who is neither the master nor the device cannot set it.
    let stranger = device(&master, Identity::generate(), "s");
    let mut forged = stranger.policy(&master, 7, 9);
    forged.device_id = laptop.device_id.clone();
    server
        .put(&url)
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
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
    let me = Identity::generate();
    let (master, _) = join_and_link(&server, &me).await;
    let idle = device(&master, same_key(&me), "idle");
    let never = device(&master, same_key(&me), "never");
    let fresh = device(&master, same_key(&me), "fresh");
    put(
        &server,
        &master,
        &idle.record(&master, T0),
        Some(&idle.policy(&master, 7, 1)),
    )
    .await
    .assert_status_ok();
    put(
        &server,
        &master,
        &never.record(&master, T0),
        Some(&never.policy(&master, 0, 1)),
    )
    .await
    .assert_status_ok();
    put(
        &server,
        &master,
        &fresh.record(&master, T0),
        Some(&fresh.policy(&master, 7, 1)),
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

    let after = list(&server, &master, None).await;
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
        Ok(DmEvent::DevicesChanged { master: m, .. }) => assert_eq!(m, master.public_key_hex()),
        other => panic!("expected a DevicesChanged event, got {:?}", other.is_ok()),
    }

    // A detached device never comes back as itself.
    let again = put(&server, &master, &idle.record(&master, T0 + 50), None).await;
    again.assert_status(StatusCode::CONFLICT);
    assert_eq!(again.text(), "device_detached");
}

#[tokio::test]
async fn seen_is_accepted_from_the_devices_own_session_only() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, my_token) = join_and_link(&server, &me).await;
    let laptop = device(&master, same_key(&me), "laptop");
    put(&server, &master, &laptop.record(&master, T0), None)
        .await
        .assert_status_ok();
    set_last_seen(server.state(), &laptop.device_id, 1_000).await;

    let url = format!(
        "/identity/{}/device-keys/{}/seen",
        master.public_key_hex(),
        laptop.device_id
    );
    server
        .post(&url)
        .authorization_bearer(&my_token)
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
async fn a_master_this_hub_does_not_know_needs_a_known_hub_to_ask() {
    let server = common::setup().await;
    let stranger = Identity::generate().master().unwrap();
    let url = format!("/identity/{}/device-keys", stranger.public_key_hex());
    server.get(&url).await.assert_status(StatusCode::NOT_FOUND);
    server
        .get(&format!("{url}?hub=http://127.0.0.1:1"))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_change_is_announced_to_the_conversations_the_master_is_in() {
    let server = common::setup().await;
    let me = Identity::generate();
    let (master, my_token) = join_and_link(&server, &me).await;
    let friend = Identity::generate();
    common::authenticate(&server, &friend).await;
    server
        .post("/conversations")
        .authorization_bearer(&my_token)
        .json(&json!({ "members": [friend.public_key_hex()] }))
        .await
        .assert_status_success();

    let mut events = server.state().dm_tx.subscribe();
    let laptop = device(&master, same_key(&me), "laptop");
    put(&server, &master, &laptop.record(&master, T0), None)
        .await
        .assert_status_ok();
    match events.try_recv() {
        Ok(DmEvent::DevicesChanged {
            master: m,
            audience,
        }) => {
            assert_eq!(m, master.public_key_hex());
            assert!(audience.contains(&friend.public_key_hex()));
            assert!(audience.contains(&me.public_key_hex()));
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

/// The master's other home hub learns a record, a retirement and the newest
/// `last_seen_at` without the client writing to it.
#[tokio::test]
async fn home_hubs_replicate_records_retirements_and_last_seen() {
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let me = Identity::generate();
    let master = me.master().unwrap();
    for hub in [&hub_a, &hub_b] {
        let token = http_token(hub, &me).await;
        client
            .post(format!(
                "{hub}/identity/{}/devices",
                master.public_key_hex()
            ))
            .bearer_auth(&token)
            .json(&cert(&master, &me.public_key_hex(), "d"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let hubs = vec![hub_a.clone(), hub_b.clone()];
        let sb =
            wavvon_identity::HomeHubList::signing_bytes(&master.public_key_hex(), &hubs, T0, 1);
        client
            .post(format!(
                "{hub}/identity/{}/designation",
                master.public_key_hex()
            ))
            .json(&wavvon_identity::HomeHubList {
                master_pubkey: master.public_key_hex(),
                hubs,
                issued_at: T0,
                sequence: 1,
                signature: hex::encode(master.sign(&sb).to_bytes()),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    let laptop = device(&master, same_key(&me), "laptop");
    let gone = device(&master, same_key(&me), "gone");
    for d in [&laptop, &gone] {
        client
            .put(format!(
                "{hub_a}/identity/{}/device-keys",
                master.public_key_hex()
            ))
            .json(&json!({ "record": d.record(&master, T0) }))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    client
        .post(format!(
            "{hub_a}/identity/{}/device-keys/{}/retire",
            master.public_key_hex(),
            gone.device_id
        ))
        .json(&gone.retirement(&master, true))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();

    let now = wavvon_hub::auth::handlers::unix_timestamp();
    set_last_seen(&state_a, &laptop.device_id, now).await;

    wavvon_hub::device_keys_worker::tick(&state_b).await;

    let on_b: DeviceKeysResponse = client
        .get(format!(
            "{hub_b}/identity/{}/device-keys",
            master.public_key_hex()
        ))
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
async fn a_remote_masters_devices_are_read_from_its_home_hubs() {
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    // The master lives on hub A only; hub B is the asker.
    let me = Identity::generate();
    let master = me.master().unwrap();
    let token = http_token(&hub_a, &me).await;
    client
        .post(format!(
            "{hub_a}/identity/{}/devices",
            master.public_key_hex()
        ))
        .bearer_auth(&token)
        .json(&cert(&master, &me.public_key_hex(), "d"))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let hubs = vec![hub_a.clone()];
    let sb = wavvon_identity::HomeHubList::signing_bytes(&master.public_key_hex(), &hubs, T0, 1);
    client
        .post(format!(
            "{hub_a}/identity/{}/designation",
            master.public_key_hex()
        ))
        .json(&wavvon_identity::HomeHubList {
            master_pubkey: master.public_key_hex(),
            hubs,
            issued_at: T0,
            sequence: 1,
            signature: hex::encode(master.sign(&sb).to_bytes()),
        })
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let laptop = device(&master, same_key(&me), "laptop");
    client
        .put(format!(
            "{hub_a}/identity/{}/device-keys",
            master.public_key_hex()
        ))
        .json(&json!({ "record": laptop.record(&master, T0) }))
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap();
    let _ = &state_a;

    let url = format!(
        "{hub_b}/identity/{}/device-keys?hub={hub_a}",
        master.public_key_hex()
    );
    // B only follows a hint that names a hub it already knows.
    assert_eq!(
        client.get(&url).send().await.unwrap().status(),
        reqwest::StatusCode::BAD_REQUEST
    );
    sqlx::query("INSERT INTO peers (public_key, name, url, added_at) VALUES ('p', 'a', $1, 0)")
        .bind(&hub_a)
        .execute(&state_b.db)
        .await
        .unwrap();
    let got: DeviceKeysResponse = client.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(got.devices.len(), 1);
    assert_eq!(got.devices[0].record, laptop.record(&master, T0));

    // Asked by the roster key a conversation names, through the same hint.
    let by_roster = format!(
        "{hub_b}/identity/{}/device-keys?hub={hub_a}",
        me.public_key_hex()
    );
    let got: DeviceKeysResponse = client
        .get(&by_roster)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(got.devices.len(), 1);
    assert_eq!(got.devices[0].record.master_pubkey, master.public_key_hex());

    // Cached for ten minutes: it survives the source going away.
    sqlx::query("DELETE FROM device_keys")
        .execute(&state_a.db)
        .await
        .unwrap();
    let cached: DeviceKeysResponse = client.get(&url).send().await.unwrap().json().await.unwrap();
    assert_eq!(cached.devices.len(), 1);
}
