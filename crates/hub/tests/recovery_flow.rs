use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::auth::handlers::unix_timestamp;
use wavvon_identity::{
    ControlRecord, ControllerKey, DeviceSubkey, Factor, FactorKind, FactorProof, HomeHubList,
    PolicyHub, RecoveryCancel, RecoveryEvidence, RecoveryPhrase, RecoveryPolicy, RecoveryRequest,
    RecoveryVouch,
};

use crate::common::{self, Owner, T0};

const DAY: u64 = 86_400;
const HUB_URL: &str = "http://hub-a.test";

fn now() -> u64 {
    unix_timestamp() as u64
}

fn designation(owner: &Owner, hubs: &[&str], sequence: u64) -> HomeHubList {
    HomeHubList::issue(
        &owner.controller,
        &owner.id,
        owner.chain.sequence(),
        hubs.iter().map(|h| h.to_string()).collect(),
        T0,
        sequence,
    )
}

fn phrase_factor(id: &str, phrase: &RecoveryPhrase) -> Factor {
    Factor {
        factor_id: id.to_string(),
        kind: FactorKind::Phrase,
        admin_hub: None,
        public_data: vec![phrase.public_key_hex(), phrase.dh_public_key_hex()],
    }
}

fn policy(
    owner: &Owner,
    hubs: &[(&str, &str)],
    factors: Vec<Factor>,
    threshold: u32,
    sequence: u64,
) -> RecoveryPolicy {
    let home_hubs: Vec<PolicyHub> = hubs
        .iter()
        .map(|(url, key)| PolicyHub {
            url: url.to_string(),
            hub_pubkey: key.to_string(),
        })
        .collect();
    let control_seq = owner.chain.sequence();
    let sig = owner.sign_hex(&RecoveryPolicy::signing_bytes(
        &owner.id,
        control_seq,
        sequence,
        threshold,
        DAY,
        &home_hubs,
        &factors,
        T0,
    ));
    RecoveryPolicy {
        identity_id: owner.id.clone(),
        control_seq,
        sequence,
        threshold,
        wait_seconds: DAY,
        home_hubs,
        factors,
        issued_at: T0,
        signature: sig,
    }
}

struct Claimant {
    controller: ControllerKey,
    subkey: DeviceSubkey,
}

impl Claimant {
    fn new() -> Self {
        Self {
            controller: ControllerKey::generate(),
            subkey: DeviceSubkey::generate("new phone".into()),
        }
    }

    fn request(
        &self,
        owner: &Owner,
        policy: &RecoveryPolicy,
        list: &HomeHubList,
        running_hub: &str,
        request_id: &str,
    ) -> RecoveryRequest {
        let policy_hash = policy.record_hash().unwrap();
        let home_hubs_hash = list.record_hash().unwrap();
        let opened_at = now();
        let new_subkey = self.subkey.public_key_hex();
        let bytes = RecoveryRequest::signing_bytes(
            &owner.id,
            request_id,
            running_hub,
            owner.chain.sequence(),
            &policy_hash,
            &home_hubs_hash,
            &self.controller.public_key_hex(),
            &new_subkey,
            "new phone",
            opened_at,
        );
        RecoveryRequest {
            identity_id: owner.id.clone(),
            request_id: request_id.to_string(),
            running_hub: running_hub.to_string(),
            based_on_seq: owner.chain.sequence(),
            policy_hash,
            home_hubs_hash,
            new_controller: self.controller.public_key_hex(),
            new_subkey,
            device_label: "new phone".to_string(),
            opened_at,
            signature: self.controller.sign_hex(&bytes),
        }
    }
}

fn cancel(owner: &Owner, request_hash: &str) -> RecoveryCancel {
    RecoveryCancel {
        identity_id: owner.id.clone(),
        request_hash: request_hash.to_string(),
        cancelled_at: T0,
        signature: owner.sign_hex(&RecoveryCancel::signing_bytes(&owner.id, request_hash, T0)),
    }
}

/// One hub that is the identity's only home hub, with a policy of
/// `phrases.len()` phrase guardians and threshold `threshold`.
struct One {
    server: common::TestHarness,
    owner: Owner,
    token: String,
    hub_key: String,
    list: HomeHubList,
    policy: RecoveryPolicy,
    phrases: Vec<(String, RecoveryPhrase)>,
}

async fn one_hub(guardians: usize, threshold: u32) -> One {
    let server = common::setup().await;
    let owner = Owner::new();
    let token = common::join(&server, &owner).await;
    let hub_key = server.state().hub_identity.public_key_hex();
    let list = designation(&owner, &[HUB_URL], 1);
    server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&list)
        .await
        .assert_status_ok();
    let phrases: Vec<(String, RecoveryPhrase)> = (0..guardians)
        .map(|i| (format!("factor-{i}"), RecoveryPhrase::generate()))
        .collect();
    let factors = phrases.iter().map(|(id, p)| phrase_factor(id, p)).collect();
    let policy = policy(&owner, &[(HUB_URL, &hub_key)], factors, threshold, 1);
    server
        .put(&format!("/identity/{}/recovery-policy", owner.id))
        .json(&policy)
        .await
        .assert_status_ok();
    One {
        server,
        owner,
        token,
        hub_key,
        list,
        policy,
        phrases,
    }
}

impl One {
    async fn open(&self, claimant: &Claimant, request_id: &str) -> (RecoveryRequest, Value) {
        let req = claimant.request(
            &self.owner,
            &self.policy,
            &self.list,
            &self.hub_key,
            request_id,
        );
        let resp = self
            .server
            .post(&format!("/identity/{}/recovery/requests", self.owner.id))
            .json(&req)
            .await;
        resp.assert_status_ok();
        (req, resp.json())
    }

    async fn prove(&self, req: &RecoveryRequest, index: usize) -> Value {
        let (id, phrase) = &self.phrases[index];
        let proof = phrase.prove(&req.request_hash().unwrap(), id);
        let resp = self
            .server
            .post(&format!(
                "/identity/{}/recovery/requests/{}/proofs",
                self.owner.id, req.request_id
            ))
            .json(&proof)
            .await;
        resp.assert_status_ok();
        resp.json()
    }

    async fn view(&self, request_id: &str) -> Value {
        let resp = self
            .server
            .get(&format!(
                "/identity/{}/recovery/requests/{request_id}",
                self.owner.id
            ))
            .await;
        resp.assert_status_ok();
        resp.json()
    }

    /// The hub's clock runs a day and a bit ahead of the request.
    async fn tick_after_wait(&self) -> i64 {
        let at = unix_timestamp() + DAY as i64 + 60;
        wavvon_hub::recovery_worker::tick(&self.server.state_arc(), at).await;
        at
    }

    /// The recovery record the claimant signs from what the hub served.
    fn recovery_record(&self, claimant: &Claimant, view: &Value) -> ControlRecord {
        let evidence = RecoveryEvidence {
            request: serde_json::from_value(view["request"].clone()).unwrap(),
            policy: self.policy.clone(),
            proofs: serde_json::from_value(view["proofs"].clone()).unwrap(),
            vouch: serde_json::from_value::<RecoveryVouch>(view["vouch"].clone()).unwrap(),
        };
        let issued_at = evidence.vouch.vouched_at + 1;
        ControlRecord::recovery(
            self.owner.chain.head(),
            &claimant.controller,
            &claimant.subkey.public_key_hex(),
            evidence,
            issued_at,
        )
        .unwrap()
    }

    async fn post_chain(&self, extra: &ControlRecord) -> wavvon_test_server::TestResponse {
        let mut records = self.owner.records();
        records.push(extra.clone());
        self.server
            .post(&format!("/identity/{}/control", self.owner.id))
            .json(&records)
            .await
    }
}

#[tokio::test]
async fn a_policy_is_stored_served_and_found_by_its_phrase_key() {
    let t = one_hub(3, 2).await;
    let got: RecoveryPolicy = t
        .server
        .get(&format!("/identity/{}/recovery-policy", t.owner.id))
        .await
        .json();
    assert_eq!(got, t.policy);

    let hits: Value = t
        .server
        .get("/identity/recovery-lookup")
        .add_query_param("phrase_pubkey", t.phrases[0].1.public_key_hex())
        .await
        .json();
    assert_eq!(hits[0]["identity_id"], t.owner.id);

    let none: Value = t
        .server
        .get("/identity/recovery-lookup")
        .add_query_param("phrase_pubkey", "ab".repeat(32))
        .await
        .json();
    assert_eq!(none, json!([]));
}

#[tokio::test]
async fn a_policy_is_refused_when_it_breaks_the_rules() {
    let t = one_hub(3, 2).await;
    let url = format!("/identity/{}/recovery-policy", t.owner.id);
    let factors: Vec<Factor> = t.phrases.iter().map(|(i, p)| phrase_factor(i, p)).collect();

    // One guardian is not enough.
    let single = policy(
        &t.owner,
        &[(HUB_URL, &t.hub_key)],
        factors[..1].to_vec(),
        2,
        2,
    );
    t.server
        .put(&url)
        .json(&single)
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // A policy nobody signed.
    let mut forged = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors.clone(), 2, 2);
    forged.threshold = 3;
    t.server
        .put(&url)
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // Home hubs that are not the designation.
    let elsewhere = policy(
        &t.owner,
        &[("http://other.test", &t.hub_key)],
        factors.clone(),
        2,
        2,
    );
    t.server
        .put(&url)
        .json(&elsewhere)
        .await
        .assert_status(StatusCode::CONFLICT);

    // A sequence that does not exceed the stored one.
    let stale = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 2, 1);
    t.server
        .put(&url)
        .json(&stale)
        .await
        .assert_status(StatusCode::CONFLICT);

    t.server
        .get(&format!("/identity/{}/recovery-policy", t.owner.id))
        .await
        .assert_status_ok();
    let unknown = Owner::new();
    t.server
        .get(&format!("/identity/{}/recovery-policy", unknown.id))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_recovery_waits_is_vouched_and_unlinks_every_device() {
    let t = one_hub(3, 2).await;
    let claimant = Claimant::new();
    let (req, opened) = t.open(&claimant, "req-1").await;
    assert_eq!(opened["state"], "open");
    assert_eq!(opened["threshold"], 2);
    assert!(
        opened["wait_ends_at"].as_u64().unwrap() >= req.opened_at + DAY,
        "a single home hub starts its clock at once"
    );

    t.prove(&req, 0).await;
    // K is not reached: the wait elapsing alone vouches for nothing.
    t.tick_after_wait().await;
    assert!(t.view("req-1").await["vouch"].is_null());

    let proven = t.prove(&req, 1).await;
    assert_eq!(proven["proven_factor_ids"].as_array().unwrap().len(), 2);
    assert_eq!(proven["locked"], false, "one guardian is still unproven");

    // K is reached but the wait has not elapsed.
    wavvon_hub::recovery_worker::tick(&t.server.state_arc(), unix_timestamp()).await;
    let early = t.view("req-1").await;
    assert!(early["vouch"].is_null());
    assert!(
        early["proofs"].is_null(),
        "proofs are served with the vouch"
    );

    t.tick_after_wait().await;
    let view = t.view("req-1").await;
    assert_eq!(view["vouch"]["hub_pubkey"], t.hub_key);

    let record = t.recovery_record(&claimant, &view);
    let resp = t.post_chain(&record).await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["outcome"], "advanced");
    assert_eq!(t.view("req-1").await["state"], "completed");

    // The old master device is unlinked: its session is gone and its cert dead.
    t.server
        .get("/me")
        .authorization_bearer(&t.token)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
    let devices: Value = t
        .server
        .get(&format!("/identity/{}/devices", t.owner.id))
        .await
        .json();
    assert_eq!(devices, json!([]));
}

#[tokio::test]
async fn a_request_is_refused_against_the_wrong_hub_head_or_policy() {
    let t = one_hub(3, 2).await;
    let url = format!("/identity/{}/recovery/requests", t.owner.id);
    let claimant = Claimant::new();

    let elsewhere = claimant.request(&t.owner, &t.policy, &t.list, &"cd".repeat(32), "r-hub");
    t.server
        .post(&url)
        .json(&elsewhere)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let mut other_policy = t.policy.clone();
    other_policy.sequence = 9;
    let stale = claimant.request(&t.owner, &other_policy, &t.list, &t.hub_key, "r-policy");
    t.server
        .post(&url)
        .json(&stale)
        .await
        .assert_status(StatusCode::CONFLICT);

    let mut tampered = claimant.request(&t.owner, &t.policy, &t.list, &t.hub_key, "r-sig");
    tampered.device_label = "someone else".to_string();
    t.server
        .post(&url)
        .json(&tampered)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let mut backdated = claimant.request(&t.owner, &t.policy, &t.list, &t.hub_key, "r-late");
    backdated.opened_at -= 3 * DAY;
    backdated.signature = claimant.controller.sign_hex(&backdated.to_signing_bytes());
    t.server
        .post(&url)
        .json(&backdated)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let no_policy = Owner::new();
    let _ = common::join(&t.server, &no_policy).await;
    let req = claimant.request(&no_policy, &t.policy, &t.list, &t.hub_key, "r-none");
    t.server
        .post(&format!("/identity/{}/recovery/requests", no_policy.id))
        .json(&req)
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn at_most_three_requests_are_open_at_once() {
    let t = one_hub(3, 2).await;
    for i in 0..3 {
        t.open(&Claimant::new(), &format!("req-{i}")).await;
    }
    let fourth = Claimant::new().request(&t.owner, &t.policy, &t.list, &t.hub_key, "req-3");
    t.server
        .post(&format!("/identity/{}/recovery/requests", t.owner.id))
        .json(&fourth)
        .await
        .assert_status(StatusCode::TOO_MANY_REQUESTS);
    let open: Value = t
        .server
        .get(&format!("/identity/{}/recovery/requests", t.owner.id))
        .await
        .json();
    assert_eq!(open.as_array().unwrap().len(), 3);
}

#[tokio::test]
async fn only_the_master_cancels_and_a_cancelled_request_never_vouches() {
    let t = one_hub(3, 2).await;
    let claimant = Claimant::new();
    let (req, _) = t.open(&claimant, "req-1").await;
    let hash = req.request_hash().unwrap();
    t.prove(&req, 0).await;
    t.prove(&req, 1).await;

    // A key that is not the head's controller: a slave cannot cancel.
    let slave = ControllerKey::generate();
    let mut forged = cancel(&t.owner, &hash);
    forged.signature = slave.sign_hex(&forged.to_signing_bytes());
    let url = format!("/identity/{}/recovery/cancel", t.owner.id);
    t.server
        .post(&url)
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(t.view("req-1").await["state"], "open");

    let ok = t.server.post(&url).json(&cancel(&t.owner, &hash)).await;
    ok.assert_status_ok();
    assert_eq!(ok.json::<Value>()["outcome"], "stored");
    assert_eq!(t.view("req-1").await["state"], "cancelled");

    // Nothing more is accepted, and the wait elapsing vouches for nothing.
    let (id, phrase) = &t.phrases[2];
    t.server
        .post(&format!(
            "/identity/{}/recovery/requests/req-1/proofs",
            t.owner.id
        ))
        .json(&phrase.prove(&hash, id))
        .await
        .assert_status(StatusCode::CONFLICT);
    t.tick_after_wait().await;
    assert!(t.view("req-1").await["vouch"].is_null());

    let again = t.server.post(&url).json(&cancel(&t.owner, &hash)).await;
    assert_eq!(again.json::<Value>()["outcome"], "unchanged");
}

#[tokio::test]
async fn a_cancel_that_arrives_first_is_remembered_for_the_request() {
    let t = one_hub(3, 2).await;
    let claimant = Claimant::new();
    let req = claimant.request(&t.owner, &t.policy, &t.list, &t.hub_key, "req-1");
    let hash = req.request_hash().unwrap();
    t.server
        .post(&format!("/identity/{}/recovery/cancel", t.owner.id))
        .json(&cancel(&t.owner, &hash))
        .await
        .assert_status_ok();

    let resp = t
        .server
        .post(&format!("/identity/{}/recovery/requests", t.owner.id))
        .json(&req)
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["state"], "cancelled");
}

#[tokio::test]
async fn a_request_that_proves_every_guardian_is_locked_against_cancel_transfer_and_policy() {
    let t = one_hub(2, 2).await;
    let claimant = Claimant::new();
    let (req, _) = t.open(&claimant, "req-1").await;
    let hash = req.request_hash().unwrap();

    t.prove(&req, 0).await;
    let locked = t.prove(&req, 1).await;
    assert_eq!(locked["locked"], true);

    t.server
        .post(&format!("/identity/{}/recovery/cancel", t.owner.id))
        .json(&cancel(&t.owner, &hash))
        .await
        .assert_status(StatusCode::CONFLICT);

    let moved = t.owner.transfer();
    t.server
        .post(&format!("/identity/{}/control", t.owner.id))
        .json(&moved.records())
        .await
        .assert_status(StatusCode::CONFLICT);

    let factors = t.phrases.iter().map(|(i, p)| phrase_factor(i, p)).collect();
    let newer = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 2, 2);
    t.server
        .put(&format!("/identity/{}/recovery-policy", t.owner.id))
        .json(&newer)
        .await
        .assert_status(StatusCode::CONFLICT);

    // The wait still runs and the recovery still completes.
    t.tick_after_wait().await;
    let view = t.view("req-1").await;
    let record = t.recovery_record(&claimant, &view);
    t.post_chain(&record).await.assert_status_ok();
}

#[tokio::test]
async fn a_new_policy_or_transfer_voids_open_requests_and_the_first_recovery_wins() {
    let t = one_hub(3, 2).await;
    let (first, second) = (Claimant::new(), Claimant::new());
    let (req_a, _) = t.open(&first, "req-a").await;
    let (req_b, _) = t.open(&second, "req-b").await;
    for req in [&req_a, &req_b] {
        t.prove(req, 0).await;
        t.prove(req, 1).await;
    }
    t.tick_after_wait().await;
    let view_a = t.view("req-a").await;
    let view_b = t.view("req-b").await;

    t.post_chain(&t.recovery_record(&first, &view_a))
        .await
        .assert_status_ok();
    assert_eq!(t.view("req-a").await["state"], "completed");
    assert_eq!(t.view("req-b").await["state"], "void");

    // The loser's record extends the old head and is not the lower hash, or is
    // refused outright because its request is void here.
    let late = t.post_chain(&t.recovery_record(&second, &view_b)).await;
    assert_eq!(late.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_policy_change_voids_open_requests() {
    let t = one_hub(3, 2).await;
    let (req, _) = t.open(&Claimant::new(), "req-1").await;
    let factors = t.phrases.iter().map(|(i, p)| phrase_factor(i, p)).collect();
    let newer = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 3, 2);
    t.server
        .put(&format!("/identity/{}/recovery-policy", t.owner.id))
        .json(&newer)
        .await
        .assert_status_ok();
    assert_eq!(t.view("req-1").await["state"], "void");

    let (id, phrase) = &t.phrases[0];
    t.server
        .post(&format!(
            "/identity/{}/recovery/requests/req-1/proofs",
            t.owner.id
        ))
        .json(&phrase.prove(&req.request_hash().unwrap(), id))
        .await
        .assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_proof_of_the_wrong_kind_or_for_another_request_is_refused() {
    let t = one_hub(3, 2).await;
    let (req, _) = t.open(&Claimant::new(), "req-1").await;
    let url = format!("/identity/{}/recovery/requests/req-1/proofs", t.owner.id);

    let (id, _) = &t.phrases[0];
    let stranger = RecoveryPhrase::generate();
    t.server
        .post(&url)
        .json(&stranger.prove(&req.request_hash().unwrap(), id))
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let (id, phrase) = &t.phrases[0];
    t.server
        .post(&url)
        .json(&phrase.prove(&"ef".repeat(32), id))
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let unknown: FactorProof = t.phrases[0]
        .1
        .prove(&req.request_hash().unwrap(), "no-such-factor");
    t.server
        .post(&url)
        .json(&unknown)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_request_expires_fourteen_days_after_its_wait() {
    let t = one_hub(3, 2).await;
    t.open(&Claimant::new(), "req-1").await;
    let late = unix_timestamp() + (DAY * 16) as i64;
    wavvon_hub::recovery_worker::tick(&t.server.state_arc(), late).await;
    assert_eq!(t.view("req-1").await["state"], "expired");
}

#[tokio::test]
async fn an_old_master_session_cannot_register_devices_after_a_recovery() {
    let t = one_hub(3, 2).await;
    let claimant = Claimant::new();
    let (req, _) = t.open(&claimant, "req-1").await;
    t.prove(&req, 0).await;
    t.prove(&req, 1).await;
    t.tick_after_wait().await;
    let record = t.recovery_record(&claimant, &t.view("req-1").await);
    t.post_chain(&record).await.assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    let stale_cert = t.owner.cert_for(&phone.public_key_hex(), "phone");
    t.server
        .post(&format!("/identity/{}/devices", t.owner.id))
        .authorization_bearer(&t.token)
        .json(&stale_cert)
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

mod two_hubs {
    use std::sync::Arc;

    use super::*;
    use wavvon_hub::server;
    use wavvon_hub::state::AppState;

    struct Hub {
        url: String,
        key: String,
        _state: Arc<AppState>,
        _guard: common::TestDbGuard,
    }

    async fn start_hub() -> Hub {
        let (db, guard) = common::create_test_db().await;
        let state = Arc::new(common::base_state(db));
        let app = server::create_router(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
        tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
            )
            .await
            .unwrap();
        });
        Hub {
            url,
            key: state.hub_identity.public_key_hex(),
            _state: state,
            _guard: guard,
        }
    }

    async fn join(hub: &Hub, owner: &Owner) {
        let client = reqwest::Client::new();
        let device = &owner.master_device;
        let challenge: Value = client
            .post(format!("{}/auth/challenge", hub.url))
            .json(&json!({ "public_key": device.public_key_hex() }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let challenge = challenge["challenge"].as_str().unwrap().to_string();
        let sig = device.sign(
            &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge).unwrap())
                .unwrap(),
        );
        let resp = client
            .post(format!("{}/auth/verify", hub.url))
            .json(&json!({
                "public_key": device.public_key_hex(),
                "challenge": challenge,
                "signature": hex::encode(sig.to_bytes()),
                "subkey_cert": owner.master_cert(),
                "control_chain": owner.records(),
            }))
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
    }

    async fn send(method: &str, url: String, body: &impl serde::Serialize) -> reqwest::Response {
        let client = reqwest::Client::new();
        let req = match method {
            "PUT" => client.put(url),
            _ => client.post(url),
        };
        req.json(body).send().await.unwrap()
    }

    struct Pair {
        a: Hub,
        b: Hub,
        owner: Owner,
        list: HomeHubList,
        policy: RecoveryPolicy,
        phrases: Vec<(String, RecoveryPhrase)>,
    }

    async fn pair(guardians: usize) -> Pair {
        let (a, b) = (start_hub().await, start_hub().await);
        let owner = Owner::new();
        join(&a, &owner).await;
        join(&b, &owner).await;
        let list = designation(&owner, &[&a.url, &b.url], 1);
        let phrases: Vec<(String, RecoveryPhrase)> = (0..guardians)
            .map(|i| (format!("factor-{i}"), RecoveryPhrase::generate()))
            .collect();
        let factors = phrases.iter().map(|(id, p)| phrase_factor(id, p)).collect();
        let policy = policy(&owner, &[(&a.url, &a.key), (&b.url, &b.key)], factors, 2, 1);
        for hub in [&a, &b] {
            let r = send(
                "POST",
                format!("{}/identity/{}/designation", hub.url, owner.id),
                &list,
            )
            .await;
            assert!(r.status().is_success());
            let r = send(
                "PUT",
                format!("{}/identity/{}/recovery-policy", hub.url, owner.id),
                &policy,
            )
            .await;
            assert!(r.status().is_success(), "{}", r.text().await.unwrap());
        }
        Pair {
            a,
            b,
            owner,
            list,
            policy,
            phrases,
        }
    }

    async fn view(hub: &Hub, owner: &Owner, request_id: &str) -> Option<Value> {
        let resp = reqwest::get(format!(
            "{}/identity/{}/recovery/requests/{request_id}",
            hub.url, owner.id
        ))
        .await
        .unwrap();
        resp.status().is_success().then_some(())?;
        resp.json().await.ok()
    }

    #[tokio::test]
    async fn a_request_run_at_one_hub_is_announced_and_its_proofs_and_cancel_travel() {
        let p = pair(3).await;
        let claimant = Claimant::new();
        let req = claimant.request(&p.owner, &p.policy, &p.list, &p.b.key, "req-1");
        let hash = req.request_hash().unwrap();
        let opened = send(
            "POST",
            format!("{}/identity/{}/recovery/requests", p.b.url, p.owner.id),
            &req,
        )
        .await;
        assert!(opened.status().is_success());

        common::eventually("hub A holds the announced request", || async {
            view(&p.a, &p.owner, "req-1")
                .await
                .is_some_and(|v| v["state"] == "open")
        })
        .await;
        common::eventually("the running hub starts its clock", || async {
            view(&p.b, &p.owner, "req-1")
                .await
                .is_some_and(|v| !v["clock_started_at"].is_null())
        })
        .await;

        let (id, phrase) = &p.phrases[0];
        let r = send(
            "POST",
            format!(
                "{}/identity/{}/recovery/requests/req-1/proofs",
                p.b.url, p.owner.id
            ),
            &phrase.prove(&hash, id),
        )
        .await;
        assert!(r.status().is_success());
        common::eventually("the proof reaches hub A", || async {
            view(&p.a, &p.owner, "req-1")
                .await
                .is_some_and(|v| v["proven_factor_ids"].as_array().unwrap().len() == 1)
        })
        .await;

        // The master cancels at the hub that does not run the request.
        let r = send(
            "POST",
            format!("{}/identity/{}/recovery/cancel", p.a.url, p.owner.id),
            &cancel(&p.owner, &hash),
        )
        .await;
        assert!(r.status().is_success());
        common::eventually("the cancel reaches the running hub", || async {
            view(&p.b, &p.owner, "req-1")
                .await
                .is_some_and(|v| v["state"] == "cancelled")
        })
        .await;
    }

    #[tokio::test]
    async fn a_lock_travels_and_the_other_hub_refuses_the_cancel() {
        let p = pair(2).await;
        let claimant = Claimant::new();
        let req = claimant.request(&p.owner, &p.policy, &p.list, &p.b.key, "req-1");
        let hash = req.request_hash().unwrap();
        send(
            "POST",
            format!("{}/identity/{}/recovery/requests", p.b.url, p.owner.id),
            &req,
        )
        .await;
        common::eventually("hub A holds the request", || async {
            view(&p.a, &p.owner, "req-1").await.is_some()
        })
        .await;
        for (id, phrase) in &p.phrases {
            let r = send(
                "POST",
                format!(
                    "{}/identity/{}/recovery/requests/req-1/proofs",
                    p.b.url, p.owner.id
                ),
                &phrase.prove(&hash, id),
            )
            .await;
            assert!(r.status().is_success());
        }
        common::eventually("the lock reaches hub A", || async {
            view(&p.a, &p.owner, "req-1")
                .await
                .is_some_and(|v| v["locked"] == true)
        })
        .await;
        let r = send(
            "POST",
            format!("{}/identity/{}/recovery/cancel", p.a.url, p.owner.id),
            &cancel(&p.owner, &hash),
        )
        .await;
        assert_eq!(r.status(), 409);
    }
}
