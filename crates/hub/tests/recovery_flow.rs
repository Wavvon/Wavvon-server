use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::auth::handlers::unix_timestamp;
use wavvon_identity::{
    totp_code_signing_bytes, ControlChain, ControlRecord, ControllerKey, DeviceSubkey, Factor,
    FactorKind, FactorProof, HomeHubList, PolicyHub, RecoveryCancel, RecoveryEvidence,
    RecoveryPhrase, RecoveryPolicy, RecoveryRequest, RecoveryVouch,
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

/// Signs `policy` into the chain the way a client saves guardians.
fn anchor(owner: &mut Owner, policy: &RecoveryPolicy, list: &HomeHubList) {
    owner.anchor(vec![
        policy.record_hash().unwrap(),
        list.record_hash().unwrap(),
    ]);
}

async fn save_policy(
    server: &common::TestHarness,
    owner: &mut Owner,
    policy: &RecoveryPolicy,
    list: &HomeHubList,
) {
    anchor(owner, policy, list);
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&owner.records())
        .await
        .assert_status_ok();
    server
        .put(&format!("/identity/{}/recovery-policy", owner.id))
        .json(policy)
        .await
        .assert_status_ok();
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
        self.request_at(owner, policy, list, running_hub, request_id, now())
    }

    fn request_at(
        &self,
        owner: &Owner,
        policy: &RecoveryPolicy,
        list: &HomeHubList,
        running_hub: &str,
        request_id: &str,
        opened_at: u64,
    ) -> RecoveryRequest {
        let policy_hash = policy.record_hash().unwrap();
        let home_hubs_hash = list.record_hash().unwrap();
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
    *server.state().canonical_url.write().await = Some(HUB_URL.to_string());
    let mut owner = Owner::new();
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
    save_policy(&server, &mut owner, &policy, &list).await;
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
        self.recovery_record_on(&self.owner.chain, claimant, view)
    }

    fn recovery_record_on(
        &self,
        base: &ControlChain,
        claimant: &Claimant,
        view: &Value,
    ) -> ControlRecord {
        let evidence = RecoveryEvidence {
            request: serde_json::from_value(view["request"].clone()).unwrap(),
            policy: self.policy.clone(),
            proofs: serde_json::from_value(view["proofs"].clone()).unwrap(),
            vouch: serde_json::from_value::<RecoveryVouch>(view["vouch"].clone()).unwrap(),
        };
        let issued_at = evidence.vouch.vouched_at + 1;
        ControlRecord::recovery(
            base.head(),
            &claimant.controller,
            &claimant.subkey.public_key_hex(),
            evidence,
            issued_at,
        )
        .unwrap()
    }

    async fn post_chain(&self, extra: &ControlRecord) -> wavvon_test_server::TestResponse {
        self.post_on(&self.owner.chain, extra).await
    }

    async fn post_on(
        &self,
        base: &ControlChain,
        extra: &ControlRecord,
    ) -> wavvon_test_server::TestResponse {
        let mut records = base.records().to_vec();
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
    // The same policy again changes nothing.
    t.server
        .put(&format!("/identity/{}/recovery-policy", t.owner.id))
        .json(&t.policy)
        .await
        .assert_status_ok();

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
async fn a_device_that_starts_over_leaves_one_request_open() {
    let t = one_hub(3, 2).await;
    let me = Claimant::new();
    let mut requests = Vec::new();
    // The middle one arrives last, as it can from another home hub.
    // The last one is from the same second as the one it replaces.
    for (id, opened_at) in [("first", 0), ("third", 2), ("second", 1), ("fourth", 2)] {
        let req = me.request_at(
            &t.owner,
            &t.policy,
            &t.list,
            &t.hub_key,
            id,
            now() - 5 + opened_at,
        );
        t.server
            .post(&format!("/identity/{}/recovery/requests", t.owner.id))
            .json(&req)
            .await
            .assert_status_ok();
        requests.push(req);
    }
    let (someone, _) = t.open(&Claimant::new(), "someone-else").await;
    for (req, state) in requests.iter().zip(["void", "void", "void", "open"]) {
        assert_eq!(t.view(&req.request_id).await["state"], state);
    }
    assert_eq!(t.view(&someone.request_id).await["state"], "open");
}

#[tokio::test]
async fn a_policy_is_refused_when_it_breaks_the_rules() {
    let mut t = one_hub(3, 2).await;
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

    // One the chain does not carry: its signature alone is not enough.
    let loose = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors.clone(), 2, 2);
    t.server
        .put(&url)
        .json(&loose)
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    // Home hubs that are not the designation.
    let elsewhere = policy(
        &t.owner,
        &[("http://other.test", &t.hub_key)],
        factors.clone(),
        2,
        2,
    );
    let stale = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 2, 1);
    t.owner.anchor(
        [&t.policy, &elsewhere, &stale]
            .iter()
            .map(|p| p.record_hash().unwrap())
            .chain([t.list.record_hash().unwrap()])
            .collect(),
    );
    t.server
        .post(&format!("/identity/{}/control", t.owner.id))
        .json(&t.owner.records())
        .await
        .assert_status_ok();
    t.server
        .put(&url)
        .json(&elsewhere)
        .await
        .assert_status(StatusCode::CONFLICT);

    // A sequence that does not exceed the stored one.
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
async fn a_wait_over_ninety_days_is_refused() {
    let mut t = one_hub(2, 2).await;
    let factors = t.policy.factors.clone();
    let mut long = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 2, 2);
    long.wait_seconds = 91 * DAY;
    long.signature = t.owner.sign_hex(&long.to_signing_bytes());
    let hashes = vec![long.record_hash().unwrap(), t.list.record_hash().unwrap()];
    t.owner.anchor(hashes);
    t.server
        .post(&format!("/identity/{}/control", t.owner.id))
        .json(&t.owner.records())
        .await
        .assert_status_ok();
    let refused = t
        .server
        .put(&format!("/identity/{}/recovery-policy", t.owner.id))
        .json(&long)
        .await;
    refused.assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    assert!(refused.text().contains("at most 90 days"));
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
async fn at_most_three_proven_requests_are_open_at_once() {
    let t = one_hub(3, 2).await;
    // Unproven requests hold no place: a stranger opening five fills nothing.
    let mut reqs = Vec::new();
    for i in 0..5 {
        reqs.push(t.open(&Claimant::new(), &format!("req-{i}")).await.0);
    }
    for req in &reqs[..3] {
        t.prove(req, 0).await;
    }
    // A fourth request cannot take its first proof while three proven are open.
    let (id, phrase) = &t.phrases[0];
    let proof = phrase.prove(&reqs[3].request_hash().unwrap(), id);
    t.server
        .post(&format!(
            "/identity/{}/recovery/requests/{}/proofs",
            t.owner.id, reqs[3].request_id
        ))
        .json(&proof)
        .await
        .assert_status(StatusCode::CONFLICT);
    // A proven request takes a second proof as usual.
    t.prove(&reqs[0], 1).await;
    // And no new request opens while the cap is full.
    let sixth = Claimant::new().request(&t.owner, &t.policy, &t.list, &t.hub_key, "req-5");
    t.server
        .post(&format!("/identity/{}/recovery/requests", t.owner.id))
        .json(&sixth)
        .await
        .assert_status(StatusCode::CONFLICT);
    let open: Value = t
        .server
        .get(&format!("/identity/{}/recovery/requests", t.owner.id))
        .await
        .json();
    assert_eq!(open.as_array().unwrap().len(), 5);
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
    assert_eq!(
        (&locked["locked"], &locked["cancellable"]),
        (&json!(true), &json!(false))
    );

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
async fn one_guardian_is_enough_and_the_owner_can_cancel_to_the_end() {
    let t = one_hub(1, 1).await;
    let cancel_url = format!("/identity/{}/recovery/cancel", t.owner.id);

    // Proven, waited for and vouched: still stopped by the owner, and what it
    // had gathered no longer moves the chain.
    let thief = Claimant::new();
    let (stolen, _) = t.open(&thief, "stolen").await;
    let proven = t.prove(&stolen, 0).await;
    assert_eq!(
        (&proven["locked"], &proven["cancellable"]),
        (&json!(false), &json!(true))
    );
    t.tick_after_wait().await;
    let vouched = t.view("stolen").await;
    assert!(!vouched["vouch"].is_null());
    t.server
        .post(&cancel_url)
        .json(&cancel(&t.owner, &stolen.request_hash().unwrap()))
        .await
        .assert_status_ok();
    t.post_chain(&t.recovery_record(&thief, &vouched))
        .await
        .assert_status(StatusCode::CONFLICT);

    // Left alone, it completes.
    let me = Claimant::new();
    let (req, _) = t.open(&me, "mine").await;
    t.prove(&req, 0).await;
    t.tick_after_wait().await;
    let view = t.view("mine").await;
    t.post_chain(&t.recovery_record(&me, &view))
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn the_first_recovery_to_complete_wins_and_voids_the_other() {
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

/// New guardians do not stop a recovery that was already open: it goes on by the
/// way back, and then needs every guardian of the policy it was opened under.
#[tokio::test]
async fn a_policy_change_leaves_open_requests_needing_every_guardian() {
    let mut t = one_hub(3, 2).await;
    let claimant = Claimant::new();
    let (req, opened) = t.open(&claimant, "req-1").await;
    assert_eq!(
        (&opened["threshold"], &opened["earlier"]),
        (&json!(2), &json!(false))
    );
    t.prove(&req, 0).await;
    let before = t.owner.chain.clone();
    let factors = t.phrases.iter().map(|(i, p)| phrase_factor(i, p)).collect();
    let newer = policy(&t.owner, &[(HUB_URL, &t.hub_key)], factors, 3, 2);
    save_policy(&t.server, &mut t.owner, &newer, &t.list).await;
    let view = t.view("req-1").await;
    assert_eq!(view["state"], "open");
    assert_eq!(
        (&view["threshold"], &view["earlier"]),
        (&json!(3), &json!(true))
    );

    // What was enough before the change is not enough now.
    t.prove(&req, 1).await;
    t.tick_after_wait().await;
    assert_eq!(t.view("req-1").await["vouch"], Value::Null);
    assert_eq!(t.prove(&req, 2).await["locked"], true);
    t.tick_after_wait().await;
    let view = t.view("req-1").await;
    let record = t.recovery_record_on(&before, &claimant, &view);
    t.post_on(&before, &record).await.assert_status_ok();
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

    async fn join(hub: &Hub, owner: &Owner) -> String {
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
        let body: Value = resp.json().await.unwrap();
        body["token"].as_str().unwrap().to_string()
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
        let mut owner = Owner::new();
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
        }
        anchor(&mut owner, &policy, &list);
        for hub in [&a, &b] {
            let r = send(
                "POST",
                format!("{}/identity/{}/control", hub.url, owner.id),
                &owner.records(),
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

    /// A home hub that missed the list (down when it was published) gets it
    /// from one that took it, and the client publishing it again there
    /// afterwards is not a conflict (Wavvon-clients#1053).
    #[tokio::test]
    async fn a_home_hub_list_reaches_the_hubs_it_names() {
        let (a, b) = (start_hub().await, start_hub().await);
        let owner = Owner::new();
        join(&a, &owner).await;
        join(&b, &owner).await;
        let list = designation(&owner, &[&a.url, &b.url], 1);
        let r = send(
            "POST",
            format!("{}/identity/{}/designation", a.url, owner.id),
            &list,
        )
        .await;
        assert!(r.status().is_success());

        let url = format!("{}/identity/{}/designation", b.url, owner.id);
        let mut held = None;
        for _ in 0..50 {
            let r = reqwest::get(&url).await.unwrap();
            if r.status().is_success() {
                held = Some(r.json::<Value>().await.unwrap());
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        }
        assert_eq!(held.expect("B never got the list")["sequence"], 1);

        let r = send("POST", url, &list).await;
        assert!(r.status().is_success(), "the same list again is delivered");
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
    /// The membership ended at both: the policy the recovery used still names
    /// the hubs that must hear of it.
    #[tokio::test]
    async fn a_recovery_reaches_the_other_hub_after_the_membership_ended() {
        let p = pair(2).await;
        for hub in [&p.a, &p.b] {
            wavvon_hub::routes::moderation::exit::end_membership(
                &hub._state,
                &p.owner.id,
                wavvon_hub::routes::moderation::exit::Exit::Left,
                None,
            )
            .await
            .unwrap();
        }
        let me = Claimant::new();
        let record = recovery_at_a(&p, &me).await;
        let mut chain = p.owner.records();
        chain.push(record.clone());
        let url = |h: &Hub| format!("{}/identity/{}/control", h.url, p.owner.id);
        send("POST", url(&p.a), &chain).await;
        common::eventually("B takes the recovery", || async {
            let held: Vec<ControlRecord> =
                reqwest::get(url(&p.b)).await.unwrap().json().await.unwrap();
            held.last().unwrap().hash().unwrap() == record.hash().unwrap()
        })
        .await;
    }

    /// Runs a request at A with every guardian, to the record that completes it.
    async fn recovery_at_a(p: &Pair, me: &Claimant) -> ControlRecord {
        let req = me.request(&p.owner, &p.policy, &p.list, &p.a.key, "r");
        let hash = req.request_hash().unwrap();
        let at = |h: &Hub, path: &str| format!("{}/identity/{}/{path}", h.url, p.owner.id);
        send("POST", at(&p.a, "recovery/requests"), &req).await;
        common::eventually("B holds the request", || async {
            view(&p.b, &p.owner, "r").await.is_some()
        })
        .await;
        for (id, phrase) in &p.phrases {
            let proof = phrase.prove(&hash, id);
            let sent = send("POST", at(&p.a, "recovery/requests/r/proofs"), &proof).await;
            assert_eq!(sent.status(), 200);
        }
        wavvon_hub::recovery_worker::tick(&p.a._state, unix_timestamp() + DAY as i64 + 60).await;
        let seen = view(&p.a, &p.owner, "r").await.unwrap();
        let evidence = RecoveryEvidence {
            request: req,
            policy: p.policy.clone(),
            proofs: serde_json::from_value(seen["proofs"].clone()).unwrap(),
            vouch: serde_json::from_value(seen["vouch"].clone()).unwrap(),
        };
        let issued_at = evidence.vouch.vouched_at + 1;
        ControlRecord::recovery(
            p.owner.chain.head(),
            &me.controller,
            &me.subkey.public_key_hex(),
            evidence,
            issued_at,
        )
        .unwrap()
    }

    /// One home hub took the cancel, the other the last proof.
    #[tokio::test]
    async fn a_recovery_every_guardian_proved_is_taken_where_it_was_cancelled() {
        let p = pair(2).await;
        let me = Claimant::new();
        let record = recovery_at_a(&p, &me).await;
        sqlx::query("UPDATE recovery_requests SET state = 'cancelled', locked = FALSE")
            .execute(&p.b._state.db)
            .await
            .unwrap();
        let mut chain = p.owner.records();
        chain.push(record.clone());
        for hub in [&p.a, &p.b] {
            let answer: Value = send(
                "POST",
                format!("{}/identity/{}/control", hub.url, p.owner.id),
                &chain,
            )
            .await
            .json()
            .await
            .unwrap();
            assert_eq!(answer["head_hash"], record.hash().unwrap(), "{answer}");
        }
    }

    #[tokio::test]
    async fn a_cancel_owed_to_a_hub_that_was_down_is_sent_when_it_answers_again() {
        let p = pair(3).await;
        let claimant = Claimant::new();
        let req = claimant.request(&p.owner, &p.policy, &p.list, &p.b.key, "req-1");
        let hash = req.request_hash().unwrap();
        send(
            "POST",
            format!("{}/identity/{}/recovery/requests", p.b.url, p.owner.id),
            &req,
        )
        .await;
        let a = p.a._state.clone();
        // What two cancels at hub A leave when hub B does not answer: two rows,
        // addressed to a port nothing listens on.
        let body = serde_json::to_string(&cancel(&p.owner, &hash)).unwrap();
        for _ in 0..2 {
            sqlx::query(
                "INSERT INTO recovery_outbox (target_url, identity_id, kind, body_json, next_at, created_at)
                 VALUES ('http://127.0.0.1:9', $1, 'cancel', $2, 0, $3)",
            )
            .bind(&p.owner.id)
            .bind(&body)
            .bind(unix_timestamp())
            .execute(&a.db)
            .await
            .unwrap();
        }
        let now = unix_timestamp();
        // Two passes at once (the worker's and one a fresh row started): each
        // row is taken by one of them, and both wait for a later pass.
        tokio::join!(
            wavvon_hub::identity_recovery::deliver_outbox(&a, now),
            wavvon_hub::identity_recovery::deliver_outbox(&a, now),
        );
        let rows: Vec<(i32, i64)> =
            sqlx::query_as("SELECT attempts, next_at FROM recovery_outbox ORDER BY id")
                .fetch_all(&a.db)
                .await
                .unwrap();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|&(attempts, at)| attempts == 1 && at > now));
        let next_at = rows.iter().map(|r| r.1).max().unwrap();
        assert_eq!(
            view(&p.b, &p.owner, "req-1").await.unwrap()["state"],
            "open"
        );

        // Hub B answers again: the next due pass sends it, and the row goes.
        sqlx::query("UPDATE recovery_outbox SET target_url = $1")
            .bind(&p.b.url)
            .execute(&a.db)
            .await
            .unwrap();
        wavvon_hub::identity_recovery::deliver_outbox(&a, next_at).await;
        assert_eq!(
            view(&p.b, &p.owner, "req-1").await.unwrap()["state"],
            "cancelled"
        );
        // Hub B, cancelled, tells hub A in turn: a row A sends on its own.
        common::eventually("hub A owes nothing", || async {
            sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM recovery_outbox")
                .fetch_one(&a.db)
                .await
                .unwrap()
                == 0
        })
        .await;
    }

    #[tokio::test]
    async fn a_hub_dropped_from_the_home_hubs_keeps_only_the_way_back_and_then_forgets() {
        let p = pair(2).await;
        let claimant = Claimant::new();
        let req = claimant.request(&p.owner, &p.policy, &p.list, &p.b.key, "req-1");
        let r = send(
            "POST",
            format!("{}/identity/{}/recovery/requests", p.b.url, p.owner.id),
            &req,
        )
        .await;
        assert!(r.status().is_success());

        // The owner keeps hub A only and tells hub A: hub A hands the list on.
        let smaller = designation(&p.owner, &[&p.a.url], 2);
        let r = send(
            "POST",
            format!("{}/identity/{}/designation", p.a.url, p.owner.id),
            &smaller,
        )
        .await;
        assert!(r.status().is_success());
        let policy_at = |hub: &str| format!("{hub}/identity/{}/recovery-policy", p.owner.id);
        common::eventually("hub B forgets the policy", || async {
            reqwest::get(policy_at(&p.b.url)).await.unwrap().status() == 404
        })
        .await;
        let held = view(&p.b, &p.owner, "req-1").await.unwrap();
        assert_eq!(
            (&held["state"], &held["earlier"]),
            (&json!("open"), &json!(true))
        );

        // Past the request's own end and the 30 days, nothing is left.
        let later = unix_timestamp() + 31 * DAY as i64;
        wavvon_hub::recovery_worker::tick(&p.b._state, later).await;
        assert!(view(&p.b, &p.owner, "req-1").await.is_none());
        let rows: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM recovery_phrase_keys WHERE identity_id = $1)
                  + (SELECT COUNT(*) FROM recovery_way_backs WHERE identity_id = $1)
                  + (SELECT COUNT(*) FROM recovery_requests WHERE identity_id = $1)",
        )
        .bind(&p.owner.id)
        .fetch_one(&p.b._state.db)
        .await
        .unwrap();
        assert_eq!(rows, 0);

        // The old policy, which still names hub B, is refused there now.
        let r = send("PUT", policy_at(&p.b.url), &p.policy).await;
        assert!(!r.status().is_success());
        // Hub A, still a home hub, keeps what it holds.
        assert!(reqwest::get(policy_at(&p.a.url))
            .await
            .unwrap()
            .status()
            .is_success());
    }

    #[tokio::test]
    async fn an_authenticator_secret_is_copied_to_the_other_home_hub() {
        let (a, b) = (start_hub().await, start_hub().await);
        for h in [&a, &b] {
            *h._state.canonical_url.write().await = Some(h.url.clone());
        }
        let mut owner = Owner::new();
        let token_a = join(&a, &owner).await;
        let token_b = join(&b, &owner).await;
        let list = designation(&owner, &[&a.url, &b.url], 1);
        for hub in [&a, &b] {
            let r = send(
                "POST",
                format!("{}/identity/{}/designation", hub.url, owner.id),
                &list,
            )
            .await;
            assert!(r.status().is_success());
        }
        let client = reqwest::Client::new();
        let enrol: Value = client
            .post(format!("{}/identity/{}/recovery/totp", a.url, owner.id))
            .bearer_auth(&token_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let factor_id = enrol["factor_id"].as_str().unwrap().to_string();
        let secret = enrol["secret_base32"].as_str().unwrap().to_string();
        assert_eq!(enrol["home_hubs"].as_array().unwrap().len(), 2);
        let code_now = |secret: &str| {
            totp_rs::TOTP::new(
                totp_rs::Algorithm::SHA1,
                6,
                1,
                30,
                totp_rs::Secret::Encoded(secret.to_string())
                    .to_bytes()
                    .unwrap(),
                None,
                "t".to_string(),
            )
            .unwrap()
            .generate_current()
            .unwrap()
        };
        let code = code_now(&secret);
        let confirm = client
            .post(format!(
                "{}/identity/{}/recovery/totp/{factor_id}/confirm",
                a.url, owner.id
            ))
            .bearer_auth(&token_a)
            .json(&json!({ "code": code }))
            .send()
            .await
            .unwrap();
        assert!(
            confirm.status().is_success(),
            "{}",
            confirm.text().await.unwrap()
        );

        let view: Value = client
            .get(format!(
                "{}/identity/{}/recovery/guardians",
                b.url, owner.id
            ))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(view["totp"][0]["factor_id"], factor_id.as_str());
        assert_eq!(view["totp"][0]["every_home_hub_holds_secret"], true);

        // One dropped before a policy names it goes from both hubs; a second
        // drop changes nothing.
        let extra: Value = client
            .post(format!("{}/identity/{}/recovery/totp", a.url, owner.id))
            .bearer_auth(&token_a)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let extra_id = extra["factor_id"].as_str().unwrap();
        let extra_url = format!("{}/identity/{}/recovery/totp/{extra_id}", a.url, owner.id);
        let confirmed: Value = client
            .post(format!("{extra_url}/confirm"))
            .bearer_auth(&token_a)
            .json(&json!({ "code": code_now(extra["secret_base32"].as_str().unwrap()) }))
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(confirmed["every_home_hub_holds_secret"], true);
        for _ in 0..2 {
            let r = client
                .delete(&extra_url)
                .bearer_auth(&token_a)
                .send()
                .await
                .unwrap();
            assert_eq!(r.status(), 204);
        }
        for (hub, token) in [(&a, &token_a), (&b, &token_b)] {
            let view: Value = client
                .get(format!(
                    "{}/identity/{}/recovery/guardians",
                    hub.url, owner.id
                ))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .json()
                .await
                .unwrap();
            let held = view["totp"].as_array().unwrap();
            assert_eq!(held.len(), 1, "{}: {held:?}", hub.url);
            assert_eq!(held[0]["factor_id"], factor_id.as_str());
        }

        // The second hub now accepts a policy naming the factor.
        let phrases = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
        let factors = vec![
            Factor {
                factor_id: factor_id.clone(),
                kind: FactorKind::Totp,
                admin_hub: None,
                public_data: vec![],
            },
            phrase_factor("p1", &phrases[0]),
            phrase_factor("p2", &phrases[1]),
        ];
        let pol = policy(&owner, &[(&a.url, &a.key), (&b.url, &b.key)], factors, 2, 1);
        anchor(&mut owner, &pol, &list);
        let r = send(
            "POST",
            format!("{}/identity/{}/control", b.url, owner.id),
            &owner.records(),
        )
        .await;
        assert!(r.status().is_success());
        let r = send(
            "PUT",
            format!("{}/identity/{}/recovery-policy", b.url, owner.id),
            &pol,
        )
        .await;
        assert!(r.status().is_success(), "{}", r.text().await.unwrap());
    }
}

mod factors {
    use super::*;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use p256::ecdsa::signature::Signer;
    use p256::pkcs8::EncodePublicKey;
    use sha2::{Digest, Sha256};
    use totp_rs::{Algorithm, Secret, TOTP};
    use wavvon_hub::routes::chat_models::WsServerMessage;
    use wavvon_identity::{friend_commitment, GuardianAcceptance, GuardianApproval, Identity};

    const RP: &str = "hub-a.test";

    fn code_for(secret_b32: &str) -> String {
        code_at(secret_b32, unix_timestamp())
    }

    fn code_at(secret_b32: &str, at: i64) -> String {
        TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret_b32.to_string()).to_bytes().unwrap(),
            None,
            "t".to_string(),
        )
        .unwrap()
        .generate(at as u64)
    }

    /// A hub that is the identity's only home hub, with no policy yet.
    async fn bare_hub() -> One {
        let server = common::setup().await;
        *server.state().canonical_url.write().await = Some(HUB_URL.to_string());
        let owner = Owner::new();
        let token = common::join(&server, &owner).await;
        let hub_key = server.state().hub_identity.public_key_hex();
        let list = designation(&owner, &[HUB_URL], 1);
        server
            .post(&format!("/identity/{}/designation", owner.id))
            .json(&list)
            .await
            .assert_status_ok();
        let stub = policy(&owner, &[(HUB_URL, &hub_key)], vec![], 2, 0);
        One {
            server,
            owner,
            token,
            hub_key,
            list,
            policy: stub,
            phrases: vec![],
        }
    }

    impl One {
        fn put_policy_url(&self) -> String {
            format!("/identity/{}/recovery-policy", self.owner.id)
        }

        async fn set_policy(&mut self, factors: Vec<Factor>, threshold: u32) {
            self.policy = policy(
                &self.owner,
                &[(HUB_URL, &self.hub_key)],
                factors,
                threshold,
                1,
            );
            save_policy(&self.server, &mut self.owner, &self.policy, &self.list).await;
        }

        async fn enrol_totp(&self) -> (String, String) {
            let resp = self
                .server
                .post(&format!("/identity/{}/recovery/totp", self.owner.id))
                .authorization_bearer(&self.token)
                .await;
            resp.assert_status_ok();
            let body: Value = resp.json();
            assert_eq!(body["shared_with_every_home_hub"], true);
            let factor_id = body["factor_id"].as_str().unwrap().to_string();
            let secret = body["secret_base32"].as_str().unwrap().to_string();
            let confirm = self
                .server
                .post(&format!(
                    "/identity/{}/recovery/totp/{factor_id}/confirm",
                    self.owner.id
                ))
                .authorization_bearer(&self.token)
                .json(&json!({ "code": code_for(&secret) }))
                .await;
            confirm.assert_status_ok();
            assert_eq!(confirm.json::<Value>()["state"], "active");
            (factor_id, secret)
        }

        async fn send_code(
            &self,
            claimant: &Claimant,
            request_id: &str,
            factor_id: &str,
            code: &str,
        ) -> wavvon_test_server::TestResponse {
            let hash = self.view(request_id).await["request_hash"]
                .as_str()
                .unwrap()
                .to_string();
            let signature = claimant
                .controller
                .sign_hex(&totp_code_signing_bytes(&hash, factor_id, code));
            self.server
                .post(&format!(
                    "/identity/{}/recovery/requests/{request_id}/totp",
                    self.owner.id
                ))
                .json(&json!({ "factor_id": factor_id, "code": code, "signature": signature }))
                .await
        }
    }

    fn totp_factor(id: &str) -> Factor {
        Factor {
            factor_id: id.to_string(),
            kind: FactorKind::Totp,
            admin_hub: None,
            public_data: vec![],
        }
    }

    #[tokio::test]
    async fn an_authenticator_factor_is_enrolled_checked_once_per_step_and_completes_a_recovery() {
        // The reuse check below holds only inside the enrolment's 30 s step:
        // start with at least 20 s of it left (#713).
        let into_step = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            % 30;
        if into_step >= 10 {
            tokio::time::sleep(std::time::Duration::from_secs(30 - into_step)).await;
        }
        let mut t = bare_hub().await;
        let (totp_id, secret) = t.enrol_totp().await;
        let phrase = RecoveryPhrase::generate();
        t.phrases = vec![("phrase-1".to_string(), phrase)];
        t.set_policy(
            vec![
                phrase_factor("phrase-1", &t.phrases[0].1),
                totp_factor(&totp_id),
                phrase_factor("phrase-2", &RecoveryPhrase::generate()),
            ],
            2,
        )
        .await;

        let claimant = Claimant::new();
        let (req, _) = t.open(&claimant, "req-1").await;
        t.prove(&req, 0).await;

        let wrong = t.send_code(&claimant, "req-1", &totp_id, "000000").await;
        wrong.assert_status(StatusCode::BAD_REQUEST);
        let code = code_for(&secret);
        // The enrolment's own code used this step: the hub refuses a reuse.
        let reused = t.send_code(&claimant, "req-1", &totp_id, &code).await;
        reused.assert_status(StatusCode::BAD_REQUEST);
        // A later step is good: the code of the next 30 s window.
        let next = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret.clone()).to_bytes().unwrap(),
            None,
            "t".to_string(),
        )
        .unwrap()
        .generate(unix_timestamp() as u64 + 30);
        let ok = t.send_code(&claimant, "req-1", &totp_id, &next).await;
        ok.assert_status_ok();
        assert_eq!(
            ok.json::<Value>()["proven_factor_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        t.tick_after_wait().await;
        let view = t.view("req-1").await;
        assert_eq!(view["vouch"]["hub_pubkey"], t.hub_key);
        let record = t.recovery_record(&claimant, &view);
        t.post_chain(&record).await.assert_status_ok();
    }

    #[tokio::test]
    async fn five_wrong_codes_close_the_factor_for_that_request() {
        let mut t = bare_hub().await;
        let (totp_id, secret) = t.enrol_totp().await;
        t.set_policy(
            vec![
                totp_factor(&totp_id),
                phrase_factor("phrase-1", &RecoveryPhrase::generate()),
            ],
            2,
        )
        .await;
        let claimant = Claimant::new();
        t.open(&claimant, "req-1").await;
        // Codes from anyone else are not tries.
        for _ in 0..6 {
            t.send_code(&Claimant::new(), "req-1", &totp_id, "123456")
                .await
                .assert_status(StatusCode::FORBIDDEN);
        }
        for _ in 0..5 {
            t.send_code(&claimant, "req-1", &totp_id, "123456")
                .await
                .assert_status(StatusCode::BAD_REQUEST);
        }
        let next = TOTP::new(
            Algorithm::SHA1,
            6,
            1,
            30,
            Secret::Encoded(secret).to_bytes().unwrap(),
            None,
            "t".to_string(),
        )
        .unwrap()
        .generate(unix_timestamp() as u64 + 30);
        t.send_code(&claimant, "req-1", &totp_id, &next)
            .await
            .assert_status(StatusCode::TOO_MANY_REQUESTS);
    }

    #[tokio::test]
    async fn only_the_master_device_sets_up_guardians_and_the_hub_names_its_friends_of_the_secret()
    {
        let t = bare_hub().await;
        let slave = DeviceSubkey::generate("slave".into());
        let slave_cert = t.owner.cert_for(&slave.public_key_hex(), "slave");
        let slave_token =
            common::authenticate_device(&t.server, &slave, &slave_cert, &t.owner.records()).await;
        t.server
            .post(&format!("/identity/{}/recovery/totp", t.owner.id))
            .authorization_bearer(&slave_token)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        t.server
            .post(&format!(
                "/identity/{}/recovery/passkeys/registrations",
                t.owner.id
            ))
            .authorization_bearer(&slave_token)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        t.server
            .put(&format!("/identity/{}/recovery/friends", t.owner.id))
            .authorization_bearer(&slave_token)
            .json(&json!({ "friends": [] }))
            .await
            .assert_status(StatusCode::FORBIDDEN);
        t.server
            .post(&format!("/identity/{}/recovery/totp", t.owner.id))
            .await
            .assert_status(StatusCode::UNAUTHORIZED);

        // The slave can read the view, which carries the TOTP flag.
        let (_, _) = t.enrol_totp().await;
        let view: Value = t
            .server
            .get(&format!("/identity/{}/recovery/guardians", t.owner.id))
            .authorization_bearer(&slave_token)
            .await
            .json();
        assert_eq!(view["totp"][0]["shared_with_every_home_hub"], true);
        assert_eq!(view["totp"][0]["every_home_hub_holds_secret"], true);
        assert_eq!(view["totp"][0]["holders"], json!([HUB_URL]));
    }

    #[tokio::test]
    async fn an_authenticator_is_dropped_only_while_no_recovery_can_ask_for_it() {
        let mut t = bare_hub().await;
        let url = |t_owner: &str, id: &str| format!("/identity/{t_owner}/recovery/totp/{id}");
        let owner_id = t.owner.id.clone();
        // More than the hub holds at once: each is dropped before the next.
        for _ in 0..10 {
            let (id, _) = t.enrol_totp().await;
            t.server
                .delete(&url(&owner_id, &id))
                .await
                .assert_status(StatusCode::UNAUTHORIZED);
            t.server
                .delete(&url(&owner_id, &id))
                .authorization_bearer(&t.token)
                .await
                .assert_status(StatusCode::NO_CONTENT);
        }
        let (id, _) = t.enrol_totp().await;
        t.set_policy(
            vec![
                totp_factor(&id),
                phrase_factor("p1", &RecoveryPhrase::generate()),
            ],
            1,
        )
        .await;
        t.server
            .delete(&url(&owner_id, &id))
            .authorization_bearer(&t.token)
            .await
            .assert_status(StatusCode::CONFLICT);

        // One never dropped by the client goes by itself after a day, and the
        // named one stays however old it is.
        let (lost, _) = t.enrol_totp().await;
        sqlx::query("UPDATE recovery_totp SET created_at = created_at - 90000")
            .execute(&t.server.state().db)
            .await
            .unwrap();
        let (fresh, _) = t.enrol_totp().await;
        wavvon_hub::recovery_worker::tick(&t.server.state_arc(), unix_timestamp()).await;
        let held: Vec<String> = sqlx::query_scalar("SELECT factor_id FROM recovery_totp")
            .fetch_all(&t.server.state().db)
            .await
            .unwrap();
        assert!(
            held.contains(&id) && held.contains(&fresh) && !held.contains(&lost),
            "{held:?}"
        );
    }

    #[tokio::test]
    async fn the_admins_write_how_they_decide_and_a_user_reads_it_with_the_guardians() {
        let t = bare_hub().await;
        let guardians = format!("/identity/{}/recovery/guardians", t.owner.id);
        let read = || async {
            t.server
                .get(&guardians)
                .authorization_bearer(&t.token)
                .await
                .json::<Value>()
        };
        assert_eq!(read().await["admin_guardian_text"], Value::Null);

        let text = "We call you on the number you gave us at the front desk.";
        t.server
            .patch("/hub")
            .authorization_bearer(&t.token)
            .json(&json!({ "recovery_admin_text": format!("  {text}  ") }))
            .await
            .assert_status_ok();
        assert_eq!(read().await["admin_guardian_text"], text);
        let settings: Value = t
            .server
            .get("/hub/settings")
            .authorization_bearer(&t.token)
            .await
            .json();
        assert_eq!(settings["recovery_admin_text"], text);

        t.server
            .patch("/hub")
            .authorization_bearer(&t.token)
            .json(&json!({ "recovery_admin_text": "x".repeat(1001) }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);

        let stranger = Owner::new();
        let stranger_token = common::join(&t.server, &stranger).await;
        t.server
            .patch("/hub")
            .authorization_bearer(&stranger_token)
            .json(&json!({ "recovery_admin_text": "anything" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);

        t.server
            .patch("/hub")
            .authorization_bearer(&t.token)
            .json(&json!({ "recovery_admin_text": "" }))
            .await
            .assert_status_ok();
        assert_eq!(read().await["admin_guardian_text"], Value::Null);
    }

    #[tokio::test]
    async fn a_policy_is_refused_when_a_factor_is_not_set_up_here() {
        let mut t = bare_hub().await;
        let url = t.put_policy_url();
        let other = phrase_factor("phrase-1", &RecoveryPhrase::generate());

        let unenrolled = policy(
            &t.owner,
            &[(HUB_URL, &t.hub_key)],
            vec![other.clone(), totp_factor("never-enrolled")],
            2,
            1,
        );
        t.server
            .put(&url)
            .json(&unenrolled)
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        let stranger = Factor {
            factor_id: "friend-1".into(),
            kind: FactorKind::Friend,
            admin_hub: None,
            public_data: vec!["ab".repeat(32)],
        };
        let no_friend = policy(
            &t.owner,
            &[(HUB_URL, &t.hub_key)],
            vec![other.clone(), stranger],
            2,
            1,
        );
        t.server
            .put(&url)
            .json(&no_friend)
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

        // One hub could prove two authenticators by itself: the user's choice,
        // warned about by the client and taken here.
        let (a, _) = t.enrol_totp().await;
        let (b, _) = t.enrol_totp().await;
        t.set_policy(vec![totp_factor(&a), totp_factor(&b), other], 2)
            .await;
    }

    /// Whoever runs the hub could prove all of these: proven or not, the owner
    /// can cancel until the recovery is on the chain.
    #[tokio::test]
    async fn guardians_one_hub_could_prove_alone_never_lock_the_request() {
        let mut t = bare_hub().await;
        let (totp_id, secret) = t.enrol_totp().await;
        let admin = Factor {
            factor_id: "admin-1".into(),
            kind: FactorKind::Admin,
            admin_hub: Some(t.hub_key.clone()),
            public_data: vec![],
        };
        t.set_policy(vec![totp_factor(&totp_id), admin], 2).await;

        let claimant = Claimant::new();
        let (req, _) = t.open(&claimant, "req-1").await;
        let hash = req.request_hash().unwrap();
        // The code of the enrolment's own step is spent, the next one is not.
        let next = code_at(&secret, unix_timestamp() + 30);
        t.send_code(&claimant, "req-1", &totp_id, &next)
            .await
            .assert_status_ok();
        t.server
            .post(&format!("/admin/identity-recovery/{hash}/decision"))
            .authorization_bearer(&t.token)
            .json(&json!({ "factor_id": "admin-1", "decision": "approve" }))
            .await
            .assert_status_ok();
        let view = t.view("req-1").await;
        assert_eq!(view["proven_factor_ids"].as_array().unwrap().len(), 2);
        assert_eq!(view["locked"], false);

        t.server
            .post(&format!("/identity/{}/recovery/cancel", t.owner.id))
            .json(&cancel(&t.owner, &hash))
            .await
            .assert_status_ok();
        assert_eq!(t.view("req-1").await["state"], "cancelled");
    }

    struct Friend {
        owner: Owner,
        device: DeviceSubkey,
        cert: wavvon_identity::SubkeyCert,
    }

    impl Friend {
        fn new() -> Self {
            let owner = Owner::new();
            let device = DeviceSubkey::generate("friend phone".into());
            let cert = owner.cert_for(&device.public_key_hex(), "friend phone");
            Self {
                owner,
                device,
                cert,
            }
        }

        fn acceptance(&self, identity_id: &str) -> GuardianAcceptance {
            GuardianAcceptance {
                identity_id: identity_id.to_string(),
                friend_id: self.owner.id.clone(),
                accepted_at: T0,
                signer_pubkey: self.device.public_key_hex(),
                signer_cert: self.cert.clone(),
                signer_chain: self.owner.records(),
                signature: self.device.sign_hex(&GuardianAcceptance::signing_bytes(
                    identity_id,
                    &self.owner.id,
                    T0,
                )),
            }
        }

        fn approval(
            &self,
            identity_id: &str,
            request_hash: &str,
            factor_id: &str,
            salt: &str,
        ) -> FactorProof {
            FactorProof::Friend {
                factor_id: factor_id.to_string(),
                approval: Box::new(GuardianApproval {
                    identity_id: identity_id.to_string(),
                    request_hash: request_hash.to_string(),
                    factor_id: factor_id.to_string(),
                    salt: salt.to_string(),
                    approved_at: T0,
                    signer_pubkey: self.device.public_key_hex(),
                    signer_cert: self.cert.clone(),
                    signer_chain: self.owner.records(),
                    signature: self.device.sign_hex(&GuardianApproval::signing_bytes(
                        identity_id,
                        request_hash,
                        factor_id,
                        salt,
                        T0,
                    )),
                }),
            }
        }
    }

    #[tokio::test]
    async fn a_friend_must_accept_and_then_approves_a_recovery() {
        let mut t = bare_hub().await;
        let friend = Friend::new();
        let salt = "11".repeat(16);
        let friends_url = format!("/identity/{}/recovery/friends", t.owner.id);

        // An acceptance signed by someone else is refused.
        let mut forged = friend.acceptance(&t.owner.id);
        forged.signature = DeviceSubkey::generate("x".into()).sign_hex(&forged.to_signing_bytes());
        t.server
            .put(&friends_url)
            .authorization_bearer(&t.token)
            .json(&json!({ "friends": [{ "friend_id": friend.owner.id, "salt": salt, "acceptance": forged }] }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);

        t.server
            .put(&friends_url)
            .authorization_bearer(&t.token)
            .json(&json!({ "friends": [{
                "friend_id": friend.owner.id, "salt": salt,
                "acceptance": friend.acceptance(&t.owner.id) }] }))
            .await
            .assert_status_ok();
        let table: Value = t
            .server
            .get(&friends_url)
            .authorization_bearer(&t.token)
            .await
            .json();
        assert_eq!(table[0]["friend_id"], friend.owner.id);
        // What it answers can be written back, by a device with no other copy.
        t.server
            .put(&friends_url)
            .authorization_bearer(&t.token)
            .json(&json!({ "friends": table }))
            .await
            .assert_status_ok();

        let commitment = friend_commitment(&salt, &friend.owner.id).unwrap();
        let friend_factor = Factor {
            factor_id: "friend-1".into(),
            kind: FactorKind::Friend,
            admin_hub: None,
            public_data: vec![commitment],
        };
        let phrase = RecoveryPhrase::generate();
        t.phrases = vec![("phrase-1".to_string(), phrase)];
        t.set_policy(
            vec![
                phrase_factor("phrase-1", &t.phrases[0].1),
                friend_factor,
                phrase_factor("phrase-2", &RecoveryPhrase::generate()),
            ],
            2,
        )
        .await;

        let claimant = Claimant::new();
        // The friend is a member here, with no device connected when it starts.
        let state = t.server.state();
        sqlx::query(
            "INSERT INTO users (public_key, first_seen_at, is_member) VALUES ($1, 0, TRUE)",
        )
        .bind(&friend.owner.id)
        .execute(&state.db)
        .await
        .unwrap();
        t.server
            .post(&format!("/identity/{}/control", friend.owner.id))
            .json(&friend.owner.records())
            .await
            .assert_status_ok();
        t.server
            .post(&format!("/identity/{}/designation", friend.owner.id))
            .json(&designation(&friend.owner, &[HUB_URL], 1))
            .await
            .assert_status_ok();
        let (req, _) = t.open(&claimant, "req-1").await;
        let hash = req.request_hash().unwrap();
        t.prove(&req, 0).await;

        // The hub kept it, and sends it on every connection (#758).
        let mut kept = Vec::new();
        for _ in 0..100 {
            kept = wavvon_hub::routes::recovery_guardians::missed_approval_requests(
                &state.db,
                &friend.owner.id,
            )
            .await;
            if !kept.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        let kept = serde_json::to_value(&kept).unwrap();
        assert_eq!(kept.as_array().unwrap().len(), 1);
        assert_eq!(kept[0]["type"], "recovery_approval_requested");
        assert_eq!(kept[0]["request_hash"], hash);
        assert_eq!(kept[0]["salt"], salt);

        // An approval by a friend who is not the committed one is refused.
        let stranger = Friend::new();
        t.server
            .post(&format!(
                "/identity/{}/recovery/requests/req-1/proofs",
                t.owner.id
            ))
            .json(&stranger.approval(&t.owner.id, &hash, "friend-1", &salt))
            .await
            .assert_status(StatusCode::BAD_REQUEST);

        let ok = t
            .server
            .post(&format!(
                "/identity/{}/recovery/requests/req-1/proofs",
                t.owner.id
            ))
            .json(&friend.approval(&t.owner.id, &hash, "friend-1", &salt))
            .await;
        ok.assert_status_ok();

        t.tick_after_wait().await;
        let record = t.recovery_record(&claimant, &t.view("req-1").await);
        t.post_chain(&record).await.assert_status_ok();
    }

    #[tokio::test]
    async fn a_friend_whose_hub_is_down_is_asked_later() {
        let mut t = bare_hub().await;
        let friend = Friend::new();
        let salt = "11".repeat(16);
        let down = "http://127.0.0.1:9";
        t.server
            .put(&format!("/identity/{}/recovery/friends", t.owner.id))
            .authorization_bearer(&t.token)
            .json(&json!({ "friends": [{
                "friend_id": friend.owner.id, "salt": salt, "friend_hubs": [down],
                "acceptance": friend.acceptance(&t.owner.id) }] }))
            .await
            .assert_status_ok();
        t.phrases = vec![("p1".to_string(), RecoveryPhrase::generate())];
        let factor = Factor {
            factor_id: "friend-1".into(),
            kind: FactorKind::Friend,
            admin_hub: None,
            public_data: vec![friend_commitment(&salt, &friend.owner.id).unwrap()],
        };
        t.set_policy(vec![phrase_factor("p1", &t.phrases[0].1), factor], 2)
            .await;
        let (req, _) = t.open(&Claimant::new(), "r").await;
        t.prove(&req, 0).await;

        let mut waiting: Vec<String> = Vec::new();
        for _ in 0..200 {
            waiting = sqlx::query_scalar(
                "SELECT target_url FROM recovery_outbox WHERE kind = 'approval'",
            )
            .fetch_all(&t.server.state().db)
            .await
            .unwrap();
            if !waiting.is_empty() {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        assert_eq!(waiting, [down]);
    }

    #[tokio::test]
    async fn a_recovery_puts_its_friends_back_in_the_table() {
        let mut t = bare_hub().await;
        let friend = Friend::new();
        let salt = "11".repeat(16);
        let url = format!("/identity/{}/recovery/friends", t.owner.id);
        t.server
            .put(&url)
            .authorization_bearer(&t.token)
            .json(
                &json!({ "friends": [{ "friend_id": friend.owner.id, "salt": salt,
                "acceptance": friend.acceptance(&t.owner.id) }] }),
            )
            .await
            .assert_status_ok();
        t.phrases = vec![("p1".to_string(), RecoveryPhrase::generate())];
        let commitment = friend_commitment(&salt, &friend.owner.id).unwrap();
        let factor = Factor {
            factor_id: "friend-1".into(),
            kind: FactorKind::Friend,
            admin_hub: None,
            public_data: vec![commitment.clone()],
        };
        t.set_policy(vec![phrase_factor("p1", &t.phrases[0].1), factor], 2)
            .await;
        t.server
            .put(&url)
            .authorization_bearer(&t.token)
            .json(&json!({ "friends": [] }))
            .await
            .assert_status_ok();
        t.server
            .post(&format!("/identity/{}/control", t.owner.id))
            .json(&t.owner.transfer().records())
            .await
            .assert_status_ok();

        let me = Claimant::new();
        let (req, _) = t.open(&me, "r").await;
        t.prove(&req, 0).await;
        t.server
            .post(&format!(
                "/identity/{}/recovery/requests/r/proofs",
                t.owner.id
            ))
            .json(&friend.approval(&t.owner.id, &req.request_hash().unwrap(), "friend-1", &salt))
            .await
            .assert_status_ok();
        t.tick_after_wait().await;
        let record = t.recovery_record(&me, &t.view("r").await);
        t.post_chain(&record).await.assert_status_ok();
        let table: Vec<String> = sqlx::query_scalar(
            "SELECT commitment FROM recovery_friend_guardians WHERE identity_id = $1",
        )
        .bind(&t.owner.id)
        .fetch_all(&t.server.state().db)
        .await
        .unwrap();
        assert_eq!(table, [commitment]);
    }

    #[tokio::test]
    async fn the_hub_admin_decides_an_admin_guardian_with_the_permission() {
        let mut t = bare_hub().await;
        let admin = Factor {
            factor_id: "admin-1".into(),
            kind: FactorKind::Admin,
            admin_hub: Some(t.hub_key.clone()),
            public_data: vec![],
        };
        t.phrases = vec![("phrase-1".to_string(), RecoveryPhrase::generate())];
        t.set_policy(
            vec![
                phrase_factor("phrase-1", &t.phrases[0].1),
                admin,
                phrase_factor("phrase-2", &RecoveryPhrase::generate()),
            ],
            2,
        )
        .await;
        // Whoever decides here is told when a request names this hub's admin;
        // a member without the permission is not.
        let member = Identity::generate();
        let member_token = common::authenticate(&t.server, &member).await;
        let socket = |key: String| {
            let (tx, rx) = tokio::sync::mpsc::channel(16);
            let state = t.server.state();
            async move {
                state
                    .ws_key_senders
                    .write()
                    .await
                    .entry(key)
                    .or_default()
                    .insert("s".into(), tx);
                rx
            }
        };
        let mut decider = socket(t.owner.id.clone()).await;
        let mut bystander = socket(member.public_key_hex()).await;

        let claimant = Claimant::new();
        let (req, _) = t.open(&claimant, "req-1").await;
        let hash = req.request_hash().unwrap();
        t.prove(&req, 0).await;

        let mut told = false;
        while let Ok(msg) = decider.try_recv() {
            if let WsServerMessage::RecoveryAdminDecisionNeeded {
                request_hash,
                factor_id,
                ..
            } = msg
            {
                assert_eq!(
                    (request_hash.as_str(), factor_id.as_str()),
                    (hash.as_str(), "admin-1")
                );
                told = true;
            }
        }
        assert!(told, "the deciding member was not told");
        while let Ok(msg) = bystander.try_recv() {
            assert!(
                !matches!(msg, WsServerMessage::RecoveryAdminDecisionNeeded { .. }),
                "a member without the permission was told"
            );
        }

        // A member without the permission sees nothing and decides nothing.
        t.server
            .get("/admin/identity-recovery")
            .authorization_bearer(&member_token)
            .await
            .assert_status(StatusCode::FORBIDDEN);
        let decision = format!("/admin/identity-recovery/{hash}/decision");
        t.server
            .post(&decision)
            .authorization_bearer(&member_token)
            .json(&json!({ "factor_id": "admin-1", "decision": "approve" }))
            .await
            .assert_status(StatusCode::FORBIDDEN);

        let queue: Value = t
            .server
            .get("/admin/identity-recovery")
            .authorization_bearer(&t.token)
            .await
            .json();
        assert_eq!(queue[0]["factor_id"], "admin-1");
        assert!(queue[0]["decision"].is_null());

        // A decline proves nothing; an approval does.
        t.server
            .post(&decision)
            .authorization_bearer(&t.token)
            .json(&json!({ "factor_id": "admin-1", "decision": "decline" }))
            .await
            .assert_status_ok();
        assert_eq!(
            t.view("req-1").await["proven_factor_ids"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        t.server
            .post(&decision)
            .authorization_bearer(&t.token)
            .json(&json!({ "factor_id": "phrase-1", "decision": "approve" }))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        let ok = t
            .server
            .post(&decision)
            .authorization_bearer(&t.token)
            .json(&json!({ "factor_id": "admin-1", "decision": "approve" }))
            .await;
        ok.assert_status_ok();
        assert_eq!(
            t.view("req-1").await["proven_factor_ids"]
                .as_array()
                .unwrap()
                .len(),
            2
        );

        t.tick_after_wait().await;
        let record = t.recovery_record(&claimant, &t.view("req-1").await);
        t.post_chain(&record).await.assert_status_ok();
    }

    struct Passkey {
        key: p256::ecdsa::SigningKey,
        credential_id: Vec<u8>,
    }

    impl Passkey {
        fn new() -> Self {
            Self {
                key: p256::ecdsa::SigningKey::from_bytes(&[7u8; 32].into()).unwrap(),
                credential_id: vec![0xAB; 16],
            }
        }

        fn spki_hex(&self) -> String {
            hex::encode(
                self.key
                    .verifying_key()
                    .to_public_key_der()
                    .unwrap()
                    .as_bytes(),
            )
        }

        fn assertion(&self, challenge: &[u8]) -> Value {
            let mut auth = Sha256::digest(RP.as_bytes()).to_vec();
            auth.push(0x01);
            auth.extend_from_slice(&[0, 0, 0, 1]);
            let client = json!({
                "type": "webauthn.get",
                "challenge": URL_SAFE_NO_PAD.encode(challenge),
                "origin": format!("https://{RP}"),
            })
            .to_string();
            let mut signed = auth.clone();
            signed.extend_from_slice(&Sha256::digest(client.as_bytes()));
            let sig: p256::ecdsa::Signature = self.key.sign(&signed);
            json!({
                "credential_id_hex": hex::encode(&self.credential_id),
                "authenticator_data_hex": hex::encode(&auth),
                "client_data_json": client,
                "signature_hex": hex::encode(sig.to_der().as_bytes()),
            })
        }

        fn create_client_data(&self, challenge: &[u8]) -> String {
            json!({
                "type": "webauthn.create",
                "challenge": URL_SAFE_NO_PAD.encode(challenge),
                "origin": format!("https://{RP}"),
            })
            .to_string()
        }
    }

    #[tokio::test]
    async fn a_passkey_is_registered_on_the_page_the_hub_serves_and_proves_a_recovery() {
        let mut t = bare_hub().await;
        let page = t.server.get("/recovery/passkey").await;
        page.assert_status_ok();
        assert!(page.text().contains("/recovery/passkey.js"));
        assert!(page
            .header("content-security-policy")
            .to_str()
            .unwrap()
            .contains("script-src 'self'"));
        let script = t.server.get("/recovery/passkey.js").await;
        script.assert_status_ok();
        assert!(script.text().contains("navigator.credentials.create"));

        let start = t
            .server
            .post(&format!(
                "/identity/{}/recovery/passkeys/registrations",
                t.owner.id
            ))
            .authorization_bearer(&t.token)
            .await;
        start.assert_status_ok();
        let start: Value = start.json();
        let token = start["registration_id"].as_str().unwrap().to_string();
        assert_eq!(start["rp_id"], RP);

        let opts: Value = t
            .server
            .get(&format!("/recovery/passkey/registrations/{token}"))
            .await
            .json();
        let challenge = URL_SAFE_NO_PAD
            .decode(opts["challenge"].as_str().unwrap())
            .unwrap();
        let pk = Passkey::new();
        let finish = |client: String, assertion: Value| {
            json!({
                "credential_id_hex": hex::encode(&pk.credential_id),
                "public_key_spki_hex": pk.spki_hex(),
                "alg": -7,
                "create_client_data_json": client,
                "assertion": assertion,
            })
        };

        // A ceremony for another challenge is refused and keeps the token.
        t.server
            .post(&format!("/recovery/passkey/registrations/{token}"))
            .json(&finish(
                pk.create_client_data(&[1u8; 32]),
                pk.assertion(&challenge),
            ))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        // An assertion by a key that is not the one reported is refused.
        let other = Passkey {
            key: p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).unwrap(),
            credential_id: pk.credential_id.clone(),
        };
        t.server
            .post(&format!("/recovery/passkey/registrations/{token}"))
            .json(&finish(
                pk.create_client_data(&challenge),
                other.assertion(&challenge),
            ))
            .await
            .assert_status(StatusCode::BAD_REQUEST);

        let done = t
            .server
            .post(&format!("/recovery/passkey/registrations/{token}"))
            .json(&finish(
                pk.create_client_data(&challenge),
                pk.assertion(&challenge),
            ))
            .await;
        done.assert_status_ok();
        let datum = done.json::<Value>()["datum"].as_str().unwrap().to_string();
        t.server
            .post(&format!("/recovery/passkey/registrations/{token}"))
            .json(&finish(
                pk.create_client_data(&challenge),
                pk.assertion(&challenge),
            ))
            .await
            .assert_status(StatusCode::NOT_FOUND);
        let listed: Value = t
            .server
            .get(&format!("/identity/{}/recovery/passkeys", t.owner.id))
            .authorization_bearer(&t.token)
            .await
            .json();
        assert_eq!(listed[0]["datum"], datum.as_str());

        // The recover screen finds the identity by the same passkey, with no
        // session: only an assertion that verifies under the registered key
        // names it. A wrong passkey leaves the lookup open for the right one;
        // a result is given once.
        let start: Value = t.server.post("/recovery/passkey/lookups").await.json();
        assert_eq!(start["rp_id"], RP);
        let token = start["lookup_id"].as_str().unwrap().to_string();
        assert!(start["page_url"]
            .as_str()
            .unwrap()
            .ends_with(&format!("/recovery/passkey?lookup={token}")));
        let path = format!("/recovery/passkey/lookups/{token}");
        let opts: Value = t.server.get(&path).await.json();
        assert!(opts["identity_ids"].is_null());
        let challenge = URL_SAFE_NO_PAD
            .decode(opts["challenge"].as_str().unwrap())
            .unwrap();
        let impostor = Passkey {
            key: p256::ecdsa::SigningKey::from_bytes(&[9u8; 32].into()).unwrap(),
            credential_id: pk.credential_id.clone(),
        };
        let wrong: Value = t
            .server
            .post(&path)
            .json(&json!({ "assertion": impostor.assertion(&challenge) }))
            .await
            .json();
        assert_eq!(wrong["identity_ids"], json!([]));
        assert!(t.server.get(&path).await.json::<Value>()["identity_ids"].is_null());
        let body = json!({ "assertion": pk.assertion(&challenge) });
        let found: Value = t.server.post(&path).json(&body).await.json();
        assert_eq!(found["identity_ids"], json!([t.owner.id]));
        t.server
            .post(&path)
            .json(&body)
            .await
            .assert_status(StatusCode::CONFLICT);
        assert_eq!(
            t.server.get(&path).await.json::<Value>()["identity_ids"],
            json!([t.owner.id])
        );

        t.phrases = vec![("phrase-1".to_string(), RecoveryPhrase::generate())];
        let passkey_factor = Factor {
            factor_id: "passkey-1".into(),
            kind: FactorKind::Passkey,
            admin_hub: None,
            public_data: vec![datum],
        };
        t.set_policy(
            vec![
                phrase_factor("phrase-1", &t.phrases[0].1),
                passkey_factor,
                phrase_factor("phrase-2", &RecoveryPhrase::generate()),
            ],
            2,
        )
        .await;

        let claimant = Claimant::new();
        let (req, opened) = t.open(&claimant, "req-1").await;
        t.prove(&req, 0).await;
        let options: Value = t
            .server
            .get(&format!(
                "/identity/{}/recovery/requests/req-1/passkey-options",
                t.owner.id
            ))
            .await
            .json();
        assert_eq!(options["allow_credentials"][0]["factor_id"], "passkey-1");
        let request_challenge =
            hex::decode(opened["webauthn_challenge"].as_str().unwrap()).unwrap();
        assert_eq!(
            URL_SAFE_NO_PAD.encode(&request_challenge),
            options["challenge"].as_str().unwrap()
        );

        let proof = json!({
            "kind": "passkey",
            "factor_id": "passkey-1",
            "hub_pubkey": t.hub_key,
            "assertion": pk.assertion(&request_challenge),
        });
        let url = format!("/identity/{}/recovery/requests/req-1/proofs", t.owner.id);
        let wrong = json!({
            "kind": "passkey", "factor_id": "passkey-1", "hub_pubkey": t.hub_key,
            "assertion": pk.assertion(&[3u8; 32]),
        });
        t.server
            .post(&url)
            .json(&wrong)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
        t.server.post(&url).json(&proof).await.assert_status_ok();

        t.tick_after_wait().await;
        let record = t.recovery_record(&claimant, &t.view("req-1").await);
        t.post_chain(&record).await.assert_status_ok();
    }

    #[tokio::test]
    async fn a_policy_naming_a_passkey_not_registered_here_is_refused() {
        let t = bare_hub().await;
        let pk = Passkey::new();
        let datum = PasskeyCredentialExt::datum(&t.hub_key, &pk);
        let factor = Factor {
            factor_id: "passkey-1".into(),
            kind: FactorKind::Passkey,
            admin_hub: None,
            public_data: vec![datum],
        };
        let p = policy(
            &t.owner,
            &[(HUB_URL, &t.hub_key)],
            vec![factor, phrase_factor("p", &RecoveryPhrase::generate())],
            2,
            1,
        );
        t.server
            .put(&t.put_policy_url())
            .json(&p)
            .await
            .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
    }

    struct PasskeyCredentialExt;
    impl PasskeyCredentialExt {
        fn datum(hub_key: &str, pk: &Passkey) -> String {
            wavvon_identity::PasskeyCredential {
                hub_pubkey: hub_key.to_string(),
                rp_id: RP.to_string(),
                credential_id_hex: hex::encode(&pk.credential_id),
                alg: -7,
                public_key_hex: pk.spki_hex(),
            }
            .to_datum()
        }
    }
}

/// A recovery that starts from what was set before a change.
mod way_back {
    use super::*;
    use wavvon_identity::{verify_control_chain, Identity};

    /// The later branch: other guardians, then the master on another device.
    struct Later {
        owner: Owner,
        policy: RecoveryPolicy,
        phrases: Vec<(String, RecoveryPhrase)>,
    }

    /// The same keys and chain, to grow another branch from.
    fn copy(owner: &Owner) -> Owner {
        Owner {
            id: owner.id.clone(),
            controller: ControllerKey::from_secret_bytes(&owner.controller.secret_bytes()),
            chain: owner.chain.clone(),
            master_device: DeviceSubkey::from_secret_bytes(
                &owner.master_device.secret_bytes(),
                "copy".into(),
            ),
        }
    }

    async fn change_everything(t: &One) -> Later {
        let mut owner = copy(&t.owner);
        let phrases: Vec<(String, RecoveryPhrase)> = (0..2)
            .map(|i| (format!("later-{i}"), RecoveryPhrase::generate()))
            .collect();
        let factors = phrases.iter().map(|(i, p)| phrase_factor(i, p)).collect();
        let policy = policy(
            &owner,
            &[(HUB_URL, &t.hub_key)],
            factors,
            2,
            u32::MAX as u64,
        );
        save_policy(&t.server, &mut owner, &policy, &t.list).await;
        let moved = owner.transfer();
        t.server
            .post(&format!("/identity/{}/control", t.owner.id))
            .json(&moved.records())
            .await
            .assert_status_ok();
        Later {
            owner: moved,
            policy,
            phrases,
        }
    }

    async fn head(t: &One) -> String {
        let held: Vec<ControlRecord> = t
            .server
            .get(&format!("/identity/{}/control", t.owner.id))
            .await
            .json();
        verify_control_chain(&t.owner.id, &held)
            .unwrap()
            .head_hash()
            .unwrap()
    }

    async fn earlier(t: &One) -> Vec<Value> {
        t.server
            .get(&format!("/identity/{}/recovery/earlier", t.owner.id))
            .await
            .json()
    }

    async fn recover(t: &One, name: &str) -> (Claimant, ControlRecord) {
        let me = Claimant::new();
        let (req, _) = t.open(&me, name).await;
        for i in 0..t.phrases.len() {
            t.prove(&req, i).await;
        }
        t.tick_after_wait().await;
        let record = t.recovery_record(&me, &t.view(name).await);
        t.post_chain(&record).await.assert_status_ok();
        (me, record)
    }

    #[tokio::test]
    async fn the_owner_comes_back_after_a_transfer_and_new_guardians() {
        let t = one_hub(3, 2).await;
        let later = change_everything(&t).await;
        let ways = earlier(&t).await;
        assert!(ways
            .iter()
            .any(|w| w["policy"] == serde_json::to_value(&t.policy).unwrap()));

        // The phrase still finds the identity.
        let hits: Vec<Value> = t
            .server
            .get(&format!(
                "/identity/recovery-lookup?phrase_pubkey={}",
                t.phrases[0].1.public_key_hex()
            ))
            .await
            .json();
        assert_eq!(hits[0]["identity_id"], t.owner.id);

        let (_, record) = recover(&t, "back").await;
        assert_eq!(head(&t).await, record.hash().unwrap());

        // The longer branch does not come back, by the route or by a sign-in.
        let answer: Value = t
            .server
            .post(&format!("/identity/{}/control", t.owner.id))
            .json(&later.owner.records())
            .await
            .json();
        assert_eq!(answer["outcome"], "unchanged");
        let refused = common::try_join(&t.server, &later.owner).await;
        assert_eq!(refused.status_code(), StatusCode::UNAUTHORIZED);
        assert_eq!(head(&t).await, record.hash().unwrap());

        // The guardians and the home hub list are the owner's again.
        let held: RecoveryPolicy = t
            .server
            .get(&format!("/identity/{}/recovery-policy", t.owner.id))
            .await
            .json();
        assert_eq!(held, t.policy);
        let list: HomeHubList = t
            .server
            .get(&format!("/identity/{}/designation", t.owner.id))
            .await
            .json();
        assert_eq!(list, t.list);
    }

    /// A finished recovery on the later branch does not close the way back.
    #[tokio::test]
    async fn the_way_back_stays_open_after_a_recovery_on_the_later_branch() {
        let t = one_hub(2, 2).await;
        let mut later = change_everything(&t).await;
        // The transfer dropped the policy: it is carried again.
        let again = policy(
            &later.owner,
            &[(HUB_URL, &t.hub_key)],
            later.policy.factors.clone(),
            2,
            u32::MAX as u64 + 1,
        );
        let list = designation(&later.owner, &[HUB_URL], 7);
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&list)
            .await
            .assert_status_ok();
        save_policy(&t.server, &mut later.owner, &again, &list).await;
        let theirs = One {
            server: t.server,
            owner: later.owner,
            token: String::new(),
            hub_key: t.hub_key,
            list,
            policy: again,
            phrases: later.phrases,
        };
        recover(&theirs, "theirs").await;

        let mine = One {
            server: theirs.server,
            owner: t.owner,
            token: t.token,
            hub_key: theirs.hub_key,
            list: t.list,
            policy: t.policy,
            phrases: t.phrases,
        };
        let (_, record) = recover(&mine, "mine").await;
        assert_eq!(head(&mine).await, record.hash().unwrap());
    }

    /// The lone guardian of the policy from before the change opens the same
    /// door it always did, and the owner can still close it.
    #[tokio::test]
    async fn a_way_back_with_one_guardian_works_and_can_be_cancelled() {
        let t = one_hub(1, 1).await;
        let later = change_everything(&t).await;
        let (req, opened) = t.open(&Claimant::new(), "stolen").await;
        assert_eq!(
            (&opened["earlier"], &opened["cancellable"]),
            (&json!(true), &json!(true))
        );
        assert_eq!(t.prove(&req, 0).await["locked"], false);
        t.server
            .post(&format!("/identity/{}/recovery/cancel", t.owner.id))
            .json(&cancel(&later.owner, &req.request_hash().unwrap()))
            .await
            .assert_status_ok();
        assert_eq!(t.view("stolen").await["state"], "cancelled");

        let (_, record) = recover(&t, "mine").await;
        assert_eq!(head(&t).await, record.hash().unwrap());
    }

    #[tokio::test]
    async fn the_way_back_needs_every_guardian_and_ends_after_thirty_days() {
        let t = one_hub(3, 2).await;
        change_everything(&t).await;
        let me = Claimant::new();
        let (req, opened) = t.open(&me, "req-1").await;
        assert_eq!(
            (&opened["earlier"], &opened["threshold"]),
            (&json!(true), &json!(3))
        );
        assert_eq!(opened["cancellable"], false);
        t.prove(&req, 0).await;
        assert_eq!(t.prove(&req, 1).await["locked"], false);
        t.tick_after_wait().await;
        assert_eq!(t.view("req-1").await["vouch"], Value::Null);

        sqlx::query("UPDATE recovery_way_backs SET until = $1")
            .bind(unix_timestamp() - 1)
            .execute(&t.server.state().db)
            .await
            .unwrap();
        assert!(earlier(&t).await.is_empty());
        let late = Claimant::new().request(&t.owner, &t.policy, &t.list, &t.hub_key, "req-2");
        t.server
            .post(&format!("/identity/{}/recovery/requests", t.owner.id))
            .json(&late)
            .await
            .assert_status(StatusCode::CONFLICT);
        // The one opened in time runs on.
        assert_eq!(t.prove(&req, 2).await["locked"], true);
    }

    /// Only its guardians and the clock decide a request from before the change:
    /// not a cancel, sent before or after it, nor requests under other guardians.
    async fn cancel_status(t: &One, req: &RecoveryRequest) -> StatusCode {
        t.server
            .post(&format!("/identity/{}/recovery/cancel", t.owner.id))
            .json(&cancel(&t.owner, &req.request_hash().unwrap()))
            .await
            .status_code()
    }

    /// A new home hub list alone is a change too, both for a request open when
    /// it arrives and for one opened after it.
    #[tokio::test]
    async fn a_new_home_hub_list_makes_a_request_one_from_before() {
        let t = one_hub(3, 2).await;
        let (before, seen) = t.open(&Claimant::new(), "before").await;
        assert_eq!(seen["earlier"], false);
        let next = designation(&t.owner, &[HUB_URL, "http://other.test"], 2);
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&next)
            .await
            .assert_status_ok();
        let (after, seen) = t.open(&Claimant::new(), "after").await;
        assert_eq!(seen["earlier"], true);
        assert_eq!(seen["threshold"], 3);
        assert_eq!(t.view("before").await["earlier"], true);
        assert_eq!(cancel_status(&t, &before).await, StatusCode::CONFLICT);
        assert_eq!(cancel_status(&t, &after).await, StatusCode::CONFLICT);
        // A second new list does not close it either.
        let third = designation(&t.owner, &[HUB_URL], 3);
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&third)
            .await
            .assert_status_ok();
        for req in [&before, &after] {
            assert_eq!(t.view(&req.request_id).await["state"], "open");
            assert_eq!(cancel_status(&t, req).await, StatusCode::CONFLICT);
        }
    }

    /// The same settings saved again do not make the request a current one.
    #[tokio::test]
    async fn a_request_from_before_stays_one_when_the_settings_come_back() {
        let t = one_hub(3, 2).await;
        wavvon_hub::routes::moderation::exit::end_membership(
            &t.server.state_arc(),
            &t.owner.id,
            wavvon_hub::routes::moderation::exit::Exit::Left,
            None,
        )
        .await
        .unwrap();
        let (req, seen) = t.open(&Claimant::new(), "mine").await;
        assert_eq!(seen["earlier"], true);
        common::join(&t.server, &t.owner).await;
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&t.list)
            .await
            .assert_status_ok();
        t.server
            .put(&format!("/identity/{}/recovery-policy", t.owner.id))
            .json(&t.policy)
            .await
            .assert_status_ok();
        let seen = t.view("mine").await;
        assert_eq!(seen["earlier"], true);
        assert_eq!(seen["threshold"], 3);
        assert_eq!(cancel_status(&t, &req).await, StatusCode::CONFLICT);
    }

    #[tokio::test]
    async fn a_home_hub_list_has_a_limit() {
        let t = one_hub(2, 2).await;
        let hubs: Vec<String> = (0..17).map(|i| format!("http://h{i}.test")).collect();
        let list = designation(
            &t.owner,
            &hubs.iter().map(String::as_str).collect::<Vec<_>>(),
            2,
        );
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&list)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }

    #[tokio::test]
    async fn a_request_from_before_the_change_is_not_cancelled_nor_crowded_out() {
        let t = one_hub(2, 2).await;
        let later = change_everything(&t).await;
        let again = policy(
            &later.owner,
            &[(HUB_URL, &t.hub_key)],
            later.policy.factors.clone(),
            2,
            u32::MAX as u64 + 1,
        );
        let mut owner = later.owner;
        let list = designation(&owner, &[HUB_URL], 7);
        let base = format!("/identity/{}", t.owner.id);
        t.server
            .post(&format!("{base}/designation"))
            .json(&list)
            .await
            .assert_status_ok();
        save_policy(&t.server, &mut owner, &again, &list).await;
        for i in 0..3 {
            let name = format!("other-{i}");
            let req = Claimant::new().request(&owner, &again, &list, &t.hub_key, &name);
            t.server
                .post(&format!("{base}/recovery/requests"))
                .json(&req)
                .await
                .assert_status_ok();
            let (id, phrase) = &later.phrases[0];
            t.server
                .post(&format!("{base}/recovery/requests/{name}/proofs"))
                .json(&phrase.prove(&req.request_hash().unwrap(), id))
                .await
                .assert_status_ok();
        }

        // Nor by others under the same guardians that prove only one.
        for i in 0..3 {
            let (req, _) = t.open(&Claimant::new(), &format!("partial-{i}")).await;
            t.prove(&req, 0).await;
        }

        let me = Claimant::new();
        let early = me.request(&t.owner, &t.policy, &t.list, &t.hub_key, "mine");
        let hash = early.request_hash().unwrap();
        t.server
            .post(&format!("{base}/recovery/cancel"))
            .json(&cancel(&owner, &hash))
            .await
            .assert_status_ok();
        let opened: Value = t
            .server
            .post(&format!("{base}/recovery/requests"))
            .json(&early)
            .await
            .json();
        assert_eq!(opened["state"], "open");
        t.prove(&early, 0).await;

        let (second, _) = t.open(&Claimant::new(), "second").await;
        t.server
            .post(&format!("{base}/recovery/cancel"))
            .json(&cancel(&owner, &second.request_hash().unwrap()))
            .await
            .assert_status(StatusCode::CONFLICT);
        assert_eq!(t.prove(&early, 1).await["locked"], true);
    }

    #[tokio::test]
    async fn after_leaving_a_recovery_moves_the_chain_and_not_the_home_hub() {
        let t = one_hub(2, 2).await;
        wavvon_hub::routes::moderation::exit::end_membership(
            t.server.state(),
            &t.owner.id,
            wavvon_hub::routes::moderation::exit::Exit::Left,
            None,
        )
        .await
        .unwrap();
        let (_, record) = recover(&t, "back").await;
        assert_eq!(head(&t).await, record.hash().unwrap());
        for path in ["designation", "recovery-policy"] {
            t.server
                .get(&format!("/identity/{}/{path}", t.owner.id))
                .await
                .assert_status(StatusCode::NOT_FOUND);
        }
    }

    /// Its evidence is complete, but the record it extends carries another policy.
    #[tokio::test]
    async fn a_recovery_under_a_policy_the_chain_does_not_carry_is_refused() {
        let t = one_hub(3, 2).await;
        let other_hub = Identity::generate();
        let hub = other_hub.public_key_hex();
        let words = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
        let factors = vec![phrase_factor("x", &words[0]), phrase_factor("y", &words[1])];
        let list = designation(&t.owner, &["http://elsewhere.test"], 9);
        let unanchored = policy(&t.owner, &[("http://elsewhere.test", &hub)], factors, 2, 9);
        let me = Claimant::new();
        let request = me.request(&t.owner, &unanchored, &list, &hub, "unanchored");
        let hash = request.request_hash().unwrap();
        let ids = vec!["x".to_string(), "y".to_string()];
        let (opened_at, vouched_at) = (request.opened_at, request.opened_at + DAY);
        let signature = hex::encode(
            other_hub
                .sign(&RecoveryVouch::signing_bytes(
                    &hub, &hash, &ids, opened_at, vouched_at,
                ))
                .to_bytes(),
        );
        let evidence = RecoveryEvidence {
            proofs: vec![words[0].prove(&hash, "x"), words[1].prove(&hash, "y")],
            vouch: RecoveryVouch {
                hub_pubkey: hub,
                request_hash: hash,
                factor_ids: ids,
                opened_at,
                vouched_at,
                signature,
            },
            policy: unanchored,
            request,
        };
        let record = ControlRecord::recovery(
            t.owner.chain.head(),
            &me.controller,
            &me.subkey.public_key_hex(),
            evidence,
            vouched_at + 1,
        )
        .unwrap();
        let resp = t.post_chain(&record).await;
        assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
        assert!(resp.text().contains("does not carry that policy"));
    }

    #[tokio::test]
    async fn the_lock_holds_at_sign_in_against_a_new_list_and_after_leaving() {
        let t = one_hub(2, 2).await;
        let me = Claimant::new();
        let (req, _) = t.open(&me, "req-1").await;
        t.prove(&req, 0).await;
        assert_eq!(t.prove(&req, 1).await["locked"], true);

        let moved = t.owner.transfer();
        let refused = common::try_join(&t.server, &moved).await;
        assert_eq!(refused.status_code(), StatusCode::CONFLICT);
        t.server
            .post(&format!("/identity/{}/designation", t.owner.id))
            .json(&designation(&t.owner, &["http://elsewhere.test"], 5))
            .await
            .assert_status(StatusCode::CONFLICT);
        wavvon_hub::routes::moderation::exit::end_membership(
            t.server.state(),
            &t.owner.id,
            wavvon_hub::routes::moderation::exit::Exit::Left,
            None,
        )
        .await
        .unwrap();
        assert_eq!(t.view("req-1").await["state"], "open");

        t.tick_after_wait().await;
        let record = t.recovery_record(&me, &t.view("req-1").await);
        t.post_chain(&record).await.assert_status_ok();
        assert_eq!(head(&t).await, record.hash().unwrap());
    }

    /// The hub never heard of the recovery and holds a longer branch of transfers:
    /// signing in with the recovered one is enough.
    #[tokio::test]
    async fn signing_in_with_the_recovered_chain_replaces_a_longer_branch() {
        let t = one_hub(2, 2).await;
        let (me, record) = recover(&t, "back").await;
        let mut chain = t.owner.chain.clone();
        chain.push(record.clone()).unwrap();
        let back = Owner {
            id: t.owner.id.clone(),
            controller: me.controller,
            chain,
            master_device: me.subkey,
        };

        let other = common::setup().await;
        let later = copy(&t.owner).transfer().transfer();
        let before = common::join(&other, &later).await;
        common::join(&other, &back).await;
        let held: Vec<ControlRecord> = other
            .get(&format!("/identity/{}/control", t.owner.id))
            .await
            .json();
        assert_eq!(held.last().unwrap().hash().unwrap(), record.hash().unwrap());
        other
            .get("/me")
            .authorization_bearer(&before)
            .await
            .assert_status(StatusCode::UNAUTHORIZED);
    }
}
