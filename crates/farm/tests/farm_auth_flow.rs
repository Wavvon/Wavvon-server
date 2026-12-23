/// Integration tests for the farm auth routes and revoke-check endpoint.
///
/// Each test spins up an isolated PostgreSQL database and hits the API through
/// wavvon-test-server's TestServer — no network, fast and hermetic.
use crate::common;

use std::sync::Arc;

use axum::http::HeaderValue;
use serde_json::{json, Value};
use wavvon_farm::db;
use wavvon_farm::hub_manager::HubManager;
use wavvon_farm::server;
use wavvon_farm::state::FarmState;
use wavvon_farm::token::verify_token;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

// ---------------------------------------------------------------------------
// Test setup helper
// ---------------------------------------------------------------------------

async fn setup() -> (TestServer, Arc<FarmState>, common::TestDbGuard) {
    let (db, guard) = common::create_test_db().await;
    db::migrations::run(&db).await.unwrap();

    let keypair = common::farm_keypair();
    let farm_url = "https://farm.test".to_string();

    // Insert the singleton farms row (main.rs does this on real startup).
    let pubkey_hex = hex::encode(ed25519_dalek::VerifyingKey::from(&keypair).as_bytes());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query("INSERT INTO farms (id, public_key, created_at) VALUES (1, $1, $2)")
        .bind(&pubkey_hex)
        .bind(now)
        .execute(&db)
        .await
        .unwrap();

    let hub_manager = Arc::new(HubManager::new(
        "wavvon-hub".to_string(),
        farm_url.clone(),
        9100,
        10100,
        // Creating a hub provisions it a database on this server.
        common::base_db_url(),
        // Per-hub working directory root: hubs must not share an identity file.
        std::env::temp_dir()
            .join("wavvon-test-hubs")
            .to_string_lossy()
            .to_string(),
    ));
    let state = Arc::new(FarmState::new(db, keypair, farm_url, hub_manager));
    let app = server::create_router(state.clone());
    (TestServer::new(app), state, guard)
}

// ---------------------------------------------------------------------------
// GET /farm/info
// ---------------------------------------------------------------------------

#[tokio::test]
async fn farm_info_returns_correct_shape() {
    let (server, state, _guard) = setup().await;
    let resp = server.get("/farm/info").await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    assert_eq!(body["kind"], "wavvon-farm");
    assert_eq!(body["public_key"], state.public_key_hex());
    assert!(body["auth"]["challenge_url"].is_string());
    assert!(body["auth"]["verify_url"].is_string());
    assert!(body["auth"]["renew_url"].is_string());
}

// ---------------------------------------------------------------------------
// POST /auth/challenge
// ---------------------------------------------------------------------------

#[tokio::test]
async fn challenge_returns_hex_nonce() {
    let (server, _, _guard) = setup().await;
    let identity = Identity::generate();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": identity.public_key_hex() }))
        .await;
    resp.assert_status_ok();
    let body: Value = resp.json();
    let challenge = body["challenge"].as_str().unwrap();
    assert_eq!(
        challenge.len(),
        64,
        "challenge should be 32 bytes hex (64 chars)"
    );
    assert!(hex::decode(challenge).is_ok());
}

#[tokio::test]
async fn challenge_replaces_existing_pending() {
    let (server, _, _guard) = setup().await;
    let pubkey = Identity::generate().public_key_hex();

    let r1 = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    r1.assert_status_ok();
    let c1 = r1.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let r2 = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    r2.assert_status_ok();
    let c2 = r2.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    // Two challenges for the same key — the second one must be different (random).
    // (Extremely unlikely to collide on 32 random bytes.)
    assert_ne!(c1, c2);
}

// ---------------------------------------------------------------------------
// POST /auth/verify
// ---------------------------------------------------------------------------

#[tokio::test]
async fn verify_happy_path_returns_farm_token() {
    let (server, state, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    // 1. Get challenge.
    let cr = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    cr.assert_status_ok();
    let challenge_hex = cr.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Sign the challenge.
    let challenge_bytes = hex::decode(&challenge_hex).unwrap();
    let sig = identity.sign(&common::answer(&challenge_bytes));
    let sig_hex = hex::encode(sig.to_bytes());

    // 3. Verify.
    let vr = server
        .post("/auth/verify")
        .json(&json!({ "public_key": pubkey, "signature": sig_hex }))
        .await;
    vr.assert_status_ok();
    let token_str = vr.json::<Value>()["token"].as_str().unwrap().to_string();

    // Token must be a valid farm token verifiable with the farm's pubkey.
    let farm_pubkey = state.public_key_hex();
    let payload = verify_token(&farm_pubkey, &token_str).unwrap();
    assert_eq!(payload.sub, pubkey);
    assert_eq!(payload.scope, "member");
    assert_eq!(payload.v, 1);
}

#[tokio::test]
async fn verify_rejects_bad_signature() {
    let (server, _, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    let cr = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    cr.assert_status_ok();
    let challenge_hex = cr.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    // Sign with a different identity (wrong key).
    let wrong_identity = Identity::generate();
    let challenge_bytes = hex::decode(&challenge_hex).unwrap();
    let bad_sig = wrong_identity.sign(&common::answer(&challenge_bytes));

    let vr = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pubkey,
            "signature": hex::encode(bad_sig.to_bytes()),
        }))
        .await;
    vr.assert_status_unauthorized();
}

#[tokio::test]
async fn verify_rejects_no_pending_challenge() {
    let (server, _, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    // Skip the challenge step entirely.
    let vr = server
        .post("/auth/verify")
        .json(&json!({ "public_key": pubkey, "signature": "aabbcc" }))
        .await;
    vr.assert_status_unauthorized();
}

#[tokio::test]
async fn verify_two_outstanding_challenges_both_succeed_when_echoed() {
    let (server, _, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    // Request two challenges for the same pubkey without verifying either.
    let cr1 = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    cr1.assert_status_ok();
    let challenge1_hex = cr1.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    let cr2 = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    cr2.assert_status_ok();
    let challenge2_hex = cr2.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();

    assert_ne!(challenge1_hex, challenge2_hex);

    // Verify the FIRST challenge, explicitly echoing it back — must succeed
    // even though it's no longer the newest pending challenge.
    let challenge1_bytes = hex::decode(&challenge1_hex).unwrap();
    let sig1_hex = hex::encode(identity.sign(&common::answer(&challenge1_bytes)).to_bytes());
    let vr1 = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pubkey,
            "signature": sig1_hex,
            "challenge": challenge1_hex,
        }))
        .await;
    vr1.assert_status_ok();
    assert!(!vr1.json::<Value>()["token"].as_str().unwrap().is_empty());

    // Verify the SECOND challenge the same way — must also succeed.
    let challenge2_bytes = hex::decode(&challenge2_hex).unwrap();
    let sig2_hex = hex::encode(identity.sign(&common::answer(&challenge2_bytes)).to_bytes());
    let vr2 = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pubkey,
            "signature": sig2_hex,
            "challenge": challenge2_hex,
        }))
        .await;
    vr2.assert_status_ok();
    assert!(!vr2.json::<Value>()["token"].as_str().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// POST /auth/renew
// ---------------------------------------------------------------------------

#[tokio::test]
async fn renew_returns_new_token_with_different_jti() {
    let (server, state, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    // Authenticate first.
    let cr = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    let challenge_hex = cr.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let challenge_bytes = hex::decode(&challenge_hex).unwrap();
    let sig_hex = hex::encode(identity.sign(&common::answer(&challenge_bytes)).to_bytes());
    let vr = server
        .post("/auth/verify")
        .json(&json!({ "public_key": pubkey, "signature": sig_hex }))
        .await;
    let old_token = vr.json::<Value>()["token"].as_str().unwrap().to_string();

    // Renew.
    let rr = server
        .post("/auth/renew")
        .add_header(
            "Authorization",
            HeaderValue::from_str(&format!("Bearer {old_token}")).unwrap(),
        )
        .await;
    rr.assert_status_ok();
    let new_token = rr.json::<Value>()["token"].as_str().unwrap().to_string();

    let farm_pubkey = state.public_key_hex();
    let old_payload = verify_token(&farm_pubkey, &old_token).unwrap();
    let new_payload = verify_token(&farm_pubkey, &new_token).unwrap();

    assert_ne!(
        old_payload.jti, new_payload.jti,
        "renew must produce a fresh jti"
    );
    assert_eq!(old_payload.sub, new_payload.sub, "sub must be preserved");
}

#[tokio::test]
async fn renew_rejects_missing_auth_header() {
    let (server, _, _guard) = setup().await;
    let resp = server.post("/auth/renew").await;
    resp.assert_status_unauthorized();
}

// ---------------------------------------------------------------------------
// POST /farm/auth/revoke-check
// ---------------------------------------------------------------------------

#[tokio::test]
async fn revoke_check_returns_false_for_active_session() {
    let (server, state, _guard) = setup().await;
    let identity = Identity::generate();
    let pubkey = identity.public_key_hex();

    // Auth to get a token.
    let cr = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    let challenge_hex = cr.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let challenge_bytes = hex::decode(&challenge_hex).unwrap();
    let sig_hex = hex::encode(identity.sign(&common::answer(&challenge_bytes)).to_bytes());
    let vr = server
        .post("/auth/verify")
        .json(&json!({ "public_key": pubkey, "signature": sig_hex }))
        .await;
    let token_str = vr.json::<Value>()["token"].as_str().unwrap().to_string();

    let payload = verify_token(&state.public_key_hex(), &token_str).unwrap();

    let resp = server
        .post("/farm/auth/revoke-check")
        .json(&json!({ "jti": payload.jti }))
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["revoked"], false);
}

#[tokio::test]
async fn revoke_check_returns_true_for_unknown_jti() {
    let (server, _, _guard) = setup().await;
    let resp = server
        .post("/farm/auth/revoke-check")
        .json(&json!({ "jti": "nonexistent_jti_value" }))
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["revoked"], true);
}

// ---------------------------------------------------------------------------
// POST /farm/heartbeat — auth checks
// ---------------------------------------------------------------------------

#[tokio::test]
async fn heartbeat_rejects_unknown_hub_pubkey() {
    let (server, _, _guard) = setup().await;
    // A hub_pubkey not in the hubs table should be rejected.
    let resp = server
        .post("/farm/heartbeat")
        .json(&json!({
            "hub_pubkey": "aabbccdd".repeat(8), // 64-char hex, not in hubs table
            "online_users": 0,
            "storage_bytes": 0,
            "uptime_seconds": 0
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn heartbeat_accepts_known_hub_pubkey() {
    let (server, state, _guard) = setup().await;
    // Insert a hub with a known hub_pubkey.
    let hub_pubkey = "ccddeeffe".repeat(7) + "c"; // 64 chars
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    sqlx::query(
        "INSERT INTO hubs (id, owner_pubkey, name, visibility, created_at, hub_pubkey)
         VALUES ('hbhub', 'aa', 'Heartbeat Hub', 'private', $1, $2)",
    )
    .bind(now)
    .bind(&hub_pubkey)
    .execute(&state.db)
    .await
    .unwrap();

    let resp = server
        .post("/farm/heartbeat")
        .json(&json!({
            "hub_id": "hbhub",
            "hub_credential": state.hub_credential("hbhub"),
            "hub_pubkey": hub_pubkey,
            "online_users": 5,
            "storage_bytes": 1024,
            "uptime_seconds": 3600
        }))
        .await;
    resp.assert_status_ok();
}

#[tokio::test]
async fn heartbeat_rejects_missing_hub_pubkey() {
    let (server, _, _guard) = setup().await;
    // Omit hub_pubkey entirely — should get 400.
    let resp = server
        .post("/farm/heartbeat")
        .json(&json!({ "online_users": 1 }))
        .await;
    resp.assert_status_bad_request();
}

// ---------------------------------------------------------------------------
// CORS
// ---------------------------------------------------------------------------

// A browser talking to a farm-hosted hub talks to the farm too: `/info` says
// `farm_url`, and the client routes `/auth/*` there (health.rs documents it).
// The farm had no CORS layer at all, so the preflight got no
// Access-Control-Allow-Origin and every browser join of a farm-hosted hub
// failed as a CORS error — found by driving the real web client against a
// farm-hosted hub in the topology harness.
#[tokio::test]
async fn auth_preflight_answers_a_browser() {
    let (server, _, _guard) = setup().await;

    let resp = server
        .method(axum::http::Method::OPTIONS, "/auth/challenge")
        .add_header("origin", "http://localhost:1421")
        .add_header("access-control-request-method", "POST")
        .add_header("access-control-request-headers", "content-type")
        .await;

    resp.assert_status_ok();
    let allow = resp.headers().get("access-control-allow-origin");
    assert!(
        allow.is_some(),
        "the preflight must carry Access-Control-Allow-Origin, got {:?}",
        resp.headers()
    );
}

#[tokio::test]
async fn auth_post_carries_exactly_one_allow_origin() {
    let (server, _, _guard) = setup().await;

    let resp = server
        .post("/auth/challenge")
        .add_header("origin", "http://localhost:1421")
        .json(&json!({ "public_key": "aa".repeat(32) }))
        .await;

    // Two of this header is not "more allowed" — a browser rejects a response
    // carrying it twice, which is why the proxy route is outside the layer.
    let count = resp
        .headers()
        .get_all("access-control-allow-origin")
        .iter()
        .count();
    assert_eq!(
        count, 1,
        "expected one Access-Control-Allow-Origin, got {count}"
    );
}

// ---------------------------------------------------------------------------
// Multi-device: subkey certs
// ---------------------------------------------------------------------------

/// An identity as the farm meets it: the id, the controller that signs certs,
/// and the one-record chain every cert is issued under.
struct Owner {
    id: String,
    new: wavvon_identity::NewIdentity,
}

impl Owner {
    fn new() -> Self {
        let new = wavvon_identity::create_identity("first", 1_700_000_000, 0).unwrap();
        Self {
            id: new.identity_id.clone(),
            new,
        }
    }

    fn chain(&self) -> serde_json::Value {
        json!([self.new.genesis])
    }

    fn cert_for(&self, subkey_pubkey: &str) -> wavvon_identity::SubkeyCert {
        wavvon_identity::SubkeyCert::issue(
            &self.new.controller,
            &self.id,
            0,
            subkey_pubkey,
            "Paired laptop",
            1_700_000_000,
            None,
            vec![],
        )
    }

    fn cert(&self, subkey_pubkey: &str) -> serde_json::Value {
        serde_json::to_value(self.cert_for(subkey_pubkey)).unwrap()
    }
}

async fn challenge_and_sign(server: &TestServer, id: &Identity) -> (String, String) {
    let pubkey = id.public_key_hex();
    let cr = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pubkey }))
        .await;
    cr.assert_status_ok();
    let challenge_hex = cr.json::<Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let sig = id.sign(&common::answer(&hex::decode(&challenge_hex).unwrap()));
    (challenge_hex, hex::encode(sig.to_bytes()))
}

// A farm-hosted hub's client sends /auth/* here, so the hub never sees the
// cert — before this, a paired device landed on every farm-hosted hub as a
// brand-new user. Found by driving the real client against a farm-hosted hub.
#[tokio::test]
async fn verify_with_a_subkey_cert_speaks_for_the_master() {
    let (server, state, _guard) = setup().await;
    let master = Owner::new();
    let device = Identity::generate();
    let device_pubkey = device.public_key_hex();

    let (challenge, signature) = challenge_and_sign(&server, &device).await;
    let vr = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": device_pubkey,
            "challenge": challenge,
            "signature": signature,
            "subkey_cert": master.cert(&device_pubkey),
            "control_chain": master.chain(),
        }))
        .await;
    vr.assert_status_ok();

    let token = vr.json::<Value>()["token"].as_str().unwrap().to_string();
    let payload = verify_token(&state.public_key_hex(), &token).unwrap();
    assert_eq!(payload.sub, master.id, "sub must be the master");
    assert_eq!(payload.master.as_deref(), Some(master.id.as_str()));

    // The device's own row records which master it resolved to.
    let stored: Option<String> =
        sqlx::query_scalar("SELECT master_pubkey FROM farm_users WHERE public_key = $1")
            .bind(&device_pubkey)
            .fetch_one(&state.db)
            .await
            .unwrap();
    assert_eq!(stored.as_deref(), Some(master.id.as_str()));
}

/// A recovery of `chain` under a policy its head carries, two phrases and a hub.
fn recovery_on(
    chain: &wavvon_identity::ControlChain,
    policy: wavvon_identity::RecoveryPolicy,
    phrases: &[wavvon_identity::RecoveryPhrase; 2],
    hub: &Identity,
) -> wavvon_identity::ControlRecord {
    use wavvon_identity::{
        ControlRecord, ControllerKey, RecoveryEvidence, RecoveryRequest, RecoveryVouch,
    };
    let controller = ControllerKey::generate();
    let subkey = Identity::generate().public_key_hex();
    let (id, key) = (chain.identity_id().to_string(), hub.public_key_hex());
    let policy_hash = policy.record_hash().unwrap();
    let list = "ab".repeat(32);
    let opened_at = 1_700_001_000;
    let bytes = RecoveryRequest::signing_bytes(
        &id,
        "r",
        &key,
        chain.sequence(),
        &policy_hash,
        &list,
        &controller.public_key_hex(),
        &subkey,
        "new",
        opened_at,
    );
    let request = RecoveryRequest {
        identity_id: id,
        request_id: "r".into(),
        running_hub: key.clone(),
        based_on_seq: chain.sequence(),
        policy_hash,
        home_hubs_hash: list,
        new_controller: controller.public_key_hex(),
        new_subkey: subkey.clone(),
        device_label: "new".into(),
        opened_at,
        signature: controller.sign_hex(&bytes),
    };
    let request_hash = request.request_hash().unwrap();
    let factor_ids = vec!["p0".to_string(), "p1".to_string()];
    let vouched_at = opened_at + 86_400;
    let signature = hex::encode(
        hub.sign(&RecoveryVouch::signing_bytes(
            &key,
            &request_hash,
            &factor_ids,
            opened_at,
            vouched_at,
        ))
        .to_bytes(),
    );
    let proofs = vec![
        phrases[0].prove(&request_hash, "p0"),
        phrases[1].prove(&request_hash, "p1"),
    ];
    let evidence = RecoveryEvidence {
        request,
        policy,
        proofs,
        vouch: RecoveryVouch {
            hub_pubkey: key,
            request_hash,
            factor_ids,
            opened_at,
            vouched_at,
            signature,
        },
    };
    ControlRecord::recovery(chain.head(), &controller, &subkey, evidence, vouched_at + 1).unwrap()
}

/// A recovery and a longer branch of transfers off the same record: the farm
/// ends on the recovery, and the sessions opened before it are over.
#[tokio::test]
async fn a_recovery_replaces_a_transfer_and_ends_its_sessions() {
    use wavvon_identity::{
        ControlChain, ControlRecord, ControllerKey, Factor, FactorKind, PolicyHub, RecoveryPhrase,
        RecoveryPolicy,
    };
    let owner = Owner::new();
    let id = owner.id.clone();
    let device = owner.new.subkey.public_key_hex();
    let hub = Identity::generate();
    let phrases = [RecoveryPhrase::generate(), RecoveryPhrase::generate()];
    let mut policy = RecoveryPolicy {
        identity_id: id.clone(),
        control_seq: 0,
        sequence: 1,
        threshold: 2,
        wait_seconds: 86_400,
        home_hubs: vec![PolicyHub {
            url: "http://hub.test".into(),
            hub_pubkey: hub.public_key_hex(),
        }],
        factors: phrases
            .iter()
            .enumerate()
            .map(|(i, p)| Factor {
                factor_id: format!("p{i}"),
                kind: FactorKind::Phrase,
                admin_hub: None,
                public_data: vec![p.public_key_hex(), p.dh_public_key_hex()],
            })
            .collect(),
        issued_at: 1_700_000_001,
        signature: String::new(),
    };
    policy.signature = owner
        .new
        .controller
        .sign_hex(&RecoveryPolicy::signing_bytes(
            &id,
            0,
            1,
            2,
            86_400,
            &policy.home_hubs,
            &policy.factors,
            policy.issued_at,
        ));
    let transfer = |from: &ControlChain, key: &ControllerKey, carried: Vec<String>| {
        let next = ControllerKey::generate();
        let record = ControlRecord::transfer(
            from.head(),
            key,
            &next.public_key_hex(),
            &device,
            vec![device.clone()],
            carried,
            1_700_000_002,
        )
        .unwrap();
        let mut chain = from.clone();
        chain.push(record).unwrap();
        (chain, next)
    };
    let genesis = ControlChain::from_genesis(owner.new.genesis.clone()).unwrap();
    let (saved, key) = transfer(
        &genesis,
        &owner.new.controller,
        vec![policy.record_hash().unwrap()],
    );
    let (moved, key) = transfer(&saved, &key, vec![]);
    let (moved, _) = transfer(&moved, &key, vec![]);
    let mut back = saved.clone();
    back.push(recovery_on(&saved, policy, &phrases, &hub))
        .unwrap();

    let (_, state, _guard) = setup().await;
    sqlx::query("INSERT INTO farm_users (public_key, master_pubkey, first_seen_at, last_seen_at) VALUES ('old', $1, 0, 0)")
        .bind(&id).execute(&state.db).await.unwrap();
    sqlx::query("INSERT INTO farm_sessions (jti, public_key, issued_at, expires_at) VALUES ('j', 'old', 0, 9999999999)")
        .execute(&state.db).await.unwrap();
    let judge = |chain: &ControlChain| {
        let (db, id, records) = (state.db.clone(), id.clone(), chain.records().to_vec());
        async move {
            wavvon_farm::routes::revoke::judge_chain(&db, &id, Some(&records))
                .await
                .unwrap()
                .head()
                .clone()
        }
    };
    let ended = || async {
        sqlx::query_scalar::<_, Option<i64>>("SELECT revoked_at FROM farm_sessions WHERE jti = 'j'")
            .fetch_one(&state.db)
            .await
            .unwrap()
            .is_some()
    };
    assert_eq!(&judge(&moved).await, moved.head());
    assert!(!ended().await);
    assert_eq!(&judge(&back).await, back.head());
    assert!(ended().await);
    assert_eq!(&judge(&moved).await, back.head());
}

#[tokio::test]
async fn verify_rejects_a_cert_issued_for_another_key() {
    let (server, _, _guard) = setup().await;
    let master = Owner::new();
    let device = Identity::generate();
    let someone_else = Identity::generate();

    let (challenge, signature) = challenge_and_sign(&server, &device).await;
    let vr = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": device.public_key_hex(),
            "challenge": challenge,
            "signature": signature,
            // A perfectly valid cert — for a different subkey.
            "subkey_cert": master.cert(&someone_else.public_key_hex()),
            "control_chain": master.chain(),
        }))
        .await;
    vr.assert_status_unauthorized();
}

#[tokio::test]
async fn verify_rejects_a_cert_nobody_signed() {
    let (server, _, _guard) = setup().await;
    let master = Owner::new();
    let device = Identity::generate();
    let device_pubkey = device.public_key_hex();

    let mut cert = master.cert(&device_pubkey);
    // Same shape, forged signature.
    cert["signature"] = json!("11".repeat(64));

    let (challenge, signature) = challenge_and_sign(&server, &device).await;
    let vr = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": device_pubkey,
            "challenge": challenge,
            "signature": signature,
            "subkey_cert": cert,
            "control_chain": master.chain(),
        }))
        .await;
    vr.assert_status_unauthorized();
}

// The TOTP gate used to compare the key on the request, which for a paired
// device is its own subkey and never the stored admin key — so the second
// factor was skipped in full for exactly the devices the cert then promotes to
// admin. It has to compare the identity the token will speak for.
#[tokio::test]
async fn totp_applies_to_a_paired_device_of_the_admin() {
    let (server, state, _guard) = setup().await;
    let admin = Owner::new();
    let device = Identity::generate();
    let device_pubkey = device.public_key_hex();

    sqlx::query(
        "UPDATE farms SET admin_pubkey = $1, totp_secret = $2, totp_enabled = TRUE WHERE id = 1",
    )
    .bind(&admin.id)
    .bind("JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP")
    .execute(&state.db)
    .await
    .unwrap();

    let (challenge, signature) = challenge_and_sign(&server, &device).await;
    let vr = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": device_pubkey,
            "challenge": challenge,
            "signature": signature,
            "subkey_cert": admin.cert(&device_pubkey),
            "control_chain": admin.chain(),
        }))
        .await;

    vr.assert_status_unauthorized();
    assert_eq!(
        vr.text(),
        "totp_required",
        "a device paired to the admin must still present the second factor"
    );
}

/// A device its master revoked cannot sign in at the farm: a hosted hub
/// forwards the signed revocation, the farm keeps it, refuses the device,
/// and ends the identity's live sessions.
#[tokio::test]
async fn a_forwarded_revocation_refuses_the_device_and_ends_sessions() {
    let (server, _state, _guard) = setup().await;
    let master = Owner::new();
    let device = Identity::generate();
    let device_pubkey = device.public_key_hex();
    let sign_in = || async {
        let (challenge, signature) = challenge_and_sign(&server, &device).await;
        server
            .post("/auth/verify")
            .json(&json!({
                "public_key": device_pubkey,
                "challenge": challenge,
                "signature": signature,
                "subkey_cert": master.cert(&device_pubkey),
            "control_chain": master.chain(),
            }))
            .await
    };
    let token = sign_in().await.json::<Value>()["token"]
        .as_str()
        .unwrap()
        .to_string();
    // A paired device renews as itself: its master has no farm_users row.
    server
        .post("/auth/renew")
        .authorization_bearer(&token)
        .await
        .assert_status_ok();

    let issued = wavvon_identity::RevocationEntry::issue(
        &master.new.controller,
        &master.id,
        0,
        &device_pubkey,
        5,
    );
    let entry = json!({ "entry": issued, "control": master.chain() });
    // A forged one is refused and changes nothing.
    let mut forged = entry.clone();
    forged["entry"]["signature"] = json!("00".repeat(64));
    server
        .post("/farm/revocations")
        .json(&forged)
        .await
        .assert_status_bad_request();
    server
        .post("/farm/revocations")
        .json(&entry)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    sign_in().await.assert_status_unauthorized();
    server
        .post("/auth/renew")
        .authorization_bearer(&token)
        .await
        .assert_status_unauthorized();
}
