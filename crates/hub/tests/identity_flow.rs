use axum::http::StatusCode;
use wavvon_identity::{
    ControlRecord, ControllerCandidate, DeviceSubkey, HomeHubList, Identity, RevocationEntry,
    SignedPrefsBlob, SubkeyCert,
};

use crate::common::{self, Owner, T0};

fn designation(owner: &Owner, hubs: Vec<String>, sequence: u64) -> HomeHubList {
    HomeHubList::issue(
        &owner.controller,
        &owner.id,
        owner.chain.sequence(),
        hubs,
        T0,
        sequence,
    )
}

/// A prefs blob signed by `device` (a linked device, not the controller) with
/// its cert.
fn prefs(
    owner: &Owner,
    device: &Identity,
    cert: &SubkeyCert,
    blob_version: u64,
    ciphertext: &[u8],
) -> SignedPrefsBlob {
    let signer_pubkey = device.public_key_hex();
    let bytes = SignedPrefsBlob::signing_bytes(&owner.id, blob_version, ciphertext, &signer_pubkey);
    SignedPrefsBlob {
        identity_id: owner.id.clone(),
        blob_version,
        ciphertext_hex: hex::encode(ciphertext),
        signer_pubkey,
        signer_cert: cert.clone(),
        signature: hex::encode(device.sign(&bytes).to_bytes()),
    }
}

fn candidate(owner: &Owner, head_hash: &str, device: &Identity) -> ControllerCandidate {
    let candidate_pubkey = wavvon_identity::ControllerKey::generate().public_key_hex();
    let subkey = device.public_key_hex();
    let bytes =
        ControllerCandidate::signing_bytes(&owner.id, head_hash, &candidate_pubkey, &subkey);
    ControllerCandidate {
        identity_id: owner.id.clone(),
        head_hash: head_hash.to_string(),
        candidate_pubkey,
        subkey,
        signature: hex::encode(device.sign(&bytes).to_bytes()),
    }
}

/// An owner whose master device has signed in, so the hub knows the id.
async fn joined(server: &wavvon_test_server::TestServer) -> (Owner, String) {
    let owner = Owner::new();
    let token = common::join(server, &owner).await;
    (owner, token)
}

#[tokio::test]
async fn control_chain_is_stored_at_first_auth_and_served_to_anyone() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    let resp = server.get(&format!("/identity/{}/control", owner.id)).await;
    resp.assert_status_ok();
    let got: Vec<ControlRecord> = resp.json();
    assert_eq!(got, owner.records());
}

#[tokio::test]
async fn control_chain_404s_for_an_unknown_identity() {
    let server = common::setup().await;
    let owner = Owner::new();
    server
        .get(&format!("/identity/{}/control", owner.id))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_transfer_advances_the_chain_and_old_certs_die_unless_carried() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let phone = Identity::generate();
    let phone_cert = owner.cert_for(&phone.public_key_hex(), "phone");

    let moved = owner.transfer();
    let resp = server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&moved.records())
        .await;
    resp.assert_status_ok();
    let answer: serde_json::Value = resp.json();
    assert_eq!(answer["sequence"], 1);
    assert_eq!(answer["outcome"], "advanced");

    // The old master device was carried alive by the transfer; the phone was
    // not, so its era-0 cert is dead at the new head.
    let old_master = common::authenticate_device(
        &server,
        &owner.master_device,
        &owner.master_cert(),
        &moved.records(),
    )
    .await;
    assert!(!old_master.is_empty());
    let dead = server
        .post("/auth/challenge")
        .json(&serde_json::json!({ "public_key": phone.public_key_hex() }))
        .await;
    let challenge = dead.json::<serde_json::Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let sig = phone.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge).unwrap()).unwrap(),
    );
    server
        .post("/auth/verify")
        .json(&serde_json::json!({
            "public_key": phone.public_key_hex(),
            "challenge": challenge,
            "signature": hex::encode(sig.to_bytes()),
            "subkey_cert": phone_cert,
            "control_chain": moved.records(),
        }))
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_stale_chain_cannot_revive_a_cert_a_newer_head_killed() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let phone = Identity::generate();
    let phone_cert = owner.cert_for(&phone.public_key_hex(), "phone");
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&owner.transfer().records())
        .await
        .assert_status_ok();

    // The phone presents the old, shorter chain: the hub judges by the head it
    // already holds.
    let challenge = server
        .post("/auth/challenge")
        .json(&serde_json::json!({ "public_key": phone.public_key_hex() }))
        .await
        .json::<serde_json::Value>()["challenge"]
        .as_str()
        .unwrap()
        .to_string();
    let sig = phone.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge).unwrap()).unwrap(),
    );
    server
        .post("/auth/verify")
        .json(&serde_json::json!({
            "public_key": phone.public_key_hex(),
            "challenge": challenge,
            "signature": hex::encode(sig.to_bytes()),
            "subkey_cert": phone_cert,
            "control_chain": owner.records(),
        }))
        .await
        .assert_status(StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_chain_for_an_identity_the_hub_never_met_is_refused() {
    let server = common::setup().await;
    let stranger = Owner::new();
    server
        .post(&format!("/identity/{}/control", stranger.id))
        .json(&stranger.records())
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_forged_or_mismatched_chain_is_refused() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    // A transfer signed by somebody who is not the controller.
    let impostor = Owner::new();
    let mut moved = owner.transfer().records();
    moved[1].signature = impostor.sign_hex(&moved[1].to_signing_bytes());
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&moved)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // A chain of another identity under this id.
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&impostor.records())
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // The hub still holds the original.
    let got: Vec<ControlRecord> = server
        .get(&format!("/identity/{}/control", owner.id))
        .await
        .json();
    assert_eq!(got.len(), 1);
}

#[tokio::test]
async fn a_suffix_extends_the_stored_chain() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let moved = owner.transfer();
    let suffix = vec![moved.records()[1].clone()];
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&suffix)
        .await
        .assert_status_ok();
    let got: Vec<ControlRecord> = server
        .get(&format!("/identity/{}/control", owner.id))
        .await
        .json();
    assert_eq!(got, moved.records());
}

#[tokio::test]
async fn controller_candidates_wait_for_the_master() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let phone = Identity::generate();
    let phone_cert = owner.cert_for(&phone.public_key_hex(), "phone");
    common::authenticate_device(&server, &phone, &phone_cert, &owner.records()).await;

    let head_hash = owner.chain.head_hash().unwrap();
    let candidate = candidate(&owner, &head_hash, &phone);
    server
        .post(&format!("/identity/{}/controller-candidates", owner.id))
        .json(&candidate)
        .await
        .assert_status_ok();
    let waiting: Vec<ControllerCandidate> = server
        .get(&format!("/identity/{}/controller-candidates", owner.id))
        .await
        .json();
    assert_eq!(waiting, vec![candidate]);
}

#[tokio::test]
async fn a_candidate_from_an_unlinked_device_or_a_stale_head_is_refused() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let head_hash = owner.chain.head_hash().unwrap();

    // A device this hub holds no cert for.
    let stranger = Identity::generate();
    let unlinked = candidate(&owner, &head_hash, &stranger);
    server
        .post(&format!("/identity/{}/controller-candidates", owner.id))
        .json(&unlinked)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // A head that is not the current one.
    let stale = candidate(&owner, &"00".repeat(32), &stranger);
    server
        .post(&format!("/identity/{}/controller-candidates", owner.id))
        .json(&stale)
        .await
        .assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn designation_roundtrip() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    let d = designation(
        &owner,
        vec!["https://a.example".into(), "https://b.example".into()],
        1,
    );
    server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&d)
        .await
        .assert_status_ok();

    let resp = server
        .get(&format!("/identity/{}/designation", owner.id))
        .await;
    resp.assert_status_ok();
    let got: HomeHubList = resp.json();
    assert_eq!(got.hubs, d.hubs);
    assert_eq!(got.sequence, 1);
    assert!(owner.chain.verify_home_hub_list(&got).is_ok());
}

#[tokio::test]
async fn designation_rejects_stale_sequence() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&designation(&owner, vec!["https://a.example".into()], 5))
        .await
        .assert_status_ok();
    let resp = server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&designation(&owner, vec!["https://b.example".into()], 5))
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn designation_rejects_url_body_mismatch() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let other = Owner::new();

    let d = designation(&owner, vec!["https://a.example".into()], 1);
    let resp = server
        .post(&format!("/identity/{}/designation", other.id))
        .json(&d)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn designation_rejects_bad_signature_and_a_non_controller_signer() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    let mut d = designation(&owner, vec!["https://a.example".into()], 1);
    d.hubs.push("https://attacker.example".into());
    let resp = server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&d)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);

    // A linked device is not the controller: it cannot name home hubs.
    let impostor = Owner::new();
    let by_impostor = HomeHubList::issue(
        &impostor.controller,
        &owner.id,
        0,
        vec!["https://a.example".into()],
        T0,
        1,
    );
    let resp = server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&by_impostor)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

/// Nothing is automatic: a fresh identity has no home hub until its controller
/// signs a list.
#[tokio::test]
async fn no_home_hub_is_designated_by_the_hub_itself() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let resp = server
        .get(&format!("/identity/{}/designation", owner.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
    let n: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM home_hub_designations")
        .fetch_one(&server.state().db)
        .await
        .unwrap();
    assert_eq!(n, 0);
}

/// The write stays unauthenticated — the desktop publishes to every hub in the
/// list and holds a session with at most one of them — so what bounds it is
/// that the hub has met the identity.
#[tokio::test]
async fn designation_refuses_an_identity_the_hub_has_never_met() {
    let server = common::setup().await;
    let owner = Owner::new();

    let d = designation(&owner, vec!["https://a.example".into()], 1);
    let resp = server
        .post(&format!("/identity/{}/designation", owner.id))
        .json(&d)
        .await;
    // Not even a chain here: nothing to judge the list against.
    assert!(
        resp.status_code() == StatusCode::FORBIDDEN || resp.status_code() == StatusCode::CONFLICT
    );

    let resp = server
        .get(&format!("/identity/{}/designation", owner.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn device_cert_refuses_an_unauthenticated_caller() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let phone = Identity::generate();
    let cert = owner.cert_for(&phone.public_key_hex(), "phone");
    let resp = server
        .post(&format!("/identity/{}/devices", owner.id))
        .json(&cert)
        .await;
    assert_eq!(resp.status_code(), StatusCode::UNAUTHORIZED);
}

/// A cert is the controller's signature; a throwaway identity cannot name
/// somebody else's key as its device in a way this identity's chain accepts.
#[tokio::test]
async fn device_cert_refuses_a_cert_the_controller_did_not_sign() {
    let server = common::setup().await;
    let (owner, token) = joined(&server).await;
    let impostor = Owner::new();
    let cert = SubkeyCert::issue(
        &impostor.controller,
        &owner.id,
        0,
        &Identity::generate().public_key_hex(),
        "forged",
        T0,
        None,
        vec![],
    );
    let resp = server
        .post(&format!("/identity/{}/devices", owner.id))
        .authorization_bearer(&token)
        .json(&cert)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);

    let resp = server.get(&format!("/identity/{}/devices", owner.id)).await;
    resp.assert_status_ok();
    let certs: Vec<SubkeyCert> = resp.json();
    assert_eq!(certs.len(), 1, "only the master device's own cert");
}

#[tokio::test]
async fn device_cert_refuses_another_identitys_session() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let (_, other_token) = joined(&server).await;
    let phone = Identity::generate();
    let cert = owner.cert_for(&phone.public_key_hex(), "phone");
    let resp = server
        .post(&format!("/identity/{}/devices", owner.id))
        .authorization_bearer(&other_token)
        .json(&cert)
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);
}

/// A device belongs to one identity: a key already linked to one cannot be
/// registered under a second, where the device list would name it twice.
#[tokio::test]
async fn device_cert_refuses_a_key_already_claimed_by_another_identity() {
    let server = common::setup().await;
    let (first, _) = joined(&server).await;
    let (second, second_token) = joined(&server).await;

    let resp = server
        .post(&format!("/identity/{}/devices", second.id))
        .authorization_bearer(&second_token)
        .json(&second.cert_for(&first.master_device.public_key_hex(), "stolen"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn devices_post_and_list() {
    let server = common::setup().await;
    let (owner, token) = joined(&server).await;
    let phone = DeviceSubkey::generate("phone".into());
    let cert = owner.cert_for(&phone.public_key_hex(), "phone");

    server
        .post(&format!("/identity/{}/devices", owner.id))
        .authorization_bearer(&token)
        .json(&cert)
        .await
        .assert_status_ok();

    let resp = server.get(&format!("/identity/{}/devices", owner.id)).await;
    resp.assert_status_ok();
    let certs: Vec<SubkeyCert> = resp.json();
    assert_eq!(certs.len(), 2);
    assert!(certs.iter().all(|c| owner.chain.verify_cert(c).is_ok()));
    assert!(certs.iter().any(|c| c.device_label == "phone"));
}

#[tokio::test]
async fn revocation_post_and_list() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;

    let compromised = DeviceSubkey::generate("phone".into()).public_key_hex();
    let entry = RevocationEntry::issue(
        &owner.controller,
        &owner.id,
        owner.chain.sequence(),
        &compromised,
        42,
    );

    server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&entry)
        .await
        .assert_status_ok();
    // Idempotent re-post is OK.
    server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&entry)
        .await
        .assert_status_ok();

    let resp = server
        .get(&format!("/identity/{}/revocations", owner.id))
        .await;
    resp.assert_status_ok();
    let entries: Vec<RevocationEntry> = resp.json();
    assert_eq!(entries, vec![entry]);
}

#[tokio::test]
async fn revocation_refuses_a_subkey_that_is_not_a_key() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    for subkey in ["zz", &"AB".repeat(32), &"ab".repeat(33)] {
        let entry = RevocationEntry::issue(
            &owner.controller,
            &owner.id,
            owner.chain.sequence(),
            subkey,
            42,
        );
        server
            .post(&format!("/identity/{}/revocations", owner.id))
            .json(&entry)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    let entries: Vec<RevocationEntry> = server
        .get(&format!("/identity/{}/revocations", owner.id))
        .await
        .json();
    assert!(entries.is_empty());
}

#[tokio::test]
async fn revocation_refuses_a_non_controller_and_an_older_era() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let target = DeviceSubkey::generate("phone".into()).public_key_hex();

    let impostor = Owner::new();
    let forged = RevocationEntry::issue(&impostor.controller, &owner.id, 0, &target, 1);
    server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&forged)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    // After a transfer an era-0 revocation is from an older era.
    let moved = owner.transfer();
    server
        .post(&format!("/identity/{}/control", owner.id))
        .json(&moved.records())
        .await
        .assert_status_ok();
    let old = RevocationEntry::issue(&owner.controller, &owner.id, 0, &target, 2);
    server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&old)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn prefs_blob_roundtrip_with_version_check_signed_by_a_linked_device() {
    let server = common::setup().await;
    let (owner, token) = joined(&server).await;
    let phone = Identity::generate();
    let cert = owner.cert_for(&phone.public_key_hex(), "phone");
    server
        .post(&format!("/identity/{}/devices", owner.id))
        .authorization_bearer(&token)
        .json(&cert)
        .await
        .assert_status_ok();

    let v1 = prefs(&owner, &phone, &cert, 1, b"first version");
    server
        .put(&format!("/identity/{}/prefs", owner.id))
        .json(&v1)
        .await
        .assert_status_ok();

    let resp = server.get(&format!("/identity/{}/prefs", owner.id)).await;
    resp.assert_status_ok();
    let got: SignedPrefsBlob = resp.json();
    assert_eq!(got.blob_version, 1);
    assert!(got.verify_signature().is_ok());

    let stale = prefs(&owner, &phone, &cert, 1, b"replay attempt");
    let resp = server
        .put(&format!("/identity/{}/prefs", owner.id))
        .json(&stale)
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);

    let v2 = prefs(&owner, &phone, &cert, 2, b"second version");
    server
        .put(&format!("/identity/{}/prefs", owner.id))
        .json(&v2)
        .await
        .assert_status_ok();
    let got: SignedPrefsBlob = server
        .get(&format!("/identity/{}/prefs", owner.id))
        .await
        .json();
    assert_eq!(got.blob_version, 2);
}

#[tokio::test]
async fn prefs_refuse_a_device_the_head_does_not_carry() {
    let server = common::setup().await;
    let (owner, _) = joined(&server).await;
    let impostor = Owner::new();
    let stranger = Identity::generate();
    let cert = impostor.cert_for(&stranger.public_key_hex(), "x");
    // A cert issued by a key that is not this identity's controller.
    let forged = SubkeyCert {
        identity_id: owner.id.clone(),
        ..cert
    };
    server
        .put(&format!("/identity/{}/prefs", owner.id))
        .json(&prefs(&owner, &stranger, &forged, 1, b"nope"))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn empty_resources_return_404_or_empty() {
    let server = common::setup().await;
    let owner = Owner::new();

    let resp = server
        .get(&format!("/identity/{}/designation", owner.id))
        .await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);

    let resp = server.get(&format!("/identity/{}/prefs", owner.id)).await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);

    let resp = server.get(&format!("/identity/{}/devices", owner.id)).await;
    resp.assert_status_ok();
    let v: Vec<SubkeyCert> = resp.json();
    assert!(v.is_empty());

    let resp = server
        .get(&format!("/identity/{}/revocations", owner.id))
        .await;
    resp.assert_status_ok();
    let v: Vec<RevocationEntry> = resp.json();
    assert!(v.is_empty());
}

#[tokio::test]
async fn revocation_and_prefs_refuse_an_identity_the_hub_has_never_met() {
    let server = common::setup().await;
    let owner = Owner::new();
    let phone = Identity::generate();
    let cert = owner.cert_for(&phone.public_key_hex(), "phone");

    let entry = RevocationEntry::issue(&owner.controller, &owner.id, 0, &"aa".repeat(32), 42);
    let resp = server
        .post(&format!("/identity/{}/revocations", owner.id))
        .json(&entry)
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    let resp = server
        .put(&format!("/identity/{}/prefs", owner.id))
        .json(&prefs(
            &owner,
            &phone,
            &cert,
            1,
            b"a blob nobody here asked for",
        ))
        .await;
    assert_eq!(resp.status_code(), StatusCode::FORBIDDEN);

    let resp = server.get(&format!("/identity/{}/prefs", owner.id)).await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn the_hub_advertises_identity_control() {
    let server = common::setup().await;
    let info: serde_json::Value = server.get("/info").await.json();
    assert!(info["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "identity.control"));
}
