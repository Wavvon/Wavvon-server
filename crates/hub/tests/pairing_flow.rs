use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::StatusCode;
use wavvon_identity::{
    DeviceSubkey, PairingClaim, PairingComplete, PairingOffer, PairingStatus, SubkeyCert,
};

use crate::common;

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

fn random_token() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn make_offer(owner: &common::Owner, token: &str, lifetime_secs: u64) -> PairingOffer {
    let home_hubs = vec!["https://a.example".to_string()];
    let issued_at = now();
    let expires_at = issued_at + lifetime_secs;
    let control_seq = owner.chain.sequence();
    let head_hash = owner.chain.head_hash().unwrap();
    let bytes = PairingOffer::signing_bytes(
        &owner.id,
        control_seq,
        &head_hash,
        &home_hubs,
        token,
        issued_at,
        expires_at,
    );
    PairingOffer {
        identity_id: owner.id.clone(),
        control_seq,
        head_hash,
        home_hubs,
        pairing_token: token.to_string(),
        issued_at,
        expires_at,
        signature: owner.sign_hex(&bytes),
    }
}

fn make_claim(subkey: &DeviceSubkey, token: &str, label: &str) -> PairingClaim {
    let bytes = PairingClaim::signing_bytes(token, &subkey.public_key_hex(), label);
    let proof = hex::encode(subkey.sign(&bytes).to_bytes());
    PairingClaim {
        pairing_token: token.to_string(),
        subkey_pubkey: subkey.public_key_hex(),
        device_label: label.to_string(),
        proof,
    }
}

fn make_cert(owner: &common::Owner, subkey_pubkey: &str, label: &str) -> SubkeyCert {
    owner.cert_for(subkey_pubkey, label)
}

/// An owner the hub has met: pairing offers are judged against its chain.
async fn joined(server: &wavvon_test_server::TestServer) -> common::Owner {
    let owner = common::Owner::new();
    common::join(server, &owner).await;
    owner
}

#[tokio::test]
async fn full_pairing_handshake() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();

    let offer = make_offer(&master, &token, 60);
    server
        .post("/identity/pairing/offer")
        .json(&offer)
        .await
        .assert_status_ok();

    // Status: pending
    let resp = server
        .get(&format!("/identity/pairing/status/{token}"))
        .await;
    resp.assert_status_ok();
    let status: PairingStatus = resp.json();
    assert!(matches!(status, PairingStatus::Pending));

    // New device claims
    let phone = DeviceSubkey::generate("phone".into());
    let claim = make_claim(&phone, &token, "phone");
    server
        .post("/identity/pairing/claim")
        .json(&claim)
        .await
        .assert_status_ok();

    // Status: claimed
    let resp = server
        .get(&format!("/identity/pairing/status/{token}"))
        .await;
    let status: PairingStatus = resp.json();
    match status {
        PairingStatus::Claimed {
            subkey_pubkey,
            device_label,
        } => {
            assert_eq!(subkey_pubkey, phone.public_key_hex());
            assert_eq!(device_label, "phone");
        }
        other => panic!("expected Claimed, got {other:?}"),
    }

    // Existing device completes, including the history key wrapped for the
    // new device and the hash of the history bundle it uploaded.
    let cert = make_cert(&master, &phone.public_key_hex(), "phone");
    let complete = PairingComplete {
        pairing_token: token.clone(),
        cert: cert.clone(),
        wrapped_blob_key_hex: "deadbeef".to_string(),
        wrapped_history_key_hex: Some("cafef00d".to_string()),
        history_sha256: Some("0badf00d".to_string()),
    };
    server
        .post("/identity/pairing/complete")
        .json(&complete)
        .await
        .assert_status_ok();

    // Status: complete, with cert + wrapped key + history key and hash
    let resp = server
        .get(&format!("/identity/pairing/status/{token}"))
        .await;
    let status: PairingStatus = resp.json();
    match status {
        PairingStatus::Complete {
            cert: returned_cert,
            wrapped_blob_key_hex,
            wrapped_history_key_hex,
            history_sha256,
        } => {
            assert_eq!(returned_cert.subkey_pubkey, phone.public_key_hex());
            assert!(master.chain.verify_cert(&returned_cert).is_ok());
            assert_eq!(wrapped_blob_key_hex, "deadbeef");
            assert_eq!(wrapped_history_key_hex.as_deref(), Some("cafef00d"));
            assert_eq!(history_sha256.as_deref(), Some("0badf00d"));
        }
        other => panic!("expected Complete, got {other:?}"),
    }

    // Cert is also in the device registry now
    let resp = server
        .get(&format!("/identity/{}/devices", master.id))
        .await;
    resp.assert_status_ok();
    let certs: Vec<SubkeyCert> = resp.json();
    assert_eq!(certs.len(), 2, "the master device and the new one");
    assert!(certs
        .iter()
        .any(|c| c.subkey_pubkey == phone.public_key_hex()));
}

#[tokio::test]
async fn an_unclaimed_offer_expires_when_the_control_chain_moves() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let (open, claimed) = (random_token(), random_token());
    for token in [&open, &claimed] {
        server
            .post("/identity/pairing/offer")
            .json(&make_offer(&master, token, 60))
            .await
            .assert_status_ok();
    }
    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &claimed, "phone"))
        .await
        .assert_status_ok();
    server
        .post(&format!("/identity/{}/control", master.id))
        .json(&master.transfer().records())
        .await
        .assert_status_ok();

    let status = |token: String| server.get(&format!("/identity/pairing/status/{token}"));
    let s: PairingStatus = status(open).await.json();
    assert!(matches!(s, PairingStatus::Expired), "{s:?}");
    let s: PairingStatus = status(claimed).await.json();
    assert!(matches!(s, PairingStatus::Claimed { .. }), "{s:?}");
}

#[tokio::test]
async fn offer_rejects_bad_signature() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();

    let mut offer = make_offer(&master, &token, 60);
    offer.home_hubs.push("https://attacker.example".to_string()); // tamper post-sign

    let resp = server.post("/identity/pairing/offer").json(&offer).await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn offer_rejects_lifetime_over_5_minutes() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();

    let offer = make_offer(&master, &token, 600); // 10 minutes
    let resp = server.post("/identity/pairing/offer").json(&offer).await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn claim_rejects_unknown_token() {
    let server = common::setup().await;
    let phone = DeviceSubkey::generate("phone".into());
    let claim = make_claim(&phone, &random_token(), "phone");
    let resp = server.post("/identity/pairing/claim").json(&claim).await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn claim_rejects_bad_proof() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    let mut claim = make_claim(&phone, &token, "phone");
    claim.device_label = "tampered".to_string(); // proof was over original label

    let resp = server.post("/identity/pairing/claim").json(&claim).await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn a_refused_device_is_told_and_cannot_be_completed() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();
    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &token, "phone"))
        .await
        .assert_status_ok();

    let refuse = serde_json::json!({ "pairing_token": token });
    server
        .post("/identity/pairing/refuse")
        .json(&refuse)
        .await
        .assert_status_ok();
    let status: PairingStatus = server
        .get(&format!("/identity/pairing/status/{token}"))
        .await
        .json();
    assert!(matches!(status, PairingStatus::Refused));

    let complete = PairingComplete {
        pairing_token: token.clone(),
        cert: make_cert(&master, &phone.public_key_hex(), "phone"),
        wrapped_blob_key_hex: String::new(),
        wrapped_history_key_hex: None,
        history_sha256: None,
    };
    let resp = server
        .post("/identity/pairing/complete")
        .json(&complete)
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);

    let unknown = serde_json::json!({ "pairing_token": random_token() });
    let resp = server.post("/identity/pairing/refuse").json(&unknown).await;
    assert_eq!(resp.status_code(), StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn double_claim_is_rejected() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &token, "phone"))
        .await
        .assert_status_ok();

    let other = DeviceSubkey::generate("evil".into());
    let resp = server
        .post("/identity/pairing/claim")
        .json(&make_claim(&other, &token, "evil"))
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn complete_before_claim_is_rejected() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    let cert = make_cert(&master, &phone.public_key_hex(), "phone");
    let complete = PairingComplete {
        pairing_token: token,
        cert,
        wrapped_blob_key_hex: "deadbeef".into(),
        wrapped_history_key_hex: None,
        history_sha256: None,
    };

    let resp = server
        .post("/identity/pairing/complete")
        .json(&complete)
        .await;
    assert_eq!(resp.status_code(), StatusCode::CONFLICT);
}

#[tokio::test]
async fn complete_rejects_subkey_mismatch() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &token, "phone"))
        .await
        .assert_status_ok();

    // Cert for a *different* subkey than the one that claimed
    let imposter = DeviceSubkey::generate("imposter".into());
    let cert = make_cert(&master, &imposter.public_key_hex(), "phone");
    let complete = PairingComplete {
        pairing_token: token,
        cert,
        wrapped_blob_key_hex: "deadbeef".into(),
        wrapped_history_key_hex: None,
        history_sha256: None,
    };

    let resp = server
        .post("/identity/pairing/complete")
        .json(&complete)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn complete_rejects_master_mismatch() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let other_master = joined(&server).await;
    let token = random_token();

    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();

    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &token, "phone"))
        .await
        .assert_status_ok();

    // Cert signed by a different master
    let cert = make_cert(&other_master, &phone.public_key_hex(), "phone");
    let complete = PairingComplete {
        pairing_token: token,
        cert,
        wrapped_blob_key_hex: "deadbeef".into(),
        wrapped_history_key_hex: None,
        history_sha256: None,
    };

    let resp = server
        .post("/identity/pairing/complete")
        .json(&complete)
        .await;
    assert_eq!(resp.status_code(), StatusCode::BAD_REQUEST);
}

/// History at pairing: the confirming device uploads an opaque bundle after the
/// claim, the new device downloads it once, and it is gone afterwards.
#[tokio::test]
async fn a_history_bundle_is_uploaded_after_the_claim_and_read_once() {
    let server = common::setup().await;
    let master = joined(&server).await;
    let token = random_token();
    server
        .post("/identity/pairing/offer")
        .json(&make_offer(&master, &token, 60))
        .await
        .assert_status_ok();
    let url = format!("/identity/pairing/history/{token}");

    // Not before the new device has claimed.
    server
        .post(&url)
        .bytes("sealed".into())
        .await
        .assert_status(StatusCode::CONFLICT);

    let phone = DeviceSubkey::generate("phone".into());
    server
        .post("/identity/pairing/claim")
        .json(&make_claim(&phone, &token, "phone"))
        .await
        .assert_status_ok();

    server
        .post(&url)
        .bytes("sealed".into())
        .await
        .assert_status_ok();
    server
        .post(&url)
        .bytes("again".into())
        .await
        .assert_status(StatusCode::CONFLICT);
    server
        .post(&url)
        .bytes("".into())
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let got = server.get(&url).await;
    got.assert_status_ok();
    assert_eq!(got.as_bytes().as_ref(), b"sealed");
    server.get(&url).await.assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_history_bundle_for_an_unknown_offer_is_refused() {
    let server = common::setup().await;
    server
        .post(&format!("/identity/pairing/history/{}", random_token()))
        .bytes("sealed".into())
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .get(&format!("/identity/pairing/history/{}", random_token()))
        .await
        .assert_status(StatusCode::NOT_FOUND);
}
