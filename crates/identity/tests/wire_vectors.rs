//! Wire-format test vectors for every envelope type.
//!
//! The vectors are data, not code: `wire-vectors.json` (next to Cargo.toml) is
//! the single authority, published as a release asset so SDKs in other
//! languages assert the same file. This test computes every output from the
//! JSON inputs with the crate's own functions and compares against the JSON's
//! expected outputs; no expected hex lives in this file.
//!
//! To add or change a vector, edit the JSON. A failing assertion prints the
//! computed hex, so a deliberate wire change is: bump the version tag in the
//! crate, paste the new output into the JSON, and mirror the vector in the TS
//! and desktop crates. See docs/docs/wire-format.md for the field layouts.
use ed25519_dalek::{Signer, SigningKey, Verifier};
use serde_json::Value;
use std::sync::OnceLock;
use wavvon_identity::{
    auth_challenge_signing_bytes, bound_auth_challenge_signing_bytes, dm_envelope_signing_bytes,
    dm_v3_signing_bytes, dr_envelope_signing_bytes, federated_plaintext_dm_signing_bytes,
    federated_plaintext_dm_v2_signing_bytes, history_sha256_hex, hub_rotation_signing_bytes,
    outgoing_webhook_signing_key, recovery_attestation_signing_bytes,
    recovery_request_signing_bytes, unwrap_blob_key, voice_grant_signing_bytes, voice_key_unwrap,
    voice_key_wrap_with_nonce, voice_packet_open, voice_packet_seal,
    webhook_delivery_signing_bytes, webhook_hmac_sha256, wrap_blob_key_with, DeviceIdlePolicy,
    DeviceKeyRecord, DeviceKeyRetirement, DhKeyRecord, DmSlot, HomeHubList, MasterIdentity,
    PairingClaim, PairingComplete, PairingOffer, PairingStatus, PublicHubEntry, PublicHubProfile,
    RevocationEntry, SignedPrefsBlob, SubkeyCert,
};

fn doc() -> &'static Value {
    static DOC: OnceLock<Value> = OnceLock::new();
    DOC.get_or_init(|| {
        let v: Value = serde_json::from_str(include_str!("../wire-vectors.json")).unwrap();
        assert_eq!(v["format"], 1, "unknown wire-vectors.json format");
        v
    })
}

/// A string leaf, with `@name` replaced by the named fixture.
fn r(v: &Value) -> String {
    let s = v.as_str().unwrap_or_else(|| panic!("not a string: {v}"));
    match s.strip_prefix('@') {
        Some(name) => r(&doc()["fixtures"][name]),
        None => s.to_string(),
    }
}

fn vec_(name: &str) -> &'static Value {
    let v = &doc()["vectors"][name];
    assert!(!v.is_null(), "no vector {name}");
    v
}

fn inp(v: &Value, key: &str) -> Value {
    let x = &v["inputs"][key];
    assert!(!x.is_null() || key == "not_after", "missing input {key}");
    x.clone()
}

fn s(v: &Value, key: &str) -> String {
    r(&inp(v, key))
}

fn n(v: &Value, key: &str) -> u64 {
    inp(v, key).as_u64().unwrap()
}

fn strings(x: &Value) -> Vec<String> {
    x.as_array().unwrap().iter().map(r).collect()
}

fn bytes(x: &str) -> Vec<u8> {
    hex::decode(x).unwrap()
}

fn arr<const N: usize>(x: &str) -> [u8; N] {
    bytes(x).try_into().unwrap()
}

fn key_from_seed(seed_hex: &str) -> SigningKey {
    SigningKey::from_bytes(&arr::<32>(seed_hex))
}

fn pub_of(seed_hex: &str) -> String {
    hex::encode(key_from_seed(seed_hex).verifying_key().as_bytes())
}

fn expect(name: &str, field: &str, got: &[u8]) {
    assert_eq!(
        hex::encode(got),
        r(&vec_(name)[field]),
        "vector {name}.{field}"
    );
}

/// Asserts `signing_bytes` and the signature (field `sig_field`) of a vector
/// whose inputs name a `signer_seed`; returns the signature hex.
fn check_signed(name: &str, sig_field: &str, sb: &[u8]) -> String {
    let v = vec_(name);
    expect(name, "signing_bytes", sb);
    let sig = key_from_seed(&s(v, "signer_seed")).sign(sb);
    expect(name, sig_field, &sig.to_bytes());
    r(&v[sig_field])
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

#[test]
fn master_pubkey_vector() {
    let v = vec_("master_pubkey");
    assert_eq!(pub_of(&s(v, "seed")), r(&v["public_key"]));
}

#[test]
fn new_key_pubkey_vector() {
    let v = vec_("new_key_pubkey");
    assert_eq!(pub_of(&s(v, "seed")), r(&v["public_key"]));
}

#[test]
fn subkey_pubkey_vector() {
    let v = vec_("subkey_pubkey");
    assert_eq!(pub_of(&s(v, "seed")), r(&v["public_key"]));
}

#[test]
fn master_from_entropy_vector() {
    let v = vec_("master_from_entropy");
    let master = MasterIdentity::derive_from_entropy(&arr::<32>(&s(v, "entropy"))).unwrap();
    assert_eq!(master.public_key_hex(), r(&v["public_key"]));
}

// ---------------------------------------------------------------------------
// Multi-device envelopes
// ---------------------------------------------------------------------------

#[test]
fn home_hub_list_vector() {
    let v = vec_("home_hub_list");
    let hubs = strings(&inp(v, "hubs"));
    let (master_pub, ts, seq) = (s(v, "master_pubkey"), n(v, "issued_at"), n(v, "sequence"));
    let sb = HomeHubList::signing_bytes(&master_pub, &hubs, ts, seq);
    let signature = check_signed("home_hub_list", "signature", &sb);
    let entry = HomeHubList {
        master_pubkey: master_pub,
        hubs,
        issued_at: ts,
        sequence: seq,
        signature,
    };
    assert!(entry.verify().is_ok());
}

#[test]
fn subkey_cert_vector() {
    let v = vec_("subkey_cert");
    assert!(inp(v, "not_after").is_null());
    assert!(strings(&inp(v, "fallback_hubs")).is_empty());
    let (master_pub, subkey_pub, label, ts) = (
        s(v, "master_pubkey"),
        s(v, "subkey_pubkey"),
        s(v, "device_label"),
        n(v, "issued_at"),
    );
    let sb = SubkeyCert::signing_bytes(&master_pub, &subkey_pub, &label, ts, None, &[]);
    let signature = check_signed("subkey_cert", "signature", &sb);
    let cert = SubkeyCert {
        master_pubkey: master_pub,
        subkey_pubkey: subkey_pub,
        device_label: label,
        issued_at: ts,
        not_after: None,
        fallback_hubs: vec![],
        signature,
    };
    assert!(cert.verify().is_ok());
}

#[test]
fn revocation_vector() {
    let v = vec_("revocation");
    let (master_pub, subkey_pub, at) = (
        s(v, "master_pubkey"),
        s(v, "subkey_pubkey"),
        n(v, "revoked_at"),
    );
    let sb = RevocationEntry::signing_bytes(&master_pub, &subkey_pub, at);
    let signature = check_signed("revocation", "signature", &sb);
    let entry = RevocationEntry {
        master_pubkey: master_pub,
        subkey_pubkey: subkey_pub,
        revoked_at: at,
        signature,
    };
    assert!(entry.verify().is_ok());
}

#[test]
fn prefs_blob_vector() {
    let v = vec_("prefs_blob");
    let (master_pub, ct_hex, version) = (
        s(v, "master_pubkey"),
        s(v, "ciphertext"),
        n(v, "blob_version"),
    );
    let sb = SignedPrefsBlob::signing_bytes(&master_pub, version, &bytes(&ct_hex));
    let signature = check_signed("prefs_blob", "signature", &sb);
    let blob = SignedPrefsBlob {
        master_pubkey: master_pub,
        blob_version: version,
        ciphertext_hex: ct_hex,
        signature,
    };
    assert!(blob.verify().is_ok());
}

#[test]
fn pairing_offer_vector() {
    let v = vec_("pairing_offer");
    let hubs = strings(&inp(v, "home_hubs"));
    let (master_pub, token, issued, expires) = (
        s(v, "master_pubkey"),
        s(v, "pairing_token"),
        n(v, "issued_at"),
        n(v, "expires_at"),
    );
    let sb = PairingOffer::signing_bytes(&master_pub, &hubs, &token, issued, expires);
    let signature = check_signed("pairing_offer", "signature", &sb);
    let offer = PairingOffer {
        master_pubkey: master_pub,
        home_hubs: hubs,
        pairing_token: token,
        issued_at: issued,
        expires_at: expires,
        signature,
    };
    assert!(offer.verify().is_ok());
}

#[test]
fn pairing_claim_vector() {
    let v = vec_("pairing_claim");
    let (token, subkey_pub, label) = (
        s(v, "pairing_token"),
        s(v, "subkey_pubkey"),
        s(v, "device_label"),
    );
    let sb = PairingClaim::signing_bytes(&token, &subkey_pub, &label);
    let proof = check_signed("pairing_claim", "proof", &sb);
    let claim = PairingClaim {
        pairing_token: token,
        subkey_pubkey: subkey_pub,
        device_label: label,
        proof,
    };
    assert!(claim.verify().is_ok());
}

#[test]
fn dh_key_record_vector() {
    let v = vec_("dh_key_record");
    let (pubkey, dh_pub, at) = (s(v, "pubkey"), s(v, "dh_pubkey"), n(v, "published_at"));
    let sb = DhKeyRecord::signing_bytes(&pubkey, &dh_pub);
    let signature_hex = check_signed("dh_key_record", "signature", &sb);
    let record = DhKeyRecord {
        pubkey,
        dh_pubkey_hex: dh_pub,
        signature_hex,
        published_at: at as i64,
    };
    assert!(record.verify().is_ok());
}

// ---------------------------------------------------------------------------
// PairingComplete history fields: serde-compatibility checks, not signature
// vectors, because `PairingComplete` carries no signing bytes of its own
// (only the nested cert is signed).
// ---------------------------------------------------------------------------

fn sample_cert() -> SubkeyCert {
    let v = vec_("subkey_cert");
    SubkeyCert {
        master_pubkey: s(v, "master_pubkey"),
        subkey_pubkey: s(v, "subkey_pubkey"),
        device_label: s(v, "device_label"),
        issued_at: n(v, "issued_at"),
        not_after: None,
        fallback_hubs: vec![],
        signature: r(&v["signature"]),
    }
}

#[test]
fn pairing_complete_without_history_parses_as_none() {
    let json = serde_json::json!({
        "pairing_token": "tok123",
        "cert": sample_cert(),
        "wrapped_blob_key_hex": "deadbeef",
    });
    let complete: PairingComplete = serde_json::from_value(json).unwrap();
    assert_eq!(complete.wrapped_history_key_hex, None);
    assert_eq!(complete.history_sha256, None);
}

#[test]
fn pairing_complete_and_status_round_trip_history_fields() {
    let complete = PairingComplete {
        pairing_token: "tok123".to_string(),
        cert: sample_cert(),
        wrapped_blob_key_hex: "deadbeef".to_string(),
        wrapped_history_key_hex: Some("cafef00d".to_string()),
        history_sha256: Some("0badf00d".to_string()),
    };
    let back: PairingComplete =
        serde_json::from_value(serde_json::to_value(&complete).unwrap()).unwrap();
    assert_eq!(back.wrapped_history_key_hex.as_deref(), Some("cafef00d"));
    assert_eq!(back.history_sha256.as_deref(), Some("0badf00d"));

    let status = PairingStatus::Complete {
        cert: sample_cert(),
        wrapped_blob_key_hex: "deadbeef".to_string(),
        wrapped_history_key_hex: Some("cafef00d".to_string()),
        history_sha256: Some("0badf00d".to_string()),
    };
    match serde_json::from_value(serde_json::to_value(&status).unwrap()).unwrap() {
        PairingStatus::Complete {
            wrapped_history_key_hex,
            history_sha256,
            ..
        } => {
            assert_eq!(wrapped_history_key_hex.as_deref(), Some("cafef00d"));
            assert_eq!(history_sha256.as_deref(), Some("0badf00d"));
        }
        other => panic!("expected Complete, got {other:?}"),
    }
}

#[test]
fn history_wrap_vector() {
    let v = vec_("history_wrap");
    let wrapped = wrap_blob_key_with(
        &arr(&s(v, "history_key")),
        &s(v, "recipient_pubkey"),
        arr(&s(v, "eph_secret")),
        arr(&s(v, "nonce")),
    )
    .unwrap();
    assert_eq!(wrapped, r(&v["wrapped_history_key_hex"]));
    let subkey_seed = r(&doc()["fixtures"]["subkey_seed"]);
    let unwrapped = unwrap_blob_key(&wrapped, &arr::<32>(&subkey_seed)).unwrap();
    assert_eq!(hex::encode(unwrapped), s(v, "history_key"));
    assert_eq!(
        history_sha256_hex(&bytes(&s(v, "bundle_ciphertext"))),
        r(&v["history_sha256"])
    );
}

#[test]
fn ecies_wrap_vector() {
    let v = vec_("ecies_wrap");
    let wrapped = wrap_blob_key_with(
        &arr(&s(v, "blob_key")),
        &s(v, "recipient_pubkey"),
        arr(&s(v, "eph_secret")),
        arr(&s(v, "nonce")),
    )
    .unwrap();
    expect("ecies_wrap", "wrapped", &bytes(&wrapped));

    let subkey_seed = r(&doc()["fixtures"]["subkey_seed"]);
    let unwrapped = unwrap_blob_key(&wrapped, &arr::<32>(&subkey_seed)).unwrap();
    assert_eq!(hex::encode(unwrapped), s(v, "blob_key"));
}

// ---------------------------------------------------------------------------
// DMs
// ---------------------------------------------------------------------------

#[test]
fn dm_envelope_vector() {
    let v = vec_("dm_envelope");
    let sb = dm_envelope_signing_bytes(
        &s(v, "conversation_id"),
        &s(v, "ciphertext"),
        &s(v, "nonce"),
        &s(v, "sender_dh_pubkey"),
    );
    check_signed("dm_envelope", "signature", &sb);
}

#[test]
fn dr_envelope_vector() {
    let v = vec_("dr_envelope");
    let sb = dr_envelope_signing_bytes(
        &s(v, "conversation_id"),
        n(v, "message_index") as u32,
        n(v, "prev_count") as u32,
        &s(v, "ciphertext"),
        &s(v, "dh_pubkey"),
    );
    check_signed("dr_envelope", "signature", &sb);
}

#[test]
fn federated_plaintext_dm_vector() {
    let v = vec_("federated_plaintext_dm");
    let sb = federated_plaintext_dm_signing_bytes(
        &s(v, "conversation_id"),
        &s(v, "kind"),
        &s(v, "content"),
    );
    check_signed("federated_plaintext_dm", "signature", &sb);
}

// ---------------------------------------------------------------------------
// Recovery
// ---------------------------------------------------------------------------

#[test]
fn recovery_request_vector() {
    let v = vec_("recovery_request");
    let sb = recovery_request_signing_bytes(
        &s(v, "hub_pubkey"),
        &s(v, "old_pubkey"),
        &s(v, "new_pubkey"),
    );
    check_signed("recovery_request", "proof", &sb);
}

#[test]
fn recovery_attestation_vector() {
    let v = vec_("recovery_attestation");
    let sb = recovery_attestation_signing_bytes(
        &s(v, "hub_pubkey"),
        &s(v, "old_pubkey"),
        &s(v, "new_pubkey"),
        &s(v, "request_nonce"),
    );
    check_signed("recovery_attestation", "signature", &sb);
}

/// The same (hub, old, new) triple signed for two purposes must never yield
/// the same bytes, or a request proof could be replayed as an attestation.
#[test]
fn recovery_request_and_attestation_bytes_differ() {
    let v = vec_("recovery_attestation");
    let (hub, old, new) = (s(v, "hub_pubkey"), s(v, "old_pubkey"), s(v, "new_pubkey"));
    assert_ne!(
        recovery_request_signing_bytes(&hub, &old, &new),
        recovery_attestation_signing_bytes(&hub, &old, &new, &s(v, "request_nonce"))
    );
}

// ---------------------------------------------------------------------------
// Hub-signed and hub-to-program material
// ---------------------------------------------------------------------------

#[test]
fn auth_challenge_vector() {
    let v = vec_("auth_challenge");
    let sb = auth_challenge_signing_bytes(&bytes(&s(v, "challenge"))).unwrap();
    check_signed("auth_challenge", "signature", &sb);

    for len in [0, 31, 33, 64] {
        assert!(auth_challenge_signing_bytes(&vec![0u8; len]).is_err());
    }
}

#[test]
fn bound_auth_challenge_vector() {
    let v = vec_("bound_auth_challenge");
    let sb = bound_auth_challenge_signing_bytes(&s(v, "server_pubkey"), &bytes(&s(v, "challenge")))
        .unwrap();
    check_signed("bound_auth_challenge", "signature", &sb);
    for len in [0, 31, 33] {
        assert!(bound_auth_challenge_signing_bytes("ab", &vec![0u8; len]).is_err());
    }
}

#[test]
fn federated_plaintext_dm_v2_vector() {
    let v = vec_("federated_plaintext_dm_v2");
    let members: Vec<String> = v["inputs"]["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(r)
        .collect();
    let sb = federated_plaintext_dm_v2_signing_bytes(
        &s(v, "conversation_id"),
        &s(v, "kind"),
        &s(v, "content"),
        &s(v, "message_id"),
        v["inputs"]["created_at"].as_u64().unwrap(),
        &members,
    );
    check_signed("federated_plaintext_dm_v2", "signature", &sb);
    // Member order does not matter; the set does.
    let mut reversed = members.clone();
    reversed.reverse();
    assert_eq!(
        sb,
        federated_plaintext_dm_v2_signing_bytes(
            &s(v, "conversation_id"),
            &s(v, "kind"),
            &s(v, "content"),
            &s(v, "message_id"),
            v["inputs"]["created_at"].as_u64().unwrap(),
            &reversed,
        )
    );
}

#[test]
fn voice_grant_vector() {
    let v = vec_("voice_grant");
    let sb = voice_grant_signing_bytes(s(v, "payload_json").as_bytes());
    check_signed("voice_grant", "signature", &sb);
}

#[test]
fn hub_rotation_vector() {
    let v = vec_("hub_rotation");
    let sb = hub_rotation_signing_bytes(
        &s(v, "old_pubkey"),
        &s(v, "new_pubkey"),
        n(v, "effective_at"),
    );
    check_signed("hub_rotation", "signature", &sb);
}

/// Slash/component dispatch: Ed25519 by the hub key over the V1 bytes.
#[test]
fn webhook_delivery_hub_vector() {
    let name = "webhook_delivery_hub";
    let v = vec_(name);
    let hub = key_from_seed(&s(v, "hub_seed"));
    let body = s(v, "body");
    let sb = webhook_delivery_signing_bytes(n(v, "timestamp"), body.as_bytes());
    expect(name, "signing_bytes", &sb);
    expect(name, "signature_v1", &hub.sign(&sb).to_bytes());
    assert_eq!(
        hex::encode(hub.verifying_key().as_bytes()),
        r(&v["hub_pubkey"])
    );
    let sig = ed25519_dalek::Signature::from_slice(&bytes(&r(&v["signature_v1"]))).unwrap();
    assert!(hub.verifying_key().verify(&sb, &sig).is_ok());
    check_headers(v);
}

/// The header names in the JSON are the constants the hub sends with.
fn check_headers(v: &Value) {
    let h = &v["headers"];
    for (key, constant) in [
        ("hub_pubkey", wavvon_identity::HEADER_HUB_PUBKEY),
        ("signature_v1", wavvon_identity::HEADER_SIGNATURE_V1),
        ("timestamp", wavvon_identity::HEADER_TIMESTAMP),
    ] {
        assert_eq!(h[key].as_str(), Some(constant), "header {key}");
    }
    if let Some(id) = h.get("webhook_id") {
        assert_eq!(id.as_str(), Some(wavvon_identity::HEADER_WEBHOOK_ID));
    }
}

/// Outgoing webhook: secret -> HKDF key -> HMAC-SHA256 over the V1 bytes.
#[test]
fn webhook_delivery_outgoing_vector() {
    use base64::Engine;
    let name = "webhook_delivery_outgoing";
    let v = vec_(name);
    let raw = bytes(&s(v, "raw_secret"));
    assert_eq!(
        base64::engine::general_purpose::URL_SAFE_NO_PAD
            .decode(s(v, "secret_as_shown"))
            .unwrap(),
        raw
    );
    assert_eq!(s(v, "hkdf_salt"), "wavvon-webhook-signing");
    assert_eq!(s(v, "hkdf_info"), "");
    let key = outgoing_webhook_signing_key(&raw);
    expect(name, "signing_key", &key);

    let body = s(v, "body");
    let sb = webhook_delivery_signing_bytes(n(v, "timestamp"), body.as_bytes());
    expect(name, "signing_bytes", &sb);
    expect(
        name,
        "signature_v1",
        &webhook_hmac_sha256(&key, &sb).unwrap(),
    );
    check_headers(v);
}

// ---------------------------------------------------------------------------
// Voice transport v2
// ---------------------------------------------------------------------------

fn device_pub(secret_hex: &str) -> [u8; 32] {
    wavvon_identity::dm::device_dh_public(&arr(secret_hex))
}

fn wrap_with_vector_inputs() -> Vec<u8> {
    let v = vec_("voice_key_wrap_v2");
    voice_key_wrap_with_nonce(
        &arr(&s(v, "sender_device_scalar")),
        &device_pub(&s(v, "recipient_device_scalar")),
        &s(v, "channel_id"),
        &arr(&s(v, "sender_key")),
        &arr(&s(v, "nonce_salt")),
        n(v, "key_id") as u32,
        &arr(&s(v, "wrap_nonce")),
    )
    .unwrap()
}

#[test]
fn voice_key_wrap_v2_vector() {
    expect(
        "voice_key_wrap_v2",
        "ciphertext",
        &wrap_with_vector_inputs(),
    );
}

#[test]
fn voice_key_unwrap_v2_vector() {
    let v = vec_("voice_key_wrap_v2");
    let (sender_key, nonce_salt, key_id) = voice_key_unwrap(
        &arr(&s(v, "recipient_device_scalar")),
        &device_pub(&s(v, "sender_device_scalar")),
        &s(v, "channel_id"),
        &bytes(&r(&v["ciphertext"])),
        &arr(&s(v, "wrap_nonce")),
    )
    .unwrap();
    assert_eq!(hex::encode(sender_key), s(v, "sender_key"));
    assert_eq!(hex::encode(nonce_salt), s(v, "nonce_salt"));
    assert_eq!(key_id as u64, n(v, "key_id"));
}

fn seal_vector(name: &str) -> Vec<u8> {
    let v = vec_(name);
    voice_packet_seal(
        &arr(&s(v, "sender_key")),
        &arr(&s(v, "nonce_salt")),
        n(v, "key_id") as u32,
        n(v, "counter"),
        n(v, "timestamp") as u32,
        &bytes(&s(v, "opus")),
    )
}

#[test]
fn voice_packet_vectors() {
    for name in ["voice_packet_ctr0", "voice_packet_ctr7"] {
        let v = vec_(name);
        let packet = seal_vector(name);
        expect(name, "packet", &packet);

        let (key_id, ctr, ts, opus) = voice_packet_open(
            &arr(&s(v, "sender_key")),
            &arr(&s(v, "nonce_salt")),
            &bytes(&r(&v["packet"])),
        )
        .unwrap();
        assert_eq!(key_id as u64, n(v, "key_id"), "{name}");
        assert_eq!(ctr, n(v, "counter"), "{name}");
        assert_eq!(ts as u64, n(v, "timestamp"), "{name}");
        assert_eq!(hex::encode(opus), s(v, "opus"), "{name}");
    }
}

#[test]
fn voice_packet_open_rejects_tampered_header() {
    let v = vec_("voice_packet_ctr0");
    let mut packet = seal_vector("voice_packet_ctr0");
    packet[0] ^= 0xff;
    let result = voice_packet_open(
        &arr(&s(v, "sender_key")),
        &arr(&s(v, "nonce_salt")),
        &packet,
    );
    assert!(result.is_err());
}

#[test]
fn public_hub_profile_vector() {
    let v = vec_("public_hub_profile");
    let hubs: Vec<PublicHubEntry> = serde_json::from_value(inp(v, "public_hubs")).unwrap();
    let sb = PublicHubProfile::signing_bytes(&s(v, "pubkey"), &hubs, n(v, "issued_at"));
    check_signed("public_hub_profile", "signature", &sb);
}

// ---------------------------------------------------------------------------
// Device DM keys
// ---------------------------------------------------------------------------

fn vector_cert() -> SubkeyCert {
    sample_cert()
}

fn vector_record() -> DeviceKeyRecord {
    let v = vec_("device_dh_key");
    assert_eq!(s(v, "signer_cert"), "subkey_cert");
    let (master, device, signer, dh, label, at) = (
        s(v, "master_pubkey"),
        s(v, "device_id"),
        s(v, "signer_pubkey"),
        s(v, "dh_pubkey"),
        s(v, "label"),
        n(v, "issued_at"),
    );
    let sb = DeviceKeyRecord::signing_bytes(&master, &device, &signer, &dh, &label, at);
    let signature = check_signed("device_dh_key", "signature", &sb);
    DeviceKeyRecord {
        master_pubkey: master,
        device_id: device,
        signer_pubkey: signer,
        dh_pubkey_hex: dh,
        label,
        issued_at: at,
        signer_cert: vector_cert(),
        signature,
    }
}

#[test]
fn device_dh_key_vector() {
    assert!(vector_record().verify().is_ok());
}

#[test]
fn device_dh_key_rejects_a_broken_chain() {
    let mut other_master = vector_record();
    other_master.signer_cert.master_pubkey = s(vec_("device_dh_key"), "signer_pubkey");
    assert!(other_master.verify().is_err());

    let mut tampered = vector_record();
    tampered.dh_pubkey_hex = s(vec_("device_dh_key"), "dh_pubkey").replace('a', "b");
    assert!(tampered.verify().is_err());

    let mut forged_cert = vector_record();
    forged_cert.signer_cert.device_label = "phone".to_string();
    assert!(forged_cert.verify().is_err());

    let mut bad_id = vector_record();
    bad_id.device_id = "NOT-HEX".to_string();
    assert!(bad_id.verify().is_err());
}

#[test]
fn device_retire_vector() {
    let v = vec_("device_retire");
    let (master, device, at) = (s(v, "master_pubkey"), s(v, "device_id"), n(v, "retired_at"));
    let sb = DeviceKeyRetirement::signing_bytes(&master, &device, at);
    let by_master = check_signed("device_retire", "signature", &sb);
    let by_device = key_from_seed(&s(v, "device_signer_seed")).sign(&sb);
    expect(
        "device_retire",
        "signature_by_device",
        &by_device.to_bytes(),
    );

    let mut entry = DeviceKeyRetirement {
        master_pubkey: master.clone(),
        device_id: device.clone(),
        retired_at: at,
        signer_pubkey: master,
        signature: by_master,
    };
    assert!(entry.verify(None).is_ok());

    let record = vector_record();
    entry.signer_pubkey = record.signer_pubkey.clone();
    entry.signature = r(&v["signature_by_device"]);
    assert!(entry.verify(Some(&record)).is_ok());
    assert!(entry.verify(None).is_err());

    let mut other_device = record.clone();
    other_device.device_id = s(vec_("device_dh_key"), "device_id").replace('0', "1");
    assert!(entry.verify(Some(&other_device)).is_err());

    entry.retired_at += 1;
    assert!(entry.verify(Some(&record)).is_err());
}

#[test]
fn device_idle_vector() {
    let v = vec_("device_idle");
    let (master, device, days, seq, at) = (
        s(v, "master_pubkey"),
        s(v, "device_id"),
        n(v, "max_idle_days") as u32,
        n(v, "sequence"),
        n(v, "issued_at"),
    );
    let sb = DeviceIdlePolicy::signing_bytes(&master, &device, days, seq, at);
    let by_master = check_signed("device_idle", "signature", &sb);
    let by_device = key_from_seed(&s(v, "device_signer_seed")).sign(&sb);
    expect("device_idle", "signature_by_device", &by_device.to_bytes());

    let record = vector_record();
    let mut policy = DeviceIdlePolicy {
        master_pubkey: master.clone(),
        device_id: device,
        max_idle_days: days,
        sequence: seq,
        issued_at: at,
        signer_pubkey: master,
        signature: by_master,
    };
    assert!(policy.verify(None).is_ok());

    policy.signer_pubkey = record.signer_pubkey.clone();
    policy.signature = r(&v["signature_by_device"]);
    assert!(policy.verify(Some(&record)).is_ok());

    policy.max_idle_days = 0;
    assert!(policy.verify(Some(&record)).is_err());
}

// ---------------------------------------------------------------------------
// DMs: pairwise double ratchet and envelope v3
// ---------------------------------------------------------------------------

#[test]
fn dr_session_v3_vector() {
    use wavvon_identity::dm::*;
    let n = "dr_session_v3";
    let v = vec_(n);
    let a_sec: [u8; 32] = arr(&s(v, "alice_device_scalar"));
    let b_sec: [u8; 32] = arr(&s(v, "bob_device_scalar"));
    let (a_pub, b_pub) = (device_dh_public(&a_sec), device_dh_public(&b_sec));
    let conv = s(v, "conversation_id");
    let a_eph: [u8; 32] = arr(&s(v, "alice_eph_secret"));
    let b_eph: [u8; 32] = arr(&s(v, "bob_eph_secret"));

    let rk0 = dr_root_key(&a_sec, &b_pub, &conv);
    assert_eq!(rk0, dr_root_key(&b_sec, &a_pub, &conv));
    expect(n, "rk0", &rk0);

    let alice = dr_initiator_init(&a_sec, &b_pub, &conv, &a_eph);
    expect(n, "alice_eph_pub", &alice.eph_pub);
    expect(n, "alice_rk", &alice.rk);
    expect(n, "alice_cks", &alice.cks);

    let (mk, next) = dr_kdf_ck(&alice.cks);
    expect(n, "message_key", &mk);
    expect(n, "nonce", &dr_derive_nonce(&mk));
    expect(n, "next_cks", &next);
    let ct = dr_message_seal(&mk, s(v, "plaintext").as_bytes()).unwrap();
    expect(n, "ciphertext", &ct);

    let bob = dr_responder_init(&b_sec, &a_pub, &conv, &alice.eph_pub, &b_eph);
    expect(n, "bob_rk", &bob.rk);
    expect(n, "bob_ckr", &bob.ckr);
    expect(n, "bob_cks", &bob.cks);
    expect(n, "bob_eph_pub", &bob.eph_pub);
    assert_eq!(bob.ckr, alice.cks);
    let (bob_mk, _) = dr_kdf_ck(&bob.ckr);
    assert_eq!(
        dr_message_open(&bob_mk, &ct).unwrap(),
        s(v, "plaintext").as_bytes()
    );

    let (reply_mk, _) = dr_kdf_ck(&bob.cks);
    expect(n, "reply_message_key", &reply_mk);
    let reply = dr_message_seal(&reply_mk, s(v, "reply_plaintext").as_bytes()).unwrap();
    expect(n, "reply_ciphertext", &reply);

    let (step_rk, step_ckr) = dr_kdf_rk(&alice.rk, &dr_dh(&a_eph, &device_dh_public(&b_eph)));
    expect(n, "reply_step_rk", &step_rk);
    expect(n, "reply_step_ckr", &step_ckr);
    let (alice_mk, _) = dr_kdf_ck(&step_ckr);
    assert_eq!(
        dr_message_open(&alice_mk, &reply).unwrap(),
        s(v, "reply_plaintext").as_bytes()
    );
}

#[test]
fn dm_envelope_v3_vector() {
    use wavvon_identity::dm::*;
    let n_ = "dm_envelope_v3";
    let v = vec_(n_);
    let (conv, mid, sender_device) = (
        s(v, "conversation_id"),
        s(v, "message_id"),
        s(v, "sender_device_id"),
    );
    let k: [u8; 32] = arr(&s(v, "message_key"));
    let nonce: [u8; 12] = arr(&s(v, "body_nonce"));

    let body_ct = dm_v3_body_seal(&k, &nonce, &conv, &mid, s(v, "plaintext").as_bytes()).unwrap();
    expect(n_, "body_ciphertext", &body_ct);
    assert_eq!(
        dm_v3_body_open(&k, &nonce, &conv, &mid, &body_ct).unwrap(),
        s(v, "plaintext").as_bytes()
    );
    assert!(dm_v3_body_open(&k, &nonce, &conv, "another-message", &body_ct).is_err());
    assert!(dm_v3_body_open(&k, &nonce, "another-conv", &mid, &body_ct).is_err());

    let expected_cts = v["slot_key_ciphertexts"].as_array().unwrap();
    let mut slots = vec![];
    for (i, slot) in inp(v, "slots").as_array().unwrap().iter().enumerate() {
        let mk: [u8; 32] = arr(&r(&slot["message_key"]));
        let ct = dm_v3_slot_seal(&mk, &k).unwrap();
        assert_eq!(hex::encode(&ct), r(&expected_cts[i]), "slot {i}");
        assert_eq!(ct.len(), 48);
        assert_eq!(dm_v3_slot_open(&mk, &ct).unwrap(), k);
        slots.push(DmSlot {
            device_id: r(&slot["device_id"]),
            dh_pubkey_hex: r(&slot["dh_pubkey"]),
            message_index: slot["message_index"].as_u64().unwrap() as u32,
            prev_count: slot["prev_count"].as_u64().unwrap() as u32,
            key_ct_hex: hex::encode(&ct),
        });
    }

    let sb = dm_v3_signing_bytes(
        &conv,
        &mid,
        &sender_device,
        &hex::encode(nonce),
        &hex::encode(&body_ct),
        &slots,
    );
    check_signed(n_, "signature", &sb);

    // Slot order on the wire does not change what is signed.
    slots.reverse();
    assert_eq!(
        sb,
        dm_v3_signing_bytes(
            &conv,
            &mid,
            &sender_device,
            &hex::encode(nonce),
            &hex::encode(&body_ct),
            &slots,
        )
    );
}
