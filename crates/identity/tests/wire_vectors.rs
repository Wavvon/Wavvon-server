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
use std::collections::BTreeMap;
use std::sync::{Mutex, OnceLock};
use wavvon_identity::{
    auth_challenge_signing_bytes, bound_auth_challenge_signing_bytes, create_identity,
    dm_v3_signing_bytes, federated_plaintext_dm_signing_bytes,
    federated_plaintext_dm_v2_signing_bytes, fork_winner, friend_commitment, history_sha256_hex,
    hub_rotation_signing_bytes, outgoing_webhook_signing_key, phrase_proof_signing_bytes,
    preferred_chain, signed_record_hash, totp_code_signing_bytes, unwrap_blob_key,
    verify_control_chain, verify_webauthn_assertion, voice_grant_signing_bytes, voice_key_unwrap,
    voice_key_wrap_with_nonce, voice_packet_open, voice_packet_seal,
    webhook_delivery_signing_bytes, webhook_hmac_sha256, wrap_blob_key_with, ControlChain,
    ControlKind, ControlPin, ControlRecord, ControllerCandidate, ControllerKey, DeviceIdlePolicy,
    DeviceKeyRecord, DeviceKeyRetirement, DmSlot, Factor, FactorAttestation, FactorKind,
    FactorProof, ForkOutcome, GuardianAcceptance, GuardianApproval, HomeHubList, PairingClaim,
    PairingComplete, PairingOffer, PairingStatus, PasskeyCredential, PinVerdict, PolicyHub,
    PublicHubEntry, PublicHubProfile, RecoveryCancel, RecoveryEvidence, RecoveryPhrase,
    RecoveryPolicy, RecoveryRequest, RecoveryVouch, RevocationEntry, SignedPrefsBlob, SubkeyCert,
    WebAuthnAssertion,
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

static REGEN: Mutex<BTreeMap<String, String>> = Mutex::new(BTreeMap::new());

/// Compares a computed output with the vector's expected field. With
/// `WAVVON_REGEN_VECTORS=<file>` set it records the computed value instead,
/// so a deliberate wire change is one run and a merge of that file into the JSON.
fn expect_str(name: &str, field: &str, got: &str) {
    if let Ok(path) = std::env::var("WAVVON_REGEN_VECTORS") {
        let mut m = REGEN.lock().unwrap();
        m.insert(format!("{name}.{field}"), got.to_string());
        std::fs::write(path, serde_json::to_string_pretty(&*m).unwrap()).unwrap();
        return;
    }
    assert_eq!(got, r(&vec_(name)[field]), "vector {name}.{field}");
}

fn expect(name: &str, field: &str, got: &[u8]) {
    expect_str(name, field, &hex::encode(got));
}

/// Asserts `signing_bytes` and the signature (field `sig_field`) of a vector
/// whose inputs name a `signer_seed`; returns the signature hex.
fn check_signed(name: &str, sig_field: &str, sb: &[u8]) -> String {
    expect(name, "signing_bytes", sb);
    let sig = hex::encode(
        key_from_seed(&s(vec_(name), "signer_seed"))
            .sign(sb)
            .to_bytes(),
    );
    expect_str(name, sig_field, &sig);
    sig
}

fn sign_seed(seed_hex: &str, sb: &[u8]) -> String {
    hex::encode(key_from_seed(seed_hex).sign(sb).to_bytes())
}

// ---------------------------------------------------------------------------
// Key derivation
// ---------------------------------------------------------------------------

#[test]
fn controller_pubkey_vector() {
    let v = vec_("controller_pubkey");
    assert_eq!(pub_of(&s(v, "seed")), r(&v["public_key"]));
}

#[test]
fn genesis_pubkey_vector() {
    let v = vec_("genesis_pubkey");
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

// ---------------------------------------------------------------------------
// Builders: every signed object below is computed from its vector's inputs
// ---------------------------------------------------------------------------

fn home_hub_list() -> HomeHubList {
    let v = vec_("home_hub_list");
    let hubs = strings(&inp(v, "hubs"));
    let (id, seq, ts, sequence) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        n(v, "issued_at"),
        n(v, "sequence"),
    );
    let sb = HomeHubList::signing_bytes(&id, seq, &hubs, ts, sequence);
    let signature = check_signed("home_hub_list", "signature", &sb);
    HomeHubList {
        identity_id: id,
        control_seq: seq,
        hubs,
        issued_at: ts,
        sequence,
        signature,
    }
}

fn subkey_cert() -> SubkeyCert {
    let v = vec_("subkey_cert");
    assert!(inp(v, "not_after").is_null());
    assert!(strings(&inp(v, "fallback_hubs")).is_empty());
    let (id, seq, subkey_pub, label, ts) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        s(v, "subkey_pubkey"),
        s(v, "device_label"),
        n(v, "issued_at"),
    );
    let sb = SubkeyCert::signing_bytes(&id, seq, &subkey_pub, &label, ts, None, &[]);
    let signature = check_signed("subkey_cert", "signature", &sb);
    SubkeyCert {
        identity_id: id,
        control_seq: seq,
        subkey_pubkey: subkey_pub,
        device_label: label,
        issued_at: ts,
        not_after: None,
        fallback_hubs: vec![],
        signature,
    }
}

fn device_idle() -> DeviceIdlePolicy {
    let v = vec_("device_idle");
    let (id, seq, device, days, sequence, at) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        s(v, "device_id"),
        n(v, "max_idle_days") as u32,
        n(v, "sequence"),
        n(v, "issued_at"),
    );
    let sb = DeviceIdlePolicy::signing_bytes(&id, seq, &device, days, sequence, at);
    let signature = check_signed("device_idle", "signature", &sb);
    DeviceIdlePolicy {
        identity_id: id,
        control_seq: seq,
        device_id: device,
        max_idle_days: days,
        sequence,
        issued_at: at,
        signature,
    }
}

fn record_hash_of(name: &str) -> String {
    match name {
        "device_idle" => device_idle().record_hash().unwrap(),
        "home_hub_list" => home_hub_list().record_hash().unwrap(),
        "recovery_policy" => recovery_policy().record_hash().unwrap(),
        "recovery_request" => recovery_request().request_hash().unwrap(),
        "control_genesis" | "control_transfer" | "control_transfer_fork" | "control_recovery" => {
            control_record(name).hash().unwrap()
        }
        other => panic!("no record hash for {other}"),
    }
}

fn control_record(name: &str) -> ControlRecord {
    let v = vec_(name);
    let prev = v["inputs"]["prev"].as_str().map(control_record);
    let carried_records: Vec<String> = inp(v, "carried_record_vectors")
        .as_array()
        .unwrap()
        .iter()
        .map(|x| record_hash_of(x.as_str().unwrap()))
        .collect();
    let evidence = (name == "control_recovery").then(evidence);
    let evidence_hash = match &evidence {
        Some(e) => {
            let h = e.hash().unwrap();
            expect_str(name, "evidence_hash", &h);
            h
        }
        None => String::new(),
    };
    let kind: ControlKind = serde_json::from_value(inp(v, "kind")).unwrap();
    let prev_hash = prev.as_ref().map(|p| p.hash().unwrap()).unwrap_or_default();
    let carried_subkeys = strings(&inp(v, "carried_subkeys"));
    let (id, sequence, controller, subkey, at) = (
        s(v, "identity_id"),
        n(v, "sequence"),
        s(v, "controller_pubkey"),
        s(v, "controller_subkey"),
        n(v, "issued_at"),
    );
    let sb = ControlRecord::signing_bytes(
        &id,
        sequence,
        &prev_hash,
        kind,
        &controller,
        &subkey,
        &carried_subkeys,
        &carried_records,
        at,
        &evidence_hash,
    );
    let signature = check_signed(name, "signature", &sb);
    let rec = ControlRecord {
        identity_id: id,
        sequence,
        prev_hash,
        kind,
        controller_pubkey: controller,
        controller_subkey: subkey,
        carried_subkeys,
        carried_records,
        issued_at: at,
        evidence_hash,
        signature,
        evidence,
    };
    expect(
        name,
        "record_hash",
        &hex::decode(rec.hash().unwrap()).unwrap(),
    );
    rec
}

fn chain_to_transfer() -> ControlChain {
    verify_control_chain(
        &s(vec_("control_genesis"), "identity_id"),
        &[
            control_record("control_genesis"),
            control_record("control_transfer"),
        ],
    )
    .unwrap()
}

fn recovery_policy() -> RecoveryPolicy {
    let v = vec_("recovery_policy");
    let home_hubs: Vec<PolicyHub> = inp(v, "home_hubs")
        .as_array()
        .unwrap()
        .iter()
        .map(|h| PolicyHub {
            url: r(&h["url"]),
            hub_pubkey: r(&h["hub_pubkey"]),
        })
        .collect();
    let factors: Vec<Factor> = inp(v, "factors")
        .as_array()
        .unwrap()
        .iter()
        .map(|f| {
            let mut public_data = match f.get("public_data") {
                Some(d) => strings(d),
                None => vec![],
            };
            for p in f
                .get("passkeys")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
            {
                public_data.push(
                    PasskeyCredential {
                        hub_pubkey: r(&p["hub_pubkey"]),
                        rp_id: r(&p["rp_id"]),
                        credential_id_hex: r(&p["credential_id"]),
                        alg: p["alg"].as_i64().unwrap() as i32,
                        public_key_hex: r(&p["public_key"]),
                    }
                    .to_datum(),
                );
            }
            Factor {
                factor_id: r(&f["factor_id"]),
                kind: serde_json::from_value(f["kind"].clone()).unwrap(),
                admin_hub: f.get("admin_hub").map(r),
                public_data,
            }
        })
        .collect();
    let (id, seq, sequence, k, wait, at) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        n(v, "sequence"),
        n(v, "threshold") as u32,
        n(v, "wait_seconds"),
        n(v, "issued_at"),
    );
    let sb = RecoveryPolicy::signing_bytes(&id, seq, sequence, k, wait, &home_hubs, &factors, at);
    let signature = check_signed("recovery_policy", "signature", &sb);
    expect(
        "recovery_policy",
        "record_hash",
        &hex::decode(signed_record_hash(&sb, &signature).unwrap()).unwrap(),
    );
    RecoveryPolicy {
        identity_id: id,
        control_seq: seq,
        sequence,
        threshold: k,
        wait_seconds: wait,
        home_hubs,
        factors,
        issued_at: at,
        signature,
    }
}

fn recovery_request() -> RecoveryRequest {
    let v = vec_("recovery_request");
    let (id, rid, hub, based, ctl, sub, label, at) = (
        s(v, "identity_id"),
        s(v, "request_id"),
        s(v, "running_hub"),
        n(v, "based_on_seq"),
        s(v, "new_controller"),
        s(v, "new_subkey"),
        s(v, "device_label"),
        n(v, "opened_at"),
    );
    let policy_hash = record_hash_of(v["inputs"]["policy_hash_of"].as_str().unwrap());
    let hubs_hash = record_hash_of(v["inputs"]["home_hubs_hash_of"].as_str().unwrap());
    let sb = RecoveryRequest::signing_bytes(
        &id,
        &rid,
        &hub,
        based,
        &policy_hash,
        &hubs_hash,
        &ctl,
        &sub,
        &label,
        at,
    );
    let signature = check_signed("recovery_request", "signature", &sb);
    let req = RecoveryRequest {
        identity_id: id,
        request_id: rid,
        running_hub: hub,
        based_on_seq: based,
        policy_hash,
        home_hubs_hash: hubs_hash,
        new_controller: ctl,
        new_subkey: sub,
        device_label: label,
        opened_at: at,
        signature,
    };
    expect(
        "recovery_request",
        "request_hash",
        &hex::decode(req.request_hash().unwrap()).unwrap(),
    );
    expect(
        "recovery_request",
        "webauthn_challenge",
        &req.webauthn_challenge(),
    );
    req
}

fn totp_attestation() -> FactorAttestation {
    let v = vec_("factor_attestation");
    let (id, factor, hub, at) = (
        s(v, "identity_id"),
        s(v, "factor_id"),
        s(v, "hub_pubkey"),
        n(v, "attested_at"),
    );
    let kind: FactorKind = serde_json::from_value(inp(v, "kind")).unwrap();
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let sb = FactorAttestation::signing_bytes(&id, &request_hash, &factor, kind, &hub, at);
    let signature = check_signed("factor_attestation", "signature", &sb);
    FactorAttestation {
        identity_id: id,
        request_hash,
        factor_id: factor,
        kind,
        hub_pubkey: hub,
        attested_at: at,
        signature,
    }
}

fn phrase_proof() -> FactorProof {
    let v = vec_("recovery_phrase");
    let phrase = RecoveryPhrase::from_entropy(arr(&s(v, "entropy")));
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let factor = s(v, "factor_id");
    expect_str("recovery_phrase", "words", &phrase.words());
    expect_str("recovery_phrase", "ed_public_key", &phrase.public_key_hex());
    expect_str(
        "recovery_phrase",
        "dh_public_key",
        &phrase.dh_public_key_hex(),
    );
    expect(
        "recovery_phrase",
        "proof_signing_bytes",
        &phrase_proof_signing_bytes(&request_hash, &factor),
    );
    let proof = phrase.prove(&request_hash, &factor);
    if let FactorProof::Phrase { signature, .. } = &proof {
        expect_str("recovery_phrase", "proof_signature", signature);
    }
    proof
}

fn vouch() -> RecoveryVouch {
    let v = vec_("recovery_vouch");
    let ids = strings(&inp(v, "factor_ids"));
    let (hub, opened, vouched) = (s(v, "hub_pubkey"), n(v, "opened_at"), n(v, "vouched_at"));
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let sb = RecoveryVouch::signing_bytes(&hub, &request_hash, &ids, opened, vouched);
    let signature = check_signed("recovery_vouch", "signature", &sb);
    RecoveryVouch {
        hub_pubkey: hub,
        request_hash,
        factor_ids: ids,
        opened_at: opened,
        vouched_at: vouched,
        signature,
    }
}

fn evidence() -> RecoveryEvidence {
    RecoveryEvidence {
        request: recovery_request(),
        policy: recovery_policy(),
        proofs: vec![
            phrase_proof(),
            FactorProof::Totp {
                attestation: totp_attestation(),
            },
        ],
        vouch: vouch(),
    }
}

fn full_chain() -> ControlChain {
    verify_control_chain(
        &s(vec_("control_genesis"), "identity_id"),
        &[
            control_record("control_genesis"),
            control_record("control_transfer"),
            control_record("control_recovery"),
        ],
    )
    .unwrap()
}

// ---------------------------------------------------------------------------
// Multi-device envelopes
// ---------------------------------------------------------------------------

#[test]
fn home_hub_list_vector() {
    let list = home_hub_list();
    let chain = chain_to_transfer();
    assert!(chain.verify_home_hub_list(&list).is_ok());
    let mut tampered = list.clone();
    tampered.hubs.push("https://attacker.example".into());
    assert!(chain.verify_home_hub_list(&tampered).is_err());
}

#[test]
fn subkey_cert_vector() {
    let cert = subkey_cert();
    assert!(chain_to_transfer().verify_cert(&cert).is_ok());
}

#[test]
fn revocation_vector() {
    let v = vec_("revocation");
    let (id, seq, subkey_pub, at) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        s(v, "subkey_pubkey"),
        n(v, "revoked_at"),
    );
    let sb = RevocationEntry::signing_bytes(&id, seq, &subkey_pub, at);
    let signature = check_signed("revocation", "signature", &sb);
    let entry = RevocationEntry {
        identity_id: id,
        control_seq: seq,
        subkey_pubkey: subkey_pub,
        revoked_at: at,
        signature,
    };
    assert!(chain_to_transfer().verify_revocation(&entry).is_ok());
    // A recovery ends the era: the same unlink is dead under the new head.
    assert!(full_chain().verify_revocation(&entry).is_err());
}

#[test]
fn prefs_blob_vector() {
    let v = vec_("prefs_blob");
    let (id, ct_hex, version, signer) = (
        s(v, "identity_id"),
        s(v, "ciphertext"),
        n(v, "blob_version"),
        s(v, "signer_pubkey"),
    );
    assert_eq!(s(v, "signer_cert"), "subkey_cert");
    let sb = SignedPrefsBlob::signing_bytes(&id, version, &bytes(&ct_hex), &signer);
    let signature = check_signed("prefs_blob", "signature", &sb);
    let blob = SignedPrefsBlob {
        identity_id: id,
        blob_version: version,
        ciphertext_hex: ct_hex,
        signer_pubkey: signer,
        signer_cert: subkey_cert(),
        signature,
    };
    assert!(blob.verify_signature().is_ok());
    assert!(chain_to_transfer().verify_cert(&blob.signer_cert).is_ok());
    let mut other = blob.clone();
    other.blob_version += 1;
    assert!(other.verify_signature().is_err());
}

#[test]
fn pairing_offer_vector() {
    let v = vec_("pairing_offer");
    let hubs = strings(&inp(v, "home_hubs"));
    let (id, seq, token, issued, expires) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        s(v, "pairing_token"),
        n(v, "issued_at"),
        n(v, "expires_at"),
    );
    let head_hash = record_hash_of(v["inputs"]["head_hash_of"].as_str().unwrap());
    let sb = PairingOffer::signing_bytes(&id, seq, &head_hash, &hubs, &token, issued, expires);
    let signature = check_signed("pairing_offer", "signature", &sb);
    let offer = PairingOffer {
        identity_id: id,
        control_seq: seq,
        head_hash,
        home_hubs: hubs,
        pairing_token: token,
        issued_at: issued,
        expires_at: expires,
        signature,
    };
    let chain = chain_to_transfer();
    assert!(offer
        .verify_signature(chain.controller_at(offer.control_seq).unwrap())
        .is_ok());
    assert_eq!(offer.head_hash, chain.head_hash().unwrap());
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

// ---------------------------------------------------------------------------
// PairingComplete history fields: serde-compatibility checks, not signature
// vectors, because `PairingComplete` carries no signing bytes of its own
// (only the nested cert is signed).
// ---------------------------------------------------------------------------

fn sample_cert() -> SubkeyCert {
    subkey_cert()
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
// Identity control: the chain, the policy, recovery
// ---------------------------------------------------------------------------

fn fixture(name: &str) -> String {
    r(&doc()["fixtures"][name])
}

fn controller(seed_fixture: &str) -> ControllerKey {
    ControllerKey::from_secret_bytes(&arr(&fixture(seed_fixture)))
}

fn resign_vouch(mut v: RecoveryVouch) -> RecoveryVouch {
    v.signature = sign_seed(&fixture("hub_a_seed"), &v.to_signing_bytes());
    v
}

fn push_recovery(ev: RecoveryEvidence, at: u64) -> anyhow::Result<()> {
    let mut chain = chain_to_transfer();
    let rec = ControlRecord::recovery(
        chain.head(),
        &controller("new_key_seed"),
        &fixture("subkey3_pub"),
        ev,
        at,
    )
    .unwrap();
    chain.push(rec)
}

const RECOVERY_AT: u64 = 1_700_186_500;

#[test]
fn control_chain_vectors() {
    let chain = full_chain();
    assert_eq!(chain.sequence(), 2);
    assert_eq!(chain.head_controller(), fixture("new_pub"));
    assert_eq!(
        chain.controller_at(0),
        Some(fixture("controller_pub").as_str())
    );
    assert_eq!(chain.records()[2].kind, ControlKind::Recovery);
}

#[test]
fn a_certificate_survives_a_transfer_and_dies_in_a_recovery() {
    let cert = subkey_cert();
    assert!(chain_to_transfer().verify_cert(&cert).is_ok());
    assert!(full_chain().verify_cert(&cert).is_err());
}

#[test]
fn a_recovery_pushed_by_hand_matches_the_vector() {
    assert!(push_recovery(evidence(), RECOVERY_AT).is_ok());
}

#[test]
fn the_chain_refuses_what_it_should() {
    let genesis = control_record("control_genesis");
    let transfer = control_record("control_transfer");

    let mut forged = transfer.clone();
    forged.signature = sign_seed(&fixture("controller2_seed"), &forged.to_signing_bytes());
    assert!(verify_control_chain(&genesis.identity_id, &[genesis.clone(), forged]).is_err());

    let mut gap = transfer.clone();
    gap.sequence = 2;
    assert!(verify_control_chain(&genesis.identity_id, &[genesis.clone(), gap]).is_err());

    let mut broken_link = transfer.clone();
    broken_link.prev_hash = "00".repeat(32);
    assert!(verify_control_chain(&genesis.identity_id, &[genesis.clone(), broken_link]).is_err());

    assert!(
        verify_control_chain(&fixture("controller_pub"), std::slice::from_ref(&genesis)).is_err()
    );
    assert!(verify_control_chain(&genesis.identity_id, std::slice::from_ref(&transfer)).is_err());
    assert!(verify_control_chain(&genesis.identity_id, &[]).is_err());

    let mut not_by_id = genesis.clone();
    not_by_id.signature = sign_seed(&fixture("controller_seed"), &not_by_id.to_signing_bytes());
    assert!(verify_control_chain(&genesis.identity_id, &[not_by_id]).is_err());

    let reuse = ControlRecord::transfer(
        &genesis,
        &controller("controller_seed"),
        &fixture("controller_pub"),
        &fixture("subkey2_pub"),
        vec![fixture("subkey_pub"), fixture("subkey2_pub")],
        vec![],
        1,
    )
    .unwrap();
    assert!(verify_control_chain(&genesis.identity_id, &[genesis.clone(), reuse]).is_err());

    let drops_old_master = ControlRecord::transfer(
        &genesis,
        &controller("controller_seed"),
        &fixture("controller2_pub"),
        &fixture("subkey2_pub"),
        vec![fixture("subkey2_pub")],
        vec![],
        1,
    )
    .unwrap();
    assert!(
        verify_control_chain(&genesis.identity_id, &[genesis.clone(), drops_old_master]).is_err()
    );
}

#[test]
fn a_recovery_is_refused_without_what_the_policy_asks() {
    let mut early = evidence();
    early.vouch.vouched_at = early.vouch.opened_at + 1;
    early.vouch = resign_vouch(early.vouch);
    assert!(push_recovery(early, RECOVERY_AT).is_err());

    let mut one_factor = evidence();
    one_factor.proofs.truncate(1);
    one_factor.vouch.factor_ids = vec!["f-phrase".into()];
    one_factor.vouch = resign_vouch(one_factor.vouch);
    assert!(push_recovery(one_factor, RECOVERY_AT).is_err());

    let mut unproven = evidence();
    unproven.vouch.factor_ids.push("f-passkey".into());
    unproven.vouch = resign_vouch(unproven.vouch);
    assert!(push_recovery(unproven, RECOVERY_AT).is_err());

    let mut other_hub = evidence();
    other_hub.vouch.hub_pubkey = fixture("hub_b_pub");
    other_hub.vouch.signature =
        sign_seed(&fixture("hub_b_seed"), &other_hub.vouch.to_signing_bytes());
    assert!(push_recovery(other_hub, RECOVERY_AT).is_err());

    let mut wrong_phrase = evidence();
    wrong_phrase.proofs[0] =
        RecoveryPhrase::generate().prove(&wrong_phrase.vouch.request_hash, "f-phrase");
    assert!(push_recovery(wrong_phrase, RECOVERY_AT).is_err());

    let mut edited_policy = evidence();
    edited_policy.policy.threshold = 3;
    assert!(push_recovery(edited_policy, RECOVERY_AT).is_err());

    assert!(push_recovery(evidence(), 1_700_100_001).is_err());
}

#[test]
fn a_totp_attestation_must_come_from_the_running_hub() {
    let mut ev = evidence();
    let other = fixture("hub_b_pub");
    for p in &mut ev.proofs {
        if let FactorProof::Totp { attestation } = p {
            attestation.hub_pubkey = other.clone();
            attestation.signature =
                sign_seed(&fixture("hub_b_seed"), &attestation.to_signing_bytes());
        }
    }
    assert!(push_recovery(ev, RECOVERY_AT).is_err());
}

#[test]
fn two_recoveries_go_to_the_lower_hash_and_two_transfers_are_a_conflict() {
    let chain = chain_to_transfer();
    let a = ControlRecord::recovery(
        chain.head(),
        &controller("new_key_seed"),
        &fixture("subkey3_pub"),
        evidence(),
        RECOVERY_AT,
    )
    .unwrap();
    let b = ControlRecord::recovery(
        chain.head(),
        &controller("new_key_seed"),
        &fixture("subkey3_pub"),
        evidence(),
        RECOVERY_AT + 1,
    )
    .unwrap();
    let ab = fork_winner(&a, &b).unwrap();
    let ba = fork_winner(&b, &a).unwrap();
    assert_ne!(ab, ForkOutcome::Conflict);
    let lower_is_a = a.hash().unwrap() < b.hash().unwrap();
    assert_eq!(ab == ForkOutcome::KeepFirst, lower_is_a);
    assert_eq!(ba == ForkOutcome::KeepFirst, !lower_is_a);
    assert_eq!(fork_winner(&a, &a).unwrap(), ForkOutcome::Same);

    let genesis = control_record("control_genesis");
    let t1 = control_record("control_transfer");
    let t2 = ControlRecord::transfer(
        &genesis,
        &controller("controller_seed"),
        &fixture("controller2_pub"),
        &fixture("subkey2_pub"),
        vec![fixture("subkey_pub"), fixture("subkey2_pub")],
        vec![],
        1_700_001_001,
    )
    .unwrap();
    assert_eq!(fork_winner(&t1, &t2).unwrap(), ForkOutcome::Conflict);
    assert!(fork_winner(&t1, &a).is_err());
}

/// The vector pair every implementation checks: both records extend
/// `control_transfer`, and the transfer has the lower hash on purpose.
#[test]
fn a_recovery_wins_over_a_transfer_with_a_lower_hash() {
    let recovery = control_record("control_recovery");
    let transfer = control_record("control_transfer_fork");
    if std::env::var("WAVVON_REGEN_VECTORS").is_err() {
        assert!(transfer.hash().unwrap() < recovery.hash().unwrap());
    }
    assert_eq!(
        fork_winner(&recovery, &transfer).unwrap(),
        ForkOutcome::KeepFirst
    );
    assert_eq!(
        fork_winner(&transfer, &recovery).unwrap(),
        ForkOutcome::KeepSecond
    );

    // A longer branch does not help the transfer.
    let mut long = chain_to_transfer();
    long.push(transfer.clone()).unwrap();
    let next = ControlRecord::transfer(
        &transfer,
        &controller("hub_b_seed"),
        &fixture("hub_a_pub"),
        &fixture("subkey2_pub"),
        vec![fixture("subkey2_pub")],
        vec![],
        1_700_400_000,
    )
    .unwrap();
    long.push(next).unwrap();
    let full = full_chain();
    let pin = ControlPin::of(&long).unwrap();
    assert_eq!(pin.check(&full).unwrap(), PinVerdict::Fork);
    let head = full.head_hash().unwrap();
    for best in [
        preferred_chain(full.clone(), long.clone()),
        preferred_chain(long, full),
    ] {
        assert_eq!(best.head_hash().unwrap(), head);
    }
}

/// The controller key alone signs a policy, so a recovery under one the chain
/// does not carry proves nothing.
#[test]
fn a_recovery_needs_a_policy_the_chain_carries() {
    let genesis = control_record("control_genesis");
    let without = ControlRecord::transfer(
        &genesis,
        &controller("controller_seed"),
        &fixture("controller2_pub"),
        &fixture("subkey2_pub"),
        vec![fixture("subkey_pub"), fixture("subkey2_pub")],
        vec![],
        1_700_001_000,
    )
    .unwrap();
    let mut chain =
        verify_control_chain(&genesis.identity_id, &[genesis.clone(), without]).unwrap();
    let rec = ControlRecord::recovery(
        chain.head(),
        &controller("new_key_seed"),
        &fixture("subkey3_pub"),
        evidence(),
        RECOVERY_AT,
    )
    .unwrap();
    assert!(chain
        .push(rec)
        .unwrap_err()
        .to_string()
        .contains("does not carry that policy"));

    // Signed in the era of the head itself, and still not carried by it.
    let mut own_era = evidence();
    own_era.policy.control_seq = 1;
    own_era.policy.signature = sign_seed(
        &fixture("controller2_seed"),
        &own_era.policy.to_signing_bytes(),
    );
    assert!(push_recovery(own_era, RECOVERY_AT).is_err());
}

#[test]
fn a_pin_refuses_rollback() {
    let full = full_chain();
    let pin = ControlPin::of(&full).unwrap();
    assert_eq!(pin.check(&full).unwrap(), PinVerdict::Same);
    assert!(pin.check(&chain_to_transfer()).is_err());
    let low = ControlPin::of(&chain_to_transfer()).unwrap();
    assert_eq!(low.check(&full).unwrap(), PinVerdict::Advances);
    assert_eq!(
        preferred_chain(chain_to_transfer(), full.clone()).sequence(),
        2
    );
    assert_eq!(preferred_chain(full, chain_to_transfer()).sequence(), 2);
}

#[test]
fn recovery_policy_vector() {
    let policy = recovery_policy();
    policy.validate().unwrap();
    let chain = chain_to_transfer();
    assert!(policy
        .verify_signature(chain.controller_at(policy.control_seq).unwrap())
        .is_ok());
    assert!(chain
        .verify_signed_record(
            policy.control_seq,
            &policy.to_signing_bytes(),
            &policy.signature,
            &policy.record_hash().unwrap(),
        )
        .is_ok());
    // Factor and home hub order is not part of the encoding.
    let mut shuffled = policy.clone();
    shuffled.factors.reverse();
    shuffled.home_hubs.reverse();
    assert_eq!(shuffled.to_signing_bytes(), policy.to_signing_bytes());
}

fn totp(id: &str) -> Factor {
    Factor {
        factor_id: id.into(),
        kind: FactorKind::Totp,
        admin_hub: None,
        public_data: vec![],
    }
}

fn admin(id: &str, hub: &str) -> Factor {
    Factor {
        factor_id: id.into(),
        kind: FactorKind::Admin,
        admin_hub: Some(hub.into()),
        public_data: vec![],
    }
}

#[test]
fn a_policy_is_refused_when_it_is_weak() {
    let good = recovery_policy();
    let phrase = good.factors[0].clone();
    let hub_a = fixture("hub_a_pub");

    let mut one = good.clone();
    one.factors.truncate(1);
    assert!(one.validate().is_err());

    let mut k1 = good.clone();
    k1.threshold = 1;
    assert!(k1.validate().is_err());

    let mut k_over = good.clone();
    k_over.threshold = 4;
    assert!(k_over.validate().is_err());

    let mut short = good.clone();
    short.wait_seconds = 86_399;
    assert!(short.validate().is_err());

    let mut dup = good.clone();
    dup.factors[1].factor_id = dup.factors[0].factor_id.clone();
    assert!(dup.validate().is_err());

    let mut two_totp = good.clone();
    two_totp.factors = vec![totp("t1"), totp("t2")];
    assert!(two_totp.validate().is_err(), "two TOTPs reach K = 2 alone");

    let mut totp_admin = good.clone();
    totp_admin.factors = vec![totp("t1"), admin("a1", &hub_a)];
    assert!(
        totp_admin.validate().is_err(),
        "a TOTP and an admin reach K = 2"
    );

    let mut admin_elsewhere = good.clone();
    admin_elsewhere.factors = vec![phrase.clone(), admin("a1", &hub_a), totp("t1")];
    admin_elsewhere.threshold = 3;
    assert!(admin_elsewhere.validate().is_ok());
    admin_elsewhere.threshold = 2;
    assert!(
        admin_elsewhere.validate().is_err(),
        "hub A holds TOTP and its admin"
    );

    let mut two_admins = good.clone();
    two_admins.factors = vec![
        admin("a1", &hub_a),
        admin("a2", &fixture("hub_b_pub")),
        totp("t"),
    ];
    two_admins.threshold = 3;
    assert!(
        two_admins.validate().is_ok(),
        "each hub reaches only 2 of its own, K stays above one hub"
    );
    two_admins.threshold = 2;
    assert!(two_admins.validate().is_err());

    let mut stranger_admin = good.clone();
    stranger_admin.factors = vec![phrase.clone(), admin("a1", &fixture("friend_genesis_pub"))];
    assert!(stranger_admin.validate().is_err());

    let mut bad_phrase = good.clone();
    bad_phrase.factors[0].public_data.pop();
    assert!(bad_phrase.validate().is_err());
}

#[test]
fn recovery_request_vector() {
    let req = recovery_request();
    req.verify().unwrap();
    let mut moved = req.clone();
    moved.running_hub = fixture("hub_b_pub");
    assert!(moved.verify().is_err());
}

#[test]
fn factor_attestation_vector() {
    let att = totp_attestation();
    att.verify().unwrap();
    let mut other = att.clone();
    other.request_hash = "00".repeat(32);
    assert!(other.verify().is_err());
    let mut wrong_kind = att;
    wrong_kind.kind = FactorKind::Phrase;
    assert!(wrong_kind.verify().is_err());
}

#[test]
fn recovery_phrase_vector() {
    let v = vec_("recovery_phrase");
    let proof = phrase_proof();
    let phrase = RecoveryPhrase::from_words(&r(&v["words"])).unwrap();
    assert_eq!(phrase.public_key_hex(), r(&v["ed_public_key"]));
    assert_eq!(phrase.dh_public_key_hex(), r(&v["dh_public_key"]));
    assert_eq!(*phrase.words(), r(&v["words"]));
    assert!(RecoveryPhrase::from_words("not a recovery phrase").is_err());
    assert_eq!(proof.factor_id(), "f-phrase");
}

#[test]
fn recovery_vouch_vector() {
    let vouch = vouch();
    vouch.verify_signature().unwrap();
    let mut other = vouch.clone();
    other.vouched_at += 1;
    assert!(other.verify_signature().is_err());
    // The set of factor ids is encoded sorted.
    let mut reversed = vouch.clone();
    reversed.factor_ids.reverse();
    assert_eq!(reversed.to_signing_bytes(), vouch.to_signing_bytes());
}

#[test]
fn recovery_totp_code_vector() {
    let v = vec_("recovery_totp_code");
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let sb = totp_code_signing_bytes(&request_hash, &s(v, "factor_id"), &s(v, "code"));
    check_signed("recovery_totp_code", "signature", &sb);
}

#[test]
fn recovery_cancel_vector() {
    let v = vec_("recovery_cancel");
    let (id, at) = (s(v, "identity_id"), n(v, "cancelled_at"));
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let sb = RecoveryCancel::signing_bytes(&id, &request_hash, at);
    let signature = check_signed("recovery_cancel", "signature", &sb);
    let cancel = RecoveryCancel {
        identity_id: id,
        request_hash,
        cancelled_at: at,
        signature,
    };
    assert!(cancel.verify(&chain_to_transfer()).is_ok());
    // After a recovery the old master's cancel is worthless.
    assert!(cancel.verify(&full_chain()).is_err());
}

#[test]
fn controller_candidate_vector() {
    let v = vec_("controller_candidate");
    let (id, candidate, subkey) = (
        s(v, "identity_id"),
        s(v, "candidate_pubkey"),
        s(v, "subkey"),
    );
    let head_hash = record_hash_of(v["inputs"]["head_hash_of"].as_str().unwrap());
    let sb = ControllerCandidate::signing_bytes(&id, &head_hash, &candidate, &subkey);
    let signature = check_signed("controller_candidate", "signature", &sb);
    let cand = ControllerCandidate {
        identity_id: id,
        head_hash,
        candidate_pubkey: candidate,
        subkey,
        signature,
    };
    assert!(cand.verify_signature().is_ok());
}

fn friend() -> (Vec<ControlRecord>, SubkeyCert) {
    let (id, ctl, sub) = (
        fixture("friend_genesis_pub"),
        fixture("friend_controller_pub"),
        fixture("friend_subkey_pub"),
    );
    let sb = ControlRecord::signing_bytes(
        &id,
        0,
        "",
        ControlKind::Genesis,
        &ctl,
        &sub,
        &[],
        &[],
        1_700_000_000,
        "",
    );
    let genesis = ControlRecord {
        identity_id: id.clone(),
        sequence: 0,
        prev_hash: String::new(),
        kind: ControlKind::Genesis,
        controller_pubkey: ctl,
        controller_subkey: sub.clone(),
        carried_subkeys: vec![],
        carried_records: vec![],
        issued_at: 1_700_000_000,
        evidence_hash: String::new(),
        signature: sign_seed(&fixture("friend_genesis_seed"), &sb),
        evidence: None,
    };
    let cert = SubkeyCert::issue(
        &controller("friend_controller_seed"),
        &id,
        0,
        &sub,
        "phone",
        1_700_000_000,
        None,
        vec![],
    );
    (vec![genesis], cert)
}

#[test]
fn guardian_acceptance_vector() {
    let v = vec_("guardian_acceptance");
    let (id, friend_id, at) = (s(v, "identity_id"), s(v, "friend_id"), n(v, "accepted_at"));
    let sb = GuardianAcceptance::signing_bytes(&id, &friend_id, at);
    let signature = check_signed("guardian_acceptance", "signature", &sb);
    let (chain, cert) = friend();
    let acceptance = GuardianAcceptance {
        identity_id: id,
        friend_id,
        accepted_at: at,
        signer_pubkey: fixture("friend_subkey_pub"),
        signer_cert: cert,
        signer_chain: chain,
        signature,
    };
    acceptance.verify().unwrap();
    let mut other = acceptance.clone();
    other.identity_id = fixture("hub_a_pub");
    assert!(other.verify().is_err());
}

fn approval() -> GuardianApproval {
    let v = vec_("guardian_approval");
    let (id, factor, salt, at) = (
        s(v, "identity_id"),
        s(v, "factor_id"),
        s(v, "salt"),
        n(v, "approved_at"),
    );
    let request_hash = record_hash_of(v["inputs"]["request_hash_of"].as_str().unwrap());
    let sb = GuardianApproval::signing_bytes(&id, &request_hash, &factor, &salt, at);
    let signature = check_signed("guardian_approval", "signature", &sb);
    let (chain, cert) = friend();
    GuardianApproval {
        identity_id: id,
        request_hash,
        factor_id: factor,
        salt,
        approved_at: at,
        signer_pubkey: fixture("friend_subkey_pub"),
        signer_cert: cert,
        signer_chain: chain,
        signature,
    }
}

#[test]
fn guardian_approval_vector() {
    let v = vec_("guardian_approval");
    let approval = approval();
    let commitment = friend_commitment(&approval.salt, &s(v, "friend_id")).unwrap();
    expect_str("guardian_approval", "commitment", &commitment);
    approval.verify(&commitment).unwrap();
    assert!(approval.verify(&"00".repeat(32)).is_err());
    let mut other = approval.clone();
    other.factor_id = "f-other".into();
    assert!(other.verify(&commitment).is_err());
}

#[test]
fn a_friend_proof_counts_toward_a_recovery() {
    let approval = approval();
    let commitment = friend_commitment(&approval.salt, approval.friend_id()).unwrap();
    let mut ev = evidence();
    ev.policy.factors.push(Factor {
        factor_id: "f-friend".into(),
        kind: FactorKind::Friend,
        admin_hub: None,
        public_data: vec![commitment],
    });
    // The policy changed, so it must be re-signed and the request redone: the
    // proof itself is what this test checks.
    let proof = FactorProof::Friend {
        factor_id: "f-friend".into(),
        approval: Box::new(approval),
    };
    let request = ev.request.clone();
    let request_hash = request.request_hash().unwrap();
    proof
        .verify(&request, &request_hash, &ev.policy, &fixture("hub_a_pub"))
        .unwrap();
}

// ---------------------------------------------------------------------------
// WebAuthn assertions
// ---------------------------------------------------------------------------

fn webauthn(name: &str) -> (PasskeyCredential, [u8; 32], WebAuthnAssertion) {
    let v = vec_(name);
    let credential = PasskeyCredential {
        hub_pubkey: fixture("hub_a_pub"),
        rp_id: s(v, "rp_id"),
        credential_id_hex: s(v, "credential_id"),
        alg: inp(v, "alg").as_i64().unwrap() as i32,
        public_key_hex: s(v, "public_key"),
    };
    let assertion = WebAuthnAssertion {
        credential_id_hex: s(v, "credential_id"),
        authenticator_data_hex: s(v, "authenticator_data"),
        client_data_json: s(v, "client_data_json"),
        signature_hex: s(v, "signature"),
    };
    (credential, arr(&s(v, "challenge")), assertion)
}

#[test]
fn webauthn_vectors_verify_for_every_algorithm() {
    for name in ["webauthn_es256", "webauthn_rs256", "webauthn_eddsa"] {
        let (cred, challenge, assertion) = webauthn(name);
        verify_webauthn_assertion(&cred, &challenge, &assertion)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
    }
}

#[test]
fn webauthn_refuses_what_it_should() {
    for name in ["webauthn_es256", "webauthn_rs256", "webauthn_eddsa"] {
        let (cred, challenge, assertion) = webauthn(name);

        let mut other_challenge = challenge;
        other_challenge[0] ^= 1;
        assert!(verify_webauthn_assertion(&cred, &other_challenge, &assertion).is_err());

        let mut other_rp = cred.clone();
        other_rp.rp_id = "other.example".into();
        assert!(verify_webauthn_assertion(&other_rp, &challenge, &assertion).is_err());

        let mut bad_sig = assertion.clone();
        let flipped = if bad_sig.signature_hex.ends_with('0') {
            '1'
        } else {
            '0'
        };
        bad_sig.signature_hex.pop();
        bad_sig.signature_hex.push(flipped);
        assert!(verify_webauthn_assertion(&cred, &challenge, &bad_sig).is_err());

        let mut bad_origin = assertion.clone();
        bad_origin.client_data_json = bad_origin
            .client_data_json
            .replace("https://hub-a.example", "https://evil.example");
        assert!(verify_webauthn_assertion(&cred, &challenge, &bad_origin).is_err());

        let mut bad_type = assertion.clone();
        bad_type.client_data_json = bad_type
            .client_data_json
            .replace("webauthn.get", "webauthn.create");
        assert!(verify_webauthn_assertion(&cred, &challenge, &bad_type).is_err());

        let mut other_cred = assertion.clone();
        other_cred.credential_id_hex = "beef".into();
        assert!(verify_webauthn_assertion(&cred, &challenge, &other_cred).is_err());

        let mut wrong_alg = cred.clone();
        wrong_alg.alg = 99;
        assert!(verify_webauthn_assertion(&wrong_alg, &challenge, &assertion).is_err());
    }
}

#[test]
fn a_passkey_datum_round_trips() {
    let (cred, _, _) = webauthn("webauthn_es256");
    assert_eq!(
        PasskeyCredential::from_datum(&cred.to_datum()).unwrap(),
        cred
    );
    assert!(PasskeyCredential::from_datum("a|b|c").is_err());
}

#[test]
fn a_new_identity_verifies_from_its_genesis() {
    let new = create_identity("laptop", 1_700_000_000, 0).unwrap();
    assert_eq!(new.identity_id, new.genesis.identity_id);
    assert_ne!(new.controller.public_key_hex(), new.identity_id);
    let chain = verify_control_chain(&new.identity_id, std::slice::from_ref(&new.genesis)).unwrap();
    assert!(chain.verify_cert(&new.cert).is_ok());
    assert!(chain.records()[0].carried_subkeys.is_empty());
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
    let sb = PublicHubProfile::signing_bytes(
        &s(v, "pubkey"),
        n(v, "control_seq"),
        &hubs,
        n(v, "issued_at"),
    );
    check_signed("public_hub_profile", "signature", &sb);
}

// ---------------------------------------------------------------------------
// Device DM keys
// ---------------------------------------------------------------------------

fn vector_record() -> DeviceKeyRecord {
    let v = vec_("device_dh_key");
    assert_eq!(s(v, "signer_cert"), "subkey_cert");
    let (id, device, signer, dh, label, at) = (
        s(v, "identity_id"),
        s(v, "device_id"),
        s(v, "signer_pubkey"),
        s(v, "dh_pubkey"),
        s(v, "label"),
        n(v, "issued_at"),
    );
    let sb = DeviceKeyRecord::signing_bytes(&id, &device, &signer, &dh, &label, at);
    let signature = check_signed("device_dh_key", "signature", &sb);
    DeviceKeyRecord {
        identity_id: id,
        device_id: device,
        signer_pubkey: signer,
        dh_pubkey_hex: dh,
        label,
        issued_at: at,
        signer_cert: subkey_cert(),
        signature,
    }
}

#[test]
fn device_dh_key_vector() {
    assert!(vector_record().verify(&chain_to_transfer()).is_ok());
    // A recovery unlinks every device: the record has no valid cert any more.
    assert!(vector_record().verify(&full_chain()).is_err());
}

#[test]
fn device_dh_key_rejects_a_broken_chain() {
    let chain = chain_to_transfer();
    let mut other_identity = vector_record();
    other_identity.signer_cert.identity_id = s(vec_("device_dh_key"), "signer_pubkey");
    assert!(other_identity.verify(&chain).is_err());

    let mut tampered = vector_record();
    tampered.dh_pubkey_hex = s(vec_("device_dh_key"), "dh_pubkey").replace('a', "b");
    assert!(tampered.verify(&chain).is_err());

    let mut forged_cert = vector_record();
    forged_cert.signer_cert.device_label = "phone".to_string();
    assert!(forged_cert.verify(&chain).is_err());

    let mut bad_id = vector_record();
    bad_id.device_id = "NOT-HEX".to_string();
    assert!(bad_id.verify(&chain).is_err());
}

#[test]
fn device_retire_vector() {
    let v = vec_("device_retire");
    let (id, seq, device, at) = (
        s(v, "identity_id"),
        n(v, "control_seq"),
        s(v, "device_id"),
        n(v, "retired_at"),
    );
    let sb = DeviceKeyRetirement::signing_bytes(&id, seq, &device, at);
    let by_controller = check_signed("device_retire", "signature", &sb);
    let by_device = key_from_seed(&s(v, "device_signer_seed")).sign(&sb);
    expect(
        "device_retire",
        "signature_by_device",
        &by_device.to_bytes(),
    );

    let chain = chain_to_transfer();
    let mut entry = DeviceKeyRetirement {
        identity_id: id,
        control_seq: seq,
        device_id: device,
        retired_at: at,
        signer_pubkey: chain.head_controller().to_string(),
        signature: by_controller,
    };
    assert!(entry.verify(&chain, None).is_ok());
    // The old controller's retirement is dead under a later head.
    assert!(entry.verify(&full_chain(), None).is_err());

    let record = vector_record();
    entry.signer_pubkey = record.signer_pubkey.clone();
    entry.signature = r(&v["signature_by_device"]);
    assert!(entry.verify(&chain, Some(&record)).is_ok());
    assert!(entry.verify(&chain, None).is_err());

    let mut other_device = record.clone();
    other_device.device_id = s(vec_("device_dh_key"), "device_id").replace('0', "1");
    assert!(entry.verify(&chain, Some(&other_device)).is_err());

    entry.retired_at += 1;
    assert!(entry.verify(&chain, Some(&record)).is_err());
}

#[test]
fn device_idle_vector() {
    let policy = device_idle();
    // Signed in era 0, alive because the transfer carries its hash.
    assert!(policy.verify(&chain_to_transfer()).is_ok());
    // A recovery carries no idle policy.
    assert!(policy.verify(&full_chain()).is_err());
    let mut tampered = policy;
    tampered.max_idle_days = 0;
    assert!(tampered.verify(&chain_to_transfer()).is_err());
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
