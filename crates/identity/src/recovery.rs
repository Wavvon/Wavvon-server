//! Recovery by guardians (`docs/docs/identity-recovery-guardians.md`,
//! `identity-recovery-flow.md`): the policy, the request, the proofs of the
//! five guardian kinds, the hub's vouch, the cancel, and the evidence a
//! recovery control record carries so that any peer can re-check it.

use anyhow::{anyhow, bail, Result};
use bip39::{Language, Mnemonic};
use ed25519_dalek::{Signature, Signer, SigningKey};
use hkdf::Hkdf;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use zeroize::Zeroizing;

use crate::control::is_pubkey_hex;
use crate::wire::{
    check_sig, signed_record_hash, write_sorted_str_vec, write_str, write_u32_le, write_u64_le,
};
use crate::{
    verify_control_chain, verify_webauthn_assertion, webauthn_challenge, ControlChain,
    ControlRecord, PasskeyCredential, SubkeyCert, WebAuthnAssertion,
};

/// The shortest waiting period a policy may carry: one day.
pub const MIN_WAIT_SECONDS: u64 = 86_400;
/// Hubs refuse more than this many open requests for one identity.
pub const MAX_OPEN_REQUESTS: usize = 3;
/// A request expires this long after its wait has ended: 14 days.
pub const REQUEST_EXPIRY_SECONDS: u64 = 14 * 86_400;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FactorKind {
    Phrase,
    Totp,
    Passkey,
    Friend,
    Admin,
}

impl FactorKind {
    pub fn as_str(self) -> &'static str {
        match self {
            FactorKind::Phrase => "phrase",
            FactorKind::Totp => "totp",
            FactorKind::Passkey => "passkey",
            FactorKind::Friend => "friend",
            FactorKind::Admin => "admin",
        }
    }
}

/// A home hub named in a policy: where to find it and the key whose vouch
/// counts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicyHub {
    pub url: String,
    pub hub_pubkey: String,
}

/// One guardian. `public_data` by kind:
/// - `phrase`: `[phrase_ed25519_pubkey_hex, phrase_x25519_pubkey_hex]`
/// - `totp`: empty (the secret lives at every home hub)
/// - `passkey`: one [`PasskeyCredential::to_datum`] per hub it is registered at
/// - `friend`: `[SHA-256(salt || friend_id)]`, see [`friend_commitment`]
/// - `admin`: empty, `admin_hub` names the hub whose admin decides
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Factor {
    pub factor_id: String,
    pub kind: FactorKind,
    #[serde(default)]
    pub admin_hub: Option<String>,
    #[serde(default)]
    pub public_data: Vec<String>,
}

/// `SHA-256(salt || friend_id)` as lowercase hex, `salt` the raw bytes of the
/// hex salt and `friend_id` the 32 raw bytes of the friend's identity id.
pub fn friend_commitment(salt_hex: &str, friend_id_hex: &str) -> Result<String> {
    let salt = hex::decode(salt_hex).map_err(|_| anyhow!("salt is not hex"))?;
    let id = hex::decode(friend_id_hex).map_err(|_| anyhow!("friend id is not hex"))?;
    let mut hasher = Sha256::new();
    hasher.update(&salt);
    hasher.update(&id);
    Ok(hex::encode(hasher.finalize()))
}

/// The recovery policy, signed by the controller key of era `control_seq`.
/// Tag `wavvon/recovery-policy/v1\0`. Highest `sequence` wins.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryPolicy {
    pub identity_id: String,
    pub control_seq: u64,
    pub sequence: u64,
    pub threshold: u32,
    pub wait_seconds: u64,
    pub home_hubs: Vec<PolicyHub>,
    pub factors: Vec<Factor>,
    pub issued_at: u64,
    pub signature: String,
}

impl RecoveryPolicy {
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes(
        identity_id: &str,
        control_seq: u64,
        sequence: u64,
        threshold: u32,
        wait_seconds: u64,
        home_hubs: &[PolicyHub],
        factors: &[Factor],
        issued_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/recovery-policy/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_u64_le(&mut buf, control_seq);
        write_u64_le(&mut buf, sequence);
        write_u32_le(&mut buf, threshold);
        write_u64_le(&mut buf, wait_seconds);
        let mut hubs: Vec<&PolicyHub> = home_hubs.iter().collect();
        hubs.sort_by(|a, b| a.hub_pubkey.cmp(&b.hub_pubkey));
        write_u32_le(&mut buf, hubs.len() as u32);
        for hub in hubs {
            write_str(&mut buf, &hub.url);
            write_str(&mut buf, &hub.hub_pubkey);
        }
        let mut sorted: Vec<&Factor> = factors.iter().collect();
        sorted.sort_by(|a, b| a.factor_id.cmp(&b.factor_id));
        write_u32_le(&mut buf, sorted.len() as u32);
        for f in sorted {
            write_str(&mut buf, &f.factor_id);
            write_str(&mut buf, f.kind.as_str());
            match &f.admin_hub {
                Some(h) => {
                    buf.push(1);
                    write_str(&mut buf, h);
                }
                None => buf.push(0),
            }
            write_sorted_str_vec(&mut buf, &f.public_data);
        }
        write_u64_le(&mut buf, issued_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            self.control_seq,
            self.sequence,
            self.threshold,
            self.wait_seconds,
            &self.home_hubs,
            &self.factors,
            self.issued_at,
        )
    }

    pub fn record_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }

    pub fn verify_signature(&self, controller_pubkey: &str) -> Result<()> {
        check_sig(controller_pubkey, &self.to_signing_bytes(), &self.signature)
    }

    pub fn factor(&self, factor_id: &str) -> Option<&Factor> {
        self.factors.iter().find(|f| f.factor_id == factor_id)
    }

    pub fn has_hub(&self, hub_pubkey: &str) -> bool {
        self.home_hubs.iter().any(|h| h.hub_pubkey == hub_pubkey)
    }

    /// The rules every hub applies on PUT and every client before signing:
    /// at least 1 factor, K in `1..=factors`, a wait of at least a day and well
    /// formed factor data. A policy one home hub could complete by itself is
    /// valid, and the user is warned: see [`RecoveryPolicy::hub_alone`].
    pub fn validate(&self) -> Result<()> {
        if self.factors.is_empty() {
            bail!("a policy needs at least 1 guardian");
        }
        if self.threshold < 1 || self.threshold as usize > self.factors.len() {
            bail!("the threshold must be between 1 and the number of guardians");
        }
        if self.wait_seconds < MIN_WAIT_SECONDS {
            bail!("the waiting period is at least one day");
        }
        if self.home_hubs.is_empty() {
            bail!("a policy names at least one home hub");
        }
        let mut hubs = HashSet::new();
        for hub in &self.home_hubs {
            if !is_pubkey_hex(&hub.hub_pubkey) || !hubs.insert(hub.hub_pubkey.as_str()) {
                bail!("home hub keys must be distinct 64 hex strings");
            }
        }
        let mut ids = HashSet::new();
        for f in &self.factors {
            if f.factor_id.is_empty() || !ids.insert(f.factor_id.as_str()) {
                bail!("factor ids must be distinct and non-empty");
            }
            self.validate_factor(f)?;
        }
        Ok(())
    }

    /// The first home hub that could prove `needed` guardians by itself: a hub
    /// produces every TOTP attestation and its own admin factors.
    fn hub_proving(&self, needed: usize) -> Option<&PolicyHub> {
        self.home_hubs.iter().find(|hub| {
            let own = self.factors.iter().filter(|f| match f.kind {
                FactorKind::Totp => true,
                FactorKind::Admin => f.admin_hub.as_deref() == Some(hub.hub_pubkey.as_str()),
                _ => false,
            });
            own.count() >= needed
        })
    }

    /// The home hub whose operator could complete a recovery alone, if any.
    /// Allowed, and what a client warns about before signing.
    pub fn hub_alone(&self) -> Option<&PolicyHub> {
        self.hub_proving(self.threshold as usize)
    }

    /// Whether a recovery that proves every guardian can no longer be
    /// cancelled. Not with a single guardian, nor when one hub could prove them
    /// all: the cancel is then the only thing that stops a theft.
    pub fn locks_when_all_proven(&self) -> bool {
        self.factors.len() >= 2 && self.hub_proving(self.factors.len()).is_none()
    }

    fn validate_factor(&self, f: &Factor) -> Result<()> {
        if f.kind != FactorKind::Admin && f.admin_hub.is_some() {
            bail!("only an admin guardian names a hub");
        }
        match f.kind {
            FactorKind::Phrase => {
                if f.public_data.len() != 2 || !f.public_data.iter().all(|k| is_pubkey_hex(k)) {
                    bail!("a phrase guardian carries its two public keys");
                }
            }
            FactorKind::Totp => {
                if !f.public_data.is_empty() {
                    bail!("a TOTP guardian carries no public data");
                }
            }
            FactorKind::Passkey => {
                if f.public_data.is_empty() {
                    bail!("a passkey guardian carries at least one credential");
                }
                let mut at = HashSet::new();
                for datum in &f.public_data {
                    let cred = PasskeyCredential::from_datum(datum)?;
                    if !self.has_hub(&cred.hub_pubkey) || !at.insert(cred.hub_pubkey) {
                        bail!("a passkey has one credential per home hub");
                    }
                }
            }
            FactorKind::Friend => {
                if f.public_data.len() != 1 || !is_pubkey_hex(&f.public_data[0]) {
                    bail!("a friend guardian carries one commitment");
                }
            }
            FactorKind::Admin => {
                let hub = f
                    .admin_hub
                    .as_deref()
                    .ok_or_else(|| anyhow!("an admin guardian names a home hub"))?;
                if !self.has_hub(hub) || !f.public_data.is_empty() {
                    bail!("an admin guardian is the admin of one of the home hubs");
                }
            }
        }
        Ok(())
    }
}

/// Opens a recovery: signed by the **new** controller key. Tag
/// `wavvon/recovery-request/v2\0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryRequest {
    pub identity_id: String,
    pub request_id: String,
    /// Key of the home hub the request runs at.
    pub running_hub: String,
    pub based_on_seq: u64,
    pub policy_hash: String,
    pub home_hubs_hash: String,
    pub new_controller: String,
    pub new_subkey: String,
    pub device_label: String,
    pub opened_at: u64,
    pub signature: String,
}

impl RecoveryRequest {
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes(
        identity_id: &str,
        request_id: &str,
        running_hub: &str,
        based_on_seq: u64,
        policy_hash: &str,
        home_hubs_hash: &str,
        new_controller: &str,
        new_subkey: &str,
        device_label: &str,
        opened_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/recovery-request/v2\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, request_id);
        write_str(&mut buf, running_hub);
        write_u64_le(&mut buf, based_on_seq);
        write_str(&mut buf, policy_hash);
        write_str(&mut buf, home_hubs_hash);
        write_str(&mut buf, new_controller);
        write_str(&mut buf, new_subkey);
        write_str(&mut buf, device_label);
        write_u64_le(&mut buf, opened_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            &self.request_id,
            &self.running_hub,
            self.based_on_seq,
            &self.policy_hash,
            &self.home_hubs_hash,
            &self.new_controller,
            &self.new_subkey,
            &self.device_label,
            self.opened_at,
        )
    }

    pub fn verify(&self) -> Result<()> {
        check_sig(
            &self.new_controller,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }

    /// What every proof and vouch refers to.
    pub fn request_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }

    /// The WebAuthn challenge of a passkey guardian.
    pub fn webauthn_challenge(&self) -> [u8; 32] {
        webauthn_challenge(&self.to_signing_bytes())
    }
}

/// A hub's signed word that a TOTP code or an admin decision was good. Tag
/// `wavvon/factor-attestation/v1\0`, signed by the hub key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FactorAttestation {
    pub identity_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub kind: FactorKind,
    pub hub_pubkey: String,
    pub attested_at: u64,
    pub signature: String,
}

impl FactorAttestation {
    pub fn signing_bytes(
        identity_id: &str,
        request_hash: &str,
        factor_id: &str,
        kind: FactorKind,
        hub_pubkey: &str,
        attested_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/factor-attestation/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, request_hash);
        write_str(&mut buf, factor_id);
        write_str(&mut buf, kind.as_str());
        write_str(&mut buf, hub_pubkey);
        write_u64_le(&mut buf, attested_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            &self.request_hash,
            &self.factor_id,
            self.kind,
            &self.hub_pubkey,
            self.attested_at,
        )
    }

    pub fn verify(&self) -> Result<()> {
        if !matches!(self.kind, FactorKind::Totp | FactorKind::Admin) {
            bail!("only TOTP and admin factors are hub attestations");
        }
        check_sig(&self.hub_pubkey, &self.to_signing_bytes(), &self.signature)
    }

    pub fn record_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }
}

/// What a friend signs to accept the guardian role before the master may name
/// them. Tag `wavvon/guardian-acceptance/v1\0`, signed by one of the friend's
/// device subkeys; the friend id is the cert's identity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianAcceptance {
    /// The identity that wants the friend as a guardian.
    pub identity_id: String,
    pub friend_id: String,
    pub accepted_at: u64,
    pub signer_pubkey: String,
    pub signer_cert: SubkeyCert,
    /// The friend's control chain, so a peer can check the cert is live.
    pub signer_chain: Vec<ControlRecord>,
    pub signature: String,
}

impl GuardianAcceptance {
    pub fn signing_bytes(identity_id: &str, friend_id: &str, accepted_at: u64) -> Vec<u8> {
        let mut buf = b"wavvon/guardian-acceptance/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, friend_id);
        write_u64_le(&mut buf, accepted_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(&self.identity_id, &self.friend_id, self.accepted_at)
    }

    pub fn verify(&self) -> Result<()> {
        verify_friend_signature(
            &self.friend_id,
            &self.signer_pubkey,
            &self.signer_cert,
            &self.signer_chain,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}

fn verify_friend_signature(
    friend_id: &str,
    signer_pubkey: &str,
    cert: &SubkeyCert,
    chain: &[ControlRecord],
    signing_bytes: &[u8],
    signature: &str,
) -> Result<()> {
    if cert.identity_id != friend_id || cert.subkey_pubkey != signer_pubkey {
        bail!("the cert is not the friend's, or not the signer's");
    }
    let chain = verify_control_chain(friend_id, chain)?;
    chain.verify_cert(cert)?;
    check_sig(signer_pubkey, signing_bytes, signature)
}

/// A friend's approval of one request. Tag `wavvon/guardian-approval/v1\0`,
/// signed by one of the friend's device subkeys.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardianApproval {
    pub identity_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub salt: String,
    pub approved_at: u64,
    pub signer_pubkey: String,
    /// Its `identity_id` is the friend: the approval reveals salt and id.
    pub signer_cert: SubkeyCert,
    pub signer_chain: Vec<ControlRecord>,
    pub signature: String,
}

impl GuardianApproval {
    pub fn signing_bytes(
        identity_id: &str,
        request_hash: &str,
        factor_id: &str,
        salt: &str,
        approved_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/guardian-approval/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, request_hash);
        write_str(&mut buf, factor_id);
        write_str(&mut buf, salt);
        write_u64_le(&mut buf, approved_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            &self.request_hash,
            &self.factor_id,
            &self.salt,
            self.approved_at,
        )
    }

    pub fn friend_id(&self) -> &str {
        &self.signer_cert.identity_id
    }

    /// Checks the signature and chain, and that the revealed salt and id match
    /// the policy's commitment.
    pub fn verify(&self, commitment: &str) -> Result<()> {
        if friend_commitment(&self.salt, self.friend_id())? != commitment {
            bail!("the approval does not match the guardian commitment");
        }
        verify_friend_signature(
            self.friend_id(),
            &self.signer_pubkey,
            &self.signer_cert,
            &self.signer_chain,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }

    pub fn record_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }
}

/// A home hub's visible vouch: K factors proven, the wait elapsed. Tag
/// `wavvon/recovery-vouch/v1\0`, signed by the hub key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryVouch {
    pub hub_pubkey: String,
    pub request_hash: String,
    pub factor_ids: Vec<String>,
    pub opened_at: u64,
    pub vouched_at: u64,
    pub signature: String,
}

impl RecoveryVouch {
    pub fn signing_bytes(
        hub_pubkey: &str,
        request_hash: &str,
        factor_ids: &[String],
        opened_at: u64,
        vouched_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/recovery-vouch/v1\0".to_vec();
        write_str(&mut buf, hub_pubkey);
        write_str(&mut buf, request_hash);
        write_sorted_str_vec(&mut buf, factor_ids);
        write_u64_le(&mut buf, opened_at);
        write_u64_le(&mut buf, vouched_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.hub_pubkey,
            &self.request_hash,
            &self.factor_ids,
            self.opened_at,
            self.vouched_at,
        )
    }

    pub fn verify_signature(&self) -> Result<()> {
        check_sig(&self.hub_pubkey, &self.to_signing_bytes(), &self.signature)
    }

    pub fn record_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }
}

/// The master stops a recovery. Tag `wavvon/recovery-cancel/v1\0`, signed by
/// the head's controller key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryCancel {
    pub identity_id: String,
    pub request_hash: String,
    pub cancelled_at: u64,
    pub signature: String,
}

impl RecoveryCancel {
    pub fn signing_bytes(identity_id: &str, request_hash: &str, cancelled_at: u64) -> Vec<u8> {
        let mut buf = b"wavvon/recovery-cancel/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, request_hash);
        write_u64_le(&mut buf, cancelled_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(&self.identity_id, &self.request_hash, self.cancelled_at)
    }

    /// Signed by the controller key of the chain's head: only the master cancels.
    pub fn verify(&self, chain: &ControlChain) -> Result<()> {
        if self.identity_id != chain.identity_id() {
            bail!("cancel is for another identity");
        }
        check_sig(
            chain.head_controller(),
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}

/// What the phrase key signs: tag `wavvon/recovery-phrase-proof/v1\0`, the
/// request hash and the factor id.
pub fn phrase_proof_signing_bytes(request_hash: &str, factor_id: &str) -> Vec<u8> {
    let mut buf = b"wavvon/recovery-phrase-proof/v1\0".to_vec();
    write_str(&mut buf, request_hash);
    write_str(&mut buf, factor_id);
    buf
}

/// What the new controller key signs with an authenticator code: tag
/// `wavvon/recovery-totp-code/v1\0`, the request hash, the factor id and the
/// code. Only the device that opened the request can spend its tries.
pub fn totp_code_signing_bytes(request_hash: &str, factor_id: &str, code: &str) -> Vec<u8> {
    let mut buf = b"wavvon/recovery-totp-code/v1\0".to_vec();
    write_str(&mut buf, request_hash);
    write_str(&mut buf, factor_id);
    write_str(&mut buf, code);
    buf
}

/// A proof of one factor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FactorProof {
    Phrase {
        factor_id: String,
        signature: String,
    },
    Totp {
        attestation: FactorAttestation,
    },
    Admin {
        attestation: FactorAttestation,
    },
    Passkey {
        factor_id: String,
        hub_pubkey: String,
        assertion: WebAuthnAssertion,
    },
    Friend {
        factor_id: String,
        approval: Box<GuardianApproval>,
    },
}

impl FactorProof {
    pub fn factor_id(&self) -> &str {
        match self {
            FactorProof::Phrase { factor_id, .. }
            | FactorProof::Passkey { factor_id, .. }
            | FactorProof::Friend { factor_id, .. } => factor_id,
            FactorProof::Totp { attestation } | FactorProof::Admin { attestation } => {
                &attestation.factor_id
            }
        }
    }

    /// A stable digest the evidence hash binds, lowercase hex SHA-256.
    pub fn digest(&self) -> Result<String> {
        let mut buf = Vec::new();
        match self {
            FactorProof::Phrase {
                factor_id,
                signature,
            } => {
                buf.push(1);
                write_str(&mut buf, factor_id);
                write_str(&mut buf, signature);
            }
            FactorProof::Totp { attestation } => {
                buf.push(2);
                write_str(&mut buf, &attestation.record_hash()?);
            }
            FactorProof::Admin { attestation } => {
                buf.push(3);
                write_str(&mut buf, &attestation.record_hash()?);
            }
            FactorProof::Passkey {
                factor_id,
                hub_pubkey,
                assertion,
            } => {
                buf.push(4);
                write_str(&mut buf, factor_id);
                write_str(&mut buf, hub_pubkey);
                buf.extend_from_slice(&assertion.digest_bytes());
            }
            FactorProof::Friend {
                factor_id,
                approval,
            } => {
                buf.push(5);
                write_str(&mut buf, factor_id);
                write_str(&mut buf, &approval.record_hash()?);
            }
        }
        Ok(hex::encode(Sha256::digest(&buf)))
    }

    /// Checks the proof against the policy's factor, for one request.
    /// `vouching_hub` is the hub whose vouch it supports: it signs every TOTP
    /// attestation.
    pub fn verify(
        &self,
        request: &RecoveryRequest,
        request_hash: &str,
        policy: &RecoveryPolicy,
        vouching_hub: &str,
    ) -> Result<()> {
        let factor = policy
            .factor(self.factor_id())
            .ok_or_else(|| anyhow!("proof for a factor not in the policy"))?;
        match self {
            FactorProof::Phrase {
                factor_id,
                signature,
            } => {
                expect_kind(factor, FactorKind::Phrase)?;
                check_sig(
                    &factor.public_data[0],
                    &phrase_proof_signing_bytes(request_hash, factor_id),
                    signature,
                )
            }
            FactorProof::Totp { attestation } | FactorProof::Admin { attestation } => {
                let (kind, expected_hub) = match self {
                    FactorProof::Totp { .. } => (FactorKind::Totp, vouching_hub),
                    _ => (
                        FactorKind::Admin,
                        factor.admin_hub.as_deref().unwrap_or_default(),
                    ),
                };
                expect_kind(factor, kind)?;
                if attestation.kind != kind
                    || attestation.request_hash != request_hash
                    || attestation.identity_id != request.identity_id
                    || attestation.hub_pubkey != expected_hub
                {
                    bail!("attestation is for another request or another hub");
                }
                attestation.verify()
            }
            FactorProof::Passkey {
                hub_pubkey,
                assertion,
                ..
            } => {
                expect_kind(factor, FactorKind::Passkey)?;
                let credential = factor
                    .public_data
                    .iter()
                    .filter_map(|d| PasskeyCredential::from_datum(d).ok())
                    .find(|c| &c.hub_pubkey == hub_pubkey)
                    .ok_or_else(|| anyhow!("no credential registered at that hub"))?;
                verify_webauthn_assertion(&credential, &request.webauthn_challenge(), assertion)
            }
            FactorProof::Friend { approval, .. } => {
                expect_kind(factor, FactorKind::Friend)?;
                if approval.identity_id != request.identity_id
                    || approval.request_hash != request_hash
                    || approval.factor_id != factor.factor_id
                {
                    bail!("approval is for another request");
                }
                approval.verify(&factor.public_data[0])
            }
        }
    }
}

fn expect_kind(factor: &Factor, kind: FactorKind) -> Result<()> {
    if factor.kind != kind {
        bail!("proof kind does not match the factor");
    }
    Ok(())
}

/// Everything a peer needs to re-check a recovery. Rides beside the recovery
/// [`ControlRecord`]; the record's `evidence_hash` binds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryEvidence {
    pub request: RecoveryRequest,
    /// The policy the request was made against (alive in the previous era).
    pub policy: RecoveryPolicy,
    pub proofs: Vec<FactorProof>,
    pub vouch: RecoveryVouch,
}

impl RecoveryEvidence {
    /// Tag `wavvon/recovery-evidence/v1\0`, then the hashes of the request, the
    /// policy and the vouch and the sorted digests of the proofs.
    pub fn hash(&self) -> Result<String> {
        let mut buf = b"wavvon/recovery-evidence/v1\0".to_vec();
        write_str(&mut buf, &self.request.request_hash()?);
        write_str(&mut buf, &self.policy.record_hash()?);
        write_str(&mut buf, &self.vouch.record_hash()?);
        let digests: Result<Vec<String>> = self.proofs.iter().map(|p| p.digest()).collect();
        write_sorted_str_vec(&mut buf, &digests?);
        Ok(hex::encode(Sha256::digest(&buf)))
    }

    /// Checks a recovery record against the chain it extends (`prev`).
    pub fn verify(&self, record: &ControlRecord, prev: &ControlChain) -> Result<()> {
        if self.hash()? != record.evidence_hash {
            bail!("evidence does not match the record's evidence_hash");
        }
        let request = &self.request;
        request.verify()?;
        if request.identity_id != record.identity_id
            || request.new_controller != record.controller_pubkey
            || request.new_subkey != record.controller_subkey
            || request.based_on_seq != prev.sequence()
        {
            bail!("request does not match the record");
        }
        let policy = &self.policy;
        let policy_hash = policy.record_hash()?;
        if policy.identity_id != record.identity_id || request.policy_hash != policy_hash {
            bail!("policy is not the one the request was made against");
        }
        let mut carried = record.carried_records.clone();
        carried.sort();
        let mut expected = vec![request.home_hubs_hash.clone(), policy_hash.clone()];
        expected.sort();
        if carried != expected {
            bail!("a recovery carries exactly the home hub list and the policy it used");
        }
        policy.validate()?;
        prev.verify_controller_signature(
            policy.control_seq,
            &policy.to_signing_bytes(),
            &policy.signature,
        )?;
        if !prev.anchors_policy(&policy_hash) {
            bail!("the record the recovery extends does not carry that policy");
        }

        let request_hash = request.request_hash()?;
        let vouch = &self.vouch;
        if !policy.has_hub(&vouch.hub_pubkey) || vouch.hub_pubkey != request.running_hub {
            bail!("the vouch is not from the hub the request ran at");
        }
        vouch.verify_signature()?;
        if vouch.request_hash != request_hash || vouch.opened_at != request.opened_at {
            bail!("vouch is for another request");
        }
        if vouch.vouched_at < vouch.opened_at.saturating_add(policy.wait_seconds)
            || record.issued_at < vouch.vouched_at
        {
            bail!("the waiting period had not elapsed");
        }
        let vouched: HashSet<&str> = vouch.factor_ids.iter().map(String::as_str).collect();
        if vouched.len() != vouch.factor_ids.len() || vouched.len() < policy.threshold as usize {
            bail!("the vouch names fewer than K distinct factors");
        }
        let mut proven = HashSet::new();
        for proof in &self.proofs {
            if !proven.insert(proof.factor_id()) {
                bail!("two proofs for one factor");
            }
            proof.verify(request, &request_hash, policy, &vouch.hub_pubkey)?;
        }
        if !vouched.iter().all(|id| proven.contains(id)) {
            bail!("a vouched factor has no proof");
        }
        Ok(())
    }
}

const PHRASE_ED_INFO: &[u8] = b"wavvon/recovery-phrase/v1";
const PHRASE_DH_INFO: &[u8] = b"wavvon/recovery-phrase-dh/v1";

/// The recovery phrase guardian: 24 BIP39 words, generated when the user adds
/// the guardian (never at identity creation). It derives an Ed25519 key and an
/// X25519 key and nothing else; regenerating it makes the old words worthless.
pub struct RecoveryPhrase {
    entropy: Zeroizing<[u8; 32]>,
}

impl RecoveryPhrase {
    pub fn generate() -> Self {
        let mut entropy = Zeroizing::new([0u8; 32]);
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, entropy.as_mut());
        Self { entropy }
    }

    pub fn from_words(phrase: &str) -> Result<Self> {
        let mnemonic = Mnemonic::parse_in(Language::English, phrase)
            .map_err(|_| anyhow!("Invalid recovery phrase"))?;
        let bytes = Zeroizing::new(mnemonic.to_entropy());
        let entropy = <[u8; 32]>::try_from(bytes.as_slice())
            .map(Zeroizing::new)
            .map_err(|_| anyhow!("Recovery phrase must be 24 words"))?;
        Ok(Self { entropy })
    }

    /// Builds the phrase from raw entropy (for the wire vectors).
    pub fn from_entropy(entropy: [u8; 32]) -> Self {
        Self {
            entropy: Zeroizing::new(entropy),
        }
    }

    pub fn words(&self) -> Zeroizing<String> {
        let mnemonic = Mnemonic::from_entropy_in(Language::English, self.entropy.as_ref())
            .expect("32 bytes always make a mnemonic");
        Zeroizing::new(mnemonic.to_string())
    }

    fn derive(&self, info: &[u8]) -> Zeroizing<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, self.entropy.as_ref());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(info, okm.as_mut())
            .expect("a 32-byte HKDF output is valid");
        okm
    }

    fn ed_key(&self) -> SigningKey {
        SigningKey::from_bytes(&self.derive(PHRASE_ED_INFO))
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.ed_key().verifying_key().as_bytes())
    }

    pub fn dh_public_key_hex(&self) -> String {
        let secret = x25519_dalek::StaticSecret::from(*self.derive(PHRASE_DH_INFO));
        hex::encode(x25519_dalek::PublicKey::from(&secret).as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.ed_key().sign(message)
    }

    /// The proof for a request: a signature of [`phrase_proof_signing_bytes`].
    pub fn prove(&self, request_hash: &str, factor_id: &str) -> FactorProof {
        FactorProof::Phrase {
            factor_id: factor_id.to_string(),
            signature: hex::encode(
                self.sign(&phrase_proof_signing_bytes(request_hash, factor_id))
                    .to_bytes(),
            ),
        }
    }
}
