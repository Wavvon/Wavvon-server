//! The control chain (`docs/docs/identity-control.md` §4-§6): signed,
//! sequence-numbered, hash-linked records that say which controller key acts
//! for an identity id. The id is the public half of a one-time genesis key that
//! signs record 0 and is then destroyed.

use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};

use crate::wire::{check_sig, signed_record_hash, write_sorted_str_vec, write_str, write_u64_le};
use crate::{
    ControllerKey, DeviceSubkey, HomeHubList, Identity, RecoveryEvidence, RevocationEntry,
    SubkeyCert,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ControlKind {
    Genesis,
    Transfer,
    Recovery,
}

impl ControlKind {
    pub fn as_str(self) -> &'static str {
        match self {
            ControlKind::Genesis => "genesis",
            ControlKind::Transfer => "transfer",
            ControlKind::Recovery => "recovery",
        }
    }
}

pub(crate) fn is_pubkey_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// One record of the chain. Tag `wavvon/identity-control/v1\0`.
///
/// `evidence` rides beside a recovery record and is **not** part of the signing
/// bytes: `evidence_hash` binds it, so a peer can walk the chain and re-check
/// every recovery on its own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlRecord {
    pub identity_id: String,
    pub sequence: u64,
    /// Empty for genesis.
    pub prev_hash: String,
    pub kind: ControlKind,
    pub controller_pubkey: String,
    /// The master device's own subkey.
    pub controller_subkey: String,
    /// Subkeys carried into this era (a transfer carries every live one, a
    /// recovery none).
    #[serde(default)]
    pub carried_subkeys: Vec<String>,
    /// Hashes of the signed records carried into this era: the home hub list,
    /// the recovery policy and each device idle policy.
    #[serde(default)]
    pub carried_records: Vec<String>,
    pub issued_at: u64,
    /// Empty unless `kind` is `recovery`.
    #[serde(default)]
    pub evidence_hash: String,
    pub signature: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evidence: Option<RecoveryEvidence>,
}

impl ControlRecord {
    #[allow(clippy::too_many_arguments)]
    pub fn signing_bytes(
        identity_id: &str,
        sequence: u64,
        prev_hash: &str,
        kind: ControlKind,
        controller_pubkey: &str,
        controller_subkey: &str,
        carried_subkeys: &[String],
        carried_records: &[String],
        issued_at: u64,
        evidence_hash: &str,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/identity-control/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_u64_le(&mut buf, sequence);
        write_str(&mut buf, prev_hash);
        write_str(&mut buf, kind.as_str());
        write_str(&mut buf, controller_pubkey);
        write_str(&mut buf, controller_subkey);
        write_sorted_str_vec(&mut buf, carried_subkeys);
        write_sorted_str_vec(&mut buf, carried_records);
        write_u64_le(&mut buf, issued_at);
        write_str(&mut buf, evidence_hash);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            self.sequence,
            &self.prev_hash,
            self.kind,
            &self.controller_pubkey,
            &self.controller_subkey,
            &self.carried_subkeys,
            &self.carried_records,
            self.issued_at,
            &self.evidence_hash,
        )
    }

    /// `SHA-256(signing bytes || signature)`, lowercase hex. The next record's
    /// `prev_hash`.
    pub fn hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }

    #[allow(clippy::too_many_arguments)]
    fn unsigned(
        prev: Option<&ControlRecord>,
        identity_id: &str,
        kind: ControlKind,
        controller_pubkey: String,
        controller_subkey: String,
        carried_subkeys: Vec<String>,
        carried_records: Vec<String>,
        issued_at: u64,
        evidence: Option<RecoveryEvidence>,
    ) -> Result<Self> {
        let (sequence, prev_hash) = match prev {
            Some(p) => (p.sequence + 1, p.hash()?),
            None => (0, String::new()),
        };
        let evidence_hash = match &evidence {
            Some(e) => e.hash()?,
            None => String::new(),
        };
        Ok(Self {
            identity_id: identity_id.to_string(),
            sequence,
            prev_hash,
            kind,
            controller_pubkey,
            controller_subkey,
            carried_subkeys,
            carried_records,
            issued_at,
            evidence_hash,
            signature: String::new(),
            evidence,
        })
    }

    /// Record 0, signed by the genesis key (which the caller then drops).
    pub fn genesis(
        genesis_key: &Identity,
        controller_pubkey: &str,
        controller_subkey: &str,
        issued_at: u64,
    ) -> Result<Self> {
        let mut rec = Self::unsigned(
            None,
            &genesis_key.public_key_hex(),
            ControlKind::Genesis,
            controller_pubkey.to_string(),
            controller_subkey.to_string(),
            vec![],
            vec![],
            issued_at,
            None,
        )?;
        rec.signature = hex::encode(genesis_key.sign(&rec.to_signing_bytes()).to_bytes());
        Ok(rec)
    }

    /// A transfer, signed by the **outgoing** controller.
    #[allow(clippy::too_many_arguments)]
    pub fn transfer(
        prev: &ControlRecord,
        outgoing: &ControllerKey,
        new_controller_pubkey: &str,
        new_subkey: &str,
        carried_subkeys: Vec<String>,
        carried_records: Vec<String>,
        issued_at: u64,
    ) -> Result<Self> {
        let mut rec = Self::unsigned(
            Some(prev),
            &prev.identity_id,
            ControlKind::Transfer,
            new_controller_pubkey.to_string(),
            new_subkey.to_string(),
            carried_subkeys,
            carried_records,
            issued_at,
            None,
        )?;
        rec.signature = outgoing.sign_hex(&rec.to_signing_bytes());
        Ok(rec)
    }

    /// A recovery, signed by the **incoming** controller. Carries the home hub
    /// list and policy the request was made against, and no subkeys.
    pub fn recovery(
        prev: &ControlRecord,
        incoming: &ControllerKey,
        new_subkey: &str,
        evidence: RecoveryEvidence,
        issued_at: u64,
    ) -> Result<Self> {
        let carried = vec![
            evidence.request.home_hubs_hash.clone(),
            evidence.request.policy_hash.clone(),
        ];
        let mut rec = Self::unsigned(
            Some(prev),
            &prev.identity_id,
            ControlKind::Recovery,
            incoming.public_key_hex(),
            new_subkey.to_string(),
            vec![],
            carried,
            issued_at,
            Some(evidence),
        )?;
        rec.signature = incoming.sign_hex(&rec.to_signing_bytes());
        Ok(rec)
    }
}

/// What [`fork_winner`] decides for two records extending the same head.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkOutcome {
    /// Same record.
    Same,
    /// Keep the first, drop the second.
    KeepFirst,
    KeepSecond,
    /// Two transfers: possible only with a stolen controller key. The
    /// conversation is blocked until the user resolves it.
    Conflict,
}

/// The fork rule (identity-control.md §6): a recovery wins over a transfer,
/// two recoveries go to the lower record hash, and two transfers are an
/// identity conflict. Both must extend the same head.
pub fn fork_winner(a: &ControlRecord, b: &ControlRecord) -> Result<ForkOutcome> {
    if a.identity_id != b.identity_id || a.sequence != b.sequence || a.prev_hash != b.prev_hash {
        bail!("records do not extend the same head");
    }
    let (ha, hb) = (a.hash()?, b.hash()?);
    if ha == hb {
        return Ok(ForkOutcome::Same);
    }
    let recovery = |r: &ControlRecord| r.kind == ControlKind::Recovery;
    Ok(match (recovery(a), recovery(b)) {
        (false, false) => ForkOutcome::Conflict,
        (true, false) => ForkOutcome::KeepFirst,
        (false, true) => ForkOutcome::KeepSecond,
        (true, true) if ha < hb => ForkOutcome::KeepFirst,
        (true, true) => ForkOutcome::KeepSecond,
    })
}

/// A verified chain, `records[i].sequence == i`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlChain {
    identity_id: String,
    records: Vec<ControlRecord>,
}

/// Verifies a whole chain: genesis against the id, each record's `prev_hash`,
/// each transfer against the previous controller, each recovery against its
/// evidence (§6).
pub fn verify_control_chain(identity_id: &str, records: &[ControlRecord]) -> Result<ControlChain> {
    let (first, rest) = records
        .split_first()
        .ok_or_else(|| anyhow!("an empty chain"))?;
    let mut chain = ControlChain::from_genesis(first.clone())?;
    if chain.identity_id != identity_id {
        bail!("chain is for another identity");
    }
    for rec in rest {
        chain.push(rec.clone())?;
    }
    Ok(chain)
}

impl ControlChain {
    pub fn from_genesis(genesis: ControlRecord) -> Result<Self> {
        if genesis.kind != ControlKind::Genesis
            || genesis.sequence != 0
            || !genesis.prev_hash.is_empty()
            || !genesis.carried_subkeys.is_empty()
            || !genesis.carried_records.is_empty()
            || !genesis.evidence_hash.is_empty()
            || genesis.evidence.is_some()
        {
            bail!("malformed genesis record");
        }
        if !is_pubkey_hex(&genesis.identity_id)
            || !is_pubkey_hex(&genesis.controller_pubkey)
            || !is_pubkey_hex(&genesis.controller_subkey)
        {
            bail!("genesis keys must be 64 lowercase hex characters");
        }
        if genesis.controller_pubkey == genesis.identity_id {
            bail!("the controller key must not be the genesis key");
        }
        check_sig(
            &genesis.identity_id,
            &genesis.to_signing_bytes(),
            &genesis.signature,
        )
        .map_err(|_| anyhow!("genesis is not signed by the identity id"))?;
        Ok(Self {
            identity_id: genesis.identity_id.clone(),
            records: vec![genesis],
        })
    }

    /// Appends the next record after checking it against the head.
    pub fn push(&mut self, rec: ControlRecord) -> Result<()> {
        let head = self.head();
        if rec.identity_id != self.identity_id {
            bail!("record is for another identity");
        }
        if rec.sequence != head.sequence + 1 {
            bail!("record {} does not follow {}", rec.sequence, head.sequence);
        }
        if rec.prev_hash != head.hash()? {
            bail!("prev_hash does not match the head");
        }
        if !is_pubkey_hex(&rec.controller_pubkey) || !is_pubkey_hex(&rec.controller_subkey) {
            bail!("keys must be 64 lowercase hex characters");
        }
        if self
            .records
            .iter()
            .any(|r| r.controller_pubkey == rec.controller_pubkey)
        {
            bail!("a controller key is never reused");
        }
        let sb = rec.to_signing_bytes();
        match rec.kind {
            ControlKind::Genesis => bail!("genesis is only record 0"),
            ControlKind::Transfer => {
                if !rec.evidence_hash.is_empty() || rec.evidence.is_some() {
                    bail!("a transfer carries no evidence");
                }
                check_sig(&head.controller_pubkey, &sb, &rec.signature)
                    .map_err(|_| anyhow!("transfer is not signed by the outgoing controller"))?;
                if !rec.carried_subkeys.contains(&rec.controller_subkey)
                    || !rec.carried_subkeys.contains(&head.controller_subkey)
                {
                    bail!("a transfer keeps the new and the old master device linked");
                }
            }
            ControlKind::Recovery => {
                if !rec.carried_subkeys.is_empty() {
                    bail!("a recovery carries no subkeys");
                }
                check_sig(&rec.controller_pubkey, &sb, &rec.signature)
                    .map_err(|_| anyhow!("recovery is not signed by the incoming controller"))?;
                let evidence = rec
                    .evidence
                    .as_ref()
                    .ok_or_else(|| anyhow!("a recovery needs its evidence"))?;
                evidence.verify(&rec, self)?;
            }
        }
        self.records.push(rec);
        Ok(())
    }

    pub fn identity_id(&self) -> &str {
        &self.identity_id
    }

    pub fn records(&self) -> &[ControlRecord] {
        &self.records
    }

    pub fn head(&self) -> &ControlRecord {
        self.records.last().expect("a chain has a genesis")
    }

    /// The identity's control sequence.
    pub fn sequence(&self) -> u64 {
        self.head().sequence
    }

    pub fn head_hash(&self) -> Result<String> {
        self.head().hash()
    }

    /// The controller key of the era that began at record `seq`.
    pub fn controller_at(&self, seq: u64) -> Option<&str> {
        self.records
            .get(seq as usize)
            .map(|r| r.controller_pubkey.as_str())
    }

    pub fn head_controller(&self) -> &str {
        &self.head().controller_pubkey
    }

    /// A signature by the controller key of era `control_seq`, with no
    /// liveness check.
    pub fn verify_controller_signature(
        &self,
        control_seq: u64,
        signing_bytes: &[u8],
        signature_hex: &str,
    ) -> Result<()> {
        let controller = self
            .controller_at(control_seq)
            .ok_or_else(|| anyhow!("no such era {control_seq}"))?;
        check_sig(controller, signing_bytes, signature_hex)
    }

    /// The validity rule for a signed record that is not a subkey: signed by
    /// the controller of `control_seq`, and that era is the head's or the head
    /// carries the record by hash.
    pub fn verify_signed_record(
        &self,
        control_seq: u64,
        signing_bytes: &[u8],
        signature_hex: &str,
        record_hash: &str,
    ) -> Result<()> {
        self.verify_controller_signature(control_seq, signing_bytes, signature_hex)?;
        if !self.is_live_record(control_seq, record_hash) {
            bail!("record is from an older era and the head does not carry it");
        }
        Ok(())
    }

    pub fn is_live_record(&self, control_seq: u64, record_hash: &str) -> bool {
        let head = self.head();
        control_seq == head.sequence || head.carried_records.iter().any(|h| h == record_hash)
    }

    /// The policy a recovery off this chain may use: one the head carries by
    /// hash. A policy that is only signed in the current era does not count,
    /// since whoever holds the controller key can sign one at any time.
    pub fn anchors_policy(&self, policy_hash: &str) -> bool {
        self.head().carried_records.iter().any(|h| h == policy_hash)
    }

    pub fn is_live_subkey(&self, control_seq: u64, subkey_pubkey: &str) -> bool {
        let head = self.head();
        control_seq == head.sequence || head.carried_subkeys.iter().any(|s| s == subkey_pubkey)
    }

    /// A device cert: for this identity, signed by the controller of its era,
    /// and live at the head. `not_after` is the caller's, it needs the clock.
    pub fn verify_cert(&self, cert: &SubkeyCert) -> Result<()> {
        if cert.identity_id != self.identity_id {
            bail!("cert is for another identity");
        }
        self.verify_controller_signature(
            cert.control_seq,
            &cert.to_signing_bytes(),
            &cert.signature,
        )
        .map_err(|_| anyhow!("cert is not signed by its era's controller"))?;
        if !self.is_live_subkey(cert.control_seq, &cert.subkey_pubkey) {
            bail!("cert is from an older era and the head does not carry it");
        }
        Ok(())
    }

    pub fn verify_home_hub_list(&self, list: &HomeHubList) -> Result<()> {
        if list.identity_id != self.identity_id {
            bail!("home hub list is for another identity");
        }
        self.verify_signed_record(
            list.control_seq,
            &list.to_signing_bytes(),
            &list.signature,
            &list.record_hash()?,
        )
    }

    /// An unlink is only good in the era it was signed in.
    pub fn verify_revocation(&self, entry: &RevocationEntry) -> Result<()> {
        if entry.identity_id != self.identity_id {
            bail!("revocation is for another identity");
        }
        if entry.control_seq != self.sequence() {
            bail!("revocation is from an older era");
        }
        // Only the shape: a cert a hub never saw is still revoked there, so
        // that a device unlinked everywhere is refused by every home hub.
        let is_key = entry.subkey_pubkey.len() == 64
            && entry
                .subkey_pubkey
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if !is_key {
            bail!("subkey_pubkey must be a public key: 64 lowercase hex");
        }
        self.verify_controller_signature(
            entry.control_seq,
            &entry.to_signing_bytes(),
            &entry.signature,
        )
    }
}

/// Which of two verified chains of one identity to act under: the longer one
/// when one extends the other, else what [`fork_winner`] says where they part,
/// whatever their length. On a conflict the first stays.
pub fn preferred_chain(held: ControlChain, other: ControlChain) -> ControlChain {
    let split = held
        .records
        .iter()
        .zip(&other.records)
        .find(|(a, b)| a.hash().ok() != b.hash().ok());
    let take_other = match split {
        Some((a, b)) => matches!(fork_winner(a, b), Ok(ForkOutcome::KeepSecond)),
        None => other.sequence() > held.sequence(),
    };
    if take_other {
        other
    } else {
        held
    }
}

/// What a peer remembers of an identity: the highest control sequence seen
/// and the head hash there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlPin {
    pub identity_id: String,
    pub sequence: u64,
    pub head_hash: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinVerdict {
    Same,
    Advances,
    /// Not a continuation of the pinned head: settle it with [`preferred_chain`].
    Fork,
}

impl ControlPin {
    pub fn of(chain: &ControlChain) -> Result<Self> {
        Ok(Self {
            identity_id: chain.identity_id.clone(),
            sequence: chain.sequence(),
            head_hash: chain.head_hash()?,
        })
    }

    /// Refuses a chain below the pinned sequence (a hub behind or hiding),
    /// unless it holds a recovery: that one may have replaced a longer branch,
    /// so it is a fork to settle against the chain the pin was taken from.
    pub fn check(&self, chain: &ControlChain) -> Result<PinVerdict> {
        if chain.identity_id != self.identity_id {
            bail!("chain is for another identity");
        }
        let seq = chain.sequence();
        if seq < self.sequence {
            if chain
                .records
                .iter()
                .any(|r| r.kind == ControlKind::Recovery)
            {
                return Ok(PinVerdict::Fork);
            }
            bail!(
                "rollback: head {} is below the pinned {}",
                seq,
                self.sequence
            );
        }
        if chain.records[self.sequence as usize].hash()? != self.head_hash {
            return Ok(PinVerdict::Fork);
        }
        Ok(if seq > self.sequence {
            PinVerdict::Advances
        } else {
            PinVerdict::Same
        })
    }
}

impl SubkeyCert {
    /// Signs a cert with the controller key of era `control_seq`.
    #[allow(clippy::too_many_arguments)]
    pub fn issue(
        controller: &ControllerKey,
        identity_id: &str,
        control_seq: u64,
        subkey_pubkey: &str,
        device_label: &str,
        issued_at: u64,
        not_after: Option<u64>,
        fallback_hubs: Vec<String>,
    ) -> Self {
        let sb = Self::signing_bytes(
            identity_id,
            control_seq,
            subkey_pubkey,
            device_label,
            issued_at,
            not_after,
            &fallback_hubs,
        );
        Self {
            identity_id: identity_id.to_string(),
            control_seq,
            subkey_pubkey: subkey_pubkey.to_string(),
            device_label: device_label.to_string(),
            issued_at,
            not_after,
            fallback_hubs,
            signature: controller.sign_hex(&sb),
        }
    }
}

impl HomeHubList {
    pub fn issue(
        controller: &ControllerKey,
        identity_id: &str,
        control_seq: u64,
        hubs: Vec<String>,
        issued_at: u64,
        sequence: u64,
    ) -> Self {
        let sb = Self::signing_bytes(identity_id, control_seq, &hubs, issued_at, sequence);
        Self {
            identity_id: identity_id.to_string(),
            control_seq,
            hubs,
            issued_at,
            sequence,
            signature: controller.sign_hex(&sb),
        }
    }
}

impl RevocationEntry {
    pub fn issue(
        controller: &ControllerKey,
        identity_id: &str,
        control_seq: u64,
        subkey_pubkey: &str,
        revoked_at: u64,
    ) -> Self {
        let sb = Self::signing_bytes(identity_id, control_seq, subkey_pubkey, revoked_at);
        Self {
            identity_id: identity_id.to_string(),
            control_seq,
            subkey_pubkey: subkey_pubkey.to_string(),
            revoked_at,
            signature: controller.sign_hex(&sb),
        }
    }
}

/// Everything a device holds after creating an identity.
pub struct NewIdentity {
    pub identity_id: String,
    /// Proof of work over the id, so hubs that gate on a security level accept it.
    pub security_nonce: u64,
    pub security_level: u32,
    pub genesis: ControlRecord,
    pub controller: ControllerKey,
    pub subkey: DeviceSubkey,
    /// The master device's own cert, signed by the controller in era 0.
    pub cert: SubkeyCert,
}

/// Creates an identity: a genesis key (zeroized when it drops at the end of
/// this call, never returned), the first controller key and the creating
/// device's subkey, and the genesis record. No phrase, no home hub, no
/// recovery: the user chooses those later and signs them.
pub fn create_identity(
    device_label: &str,
    issued_at: u64,
    security_target: u32,
) -> Result<NewIdentity> {
    let mut genesis_key = Identity::generate();
    if security_target > 0 {
        genesis_key.improve_security_level(security_target);
    }
    let controller = ControllerKey::generate();
    let subkey = DeviceSubkey::generate(device_label.to_string());
    let genesis = ControlRecord::genesis(
        &genesis_key,
        &controller.public_key_hex(),
        &subkey.public_key_hex(),
        issued_at,
    )?;
    let identity_id = genesis_key.public_key_hex();
    let cert = SubkeyCert::issue(
        &controller,
        &identity_id,
        0,
        &subkey.public_key_hex(),
        device_label,
        issued_at,
        None,
        vec![],
    );
    Ok(NewIdentity {
        security_nonce: genesis_key.security_nonce,
        security_level: genesis_key.security_level,
        identity_id,
        genesis,
        controller,
        subkey,
        cert,
    })
}

/// A slave's offer to become the master (identity-control.md §7). Tag
/// `wavvon/controller-candidate/v1\0`, signed by the slave's device subkey; the
/// master shows the fingerprint of `candidate_pubkey` on both screens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControllerCandidate {
    pub identity_id: String,
    pub head_hash: String,
    pub candidate_pubkey: String,
    pub subkey: String,
    pub signature: String,
}

impl ControllerCandidate {
    pub fn signing_bytes(
        identity_id: &str,
        head_hash: &str,
        candidate_pubkey: &str,
        subkey: &str,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/controller-candidate/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, head_hash);
        write_str(&mut buf, candidate_pubkey);
        write_str(&mut buf, subkey);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            &self.head_hash,
            &self.candidate_pubkey,
            &self.subkey,
        )
    }

    /// The signature by `subkey`. That the subkey is a linked slave of the
    /// current head is the chain's to say ([`ControlChain::verify_cert`]).
    pub fn verify_signature(&self) -> Result<()> {
        check_sig(&self.subkey, &self.to_signing_bytes(), &self.signature)
    }
}
