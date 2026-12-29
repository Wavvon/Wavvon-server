//! Device DM keys and what hangs off them (`docs/docs/multi-device-dms.md` §3,
//! `multi-device-dms-plan.md` §2, `identity-control.md` §8): the signed record
//! that publishes a device's X25519 key, the retirement that ends it, and the
//! idle policy that lets the home hubs detach an unused device.
//!
//! A verifier trusts a record only through the identity's control chain: the
//! signer's [`SubkeyCert`] is checked against the chain
//! ([`ControlChain::verify_cert`]), then the record against
//! `cert.subkey_pubkey`. The retirement is signed by the controller key, or by
//! the retiring device itself; the idle policy by the controller key only (the
//! master sets every limit, a slave no longer sets its own).

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::wire::{check_sig, signed_record_hash, write_str, write_u32_le, write_u64_le};
use crate::{ControlChain, SubkeyCert};

const MAX_LABEL_LEN: usize = 256;

/// `device_id` is 16 random bytes as 32 lowercase hex characters.
pub fn is_valid_device_id(device_id: &str) -> bool {
    device_id.len() == 32
        && device_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A device's published DM key. Tag `wavvon/device-dh-key/v1\0` (the layout is
/// unchanged from the phrase-derived model; only the first field's meaning moved
/// from the master key to the identity id).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRecord {
    pub identity_id: String,
    pub device_id: String,
    /// The Ed25519 key that signed this record: the device's subkey.
    pub signer_pubkey: String,
    /// The device's X25519 DM public key, 64 hex characters.
    pub dh_pubkey_hex: String,
    pub label: String,
    pub issued_at: u64,
    /// Chains `signer_pubkey` to `identity_id`. Every device holds one,
    /// the master device included.
    pub signer_cert: SubkeyCert,
    pub signature: String,
}

impl DeviceKeyRecord {
    pub fn signing_bytes(
        identity_id: &str,
        device_id: &str,
        signer_pubkey: &str,
        dh_pubkey_hex: &str,
        label: &str,
        issued_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/device-dh-key/v1\0".to_vec();
        write_str(&mut buf, identity_id);
        write_str(&mut buf, device_id);
        write_str(&mut buf, signer_pubkey);
        write_str(&mut buf, dh_pubkey_hex);
        write_str(&mut buf, label);
        write_u64_le(&mut buf, issued_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            &self.device_id,
            &self.signer_pubkey,
            &self.dh_pubkey_hex,
            &self.label,
            self.issued_at,
        )
    }

    /// The field-shape checks, the cert against the control chain (signature
    /// and era), and the record's own signature. The cert's `not_after` and
    /// any revocation of `signer_pubkey` are the caller's to apply: they depend
    /// on the clock and on the hub's revocation list.
    pub fn verify(&self, chain: &ControlChain) -> Result<()> {
        if !is_valid_device_id(&self.device_id) {
            return Err(anyhow!("device_id must be 32 lowercase hex characters"));
        }
        let dh = hex::decode(&self.dh_pubkey_hex).map_err(|_| anyhow!("dh_pubkey_hex not hex"))?;
        if dh.len() != 32 || self.dh_pubkey_hex != self.dh_pubkey_hex.to_ascii_lowercase() {
            return Err(anyhow!("dh_pubkey_hex must be 32 bytes of lowercase hex"));
        }
        if self.label.len() > MAX_LABEL_LEN {
            return Err(anyhow!("label too long"));
        }
        if self.signer_cert.identity_id != self.identity_id {
            return Err(anyhow!("signer_cert is for another identity"));
        }
        if self.signer_cert.subkey_pubkey != self.signer_pubkey {
            return Err(anyhow!("signer_cert is for another subkey"));
        }
        chain.verify_cert(&self.signer_cert)?;
        check_sig(
            &self.signer_pubkey,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}

/// Ends a device's DM key. Tag `wavvon/device-retire/v2\0`. Signed by the
/// controller key of the head's era, or by the retired device itself (a device
/// may always give itself up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRetirement {
    pub identity_id: String,
    pub control_seq: u64,
    pub device_id: String,
    pub retired_at: u64,
    /// Who signed: the controller key of era `control_seq`, or the record's
    /// `signer_pubkey`.
    pub signer_pubkey: String,
    pub signature: String,
}

impl DeviceKeyRetirement {
    pub fn signing_bytes(
        identity_id: &str,
        control_seq: u64,
        device_id: &str,
        retired_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/device-retire/v2\0".to_vec();
        write_str(&mut buf, identity_id);
        write_u64_le(&mut buf, control_seq);
        write_str(&mut buf, device_id);
        write_u64_le(&mut buf, retired_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            self.control_seq,
            &self.device_id,
            self.retired_at,
        )
    }

    /// `device_record` is the record of `device_id`; it is only consulted when
    /// the signer is not the head's controller.
    pub fn verify(
        &self,
        chain: &ControlChain,
        device_record: Option<&DeviceKeyRecord>,
    ) -> Result<()> {
        if self.identity_id != chain.identity_id() {
            return Err(anyhow!("retirement is for another identity"));
        }
        let sb = self.to_signing_bytes();
        if self.control_seq == chain.sequence()
            && chain.controller_at(self.control_seq) == Some(self.signer_pubkey.as_str())
        {
            return check_sig(&self.signer_pubkey, &sb, &self.signature);
        }
        let record = device_record.ok_or_else(|| anyhow!("no device record to check against"))?;
        if record.identity_id != self.identity_id || record.device_id != self.device_id {
            return Err(anyhow!("device record is for another device"));
        }
        if record.signer_pubkey != self.signer_pubkey {
            return Err(anyhow!("signer is neither the controller nor the device"));
        }
        record.verify(chain)?;
        check_sig(&self.signer_pubkey, &sb, &self.signature)
    }
}

/// The idle threshold of one device. Tag `wavvon/device-idle/v2\0`. Signed by
/// the controller key only; the highest `sequence` wins. `max_idle_days` 0
/// means never.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdlePolicy {
    pub identity_id: String,
    pub control_seq: u64,
    pub device_id: String,
    pub max_idle_days: u32,
    pub sequence: u64,
    pub issued_at: u64,
    pub signature: String,
}

impl DeviceIdlePolicy {
    pub fn signing_bytes(
        identity_id: &str,
        control_seq: u64,
        device_id: &str,
        max_idle_days: u32,
        sequence: u64,
        issued_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/device-idle/v2\0".to_vec();
        write_str(&mut buf, identity_id);
        write_u64_le(&mut buf, control_seq);
        write_str(&mut buf, device_id);
        write_u32_le(&mut buf, max_idle_days);
        write_u64_le(&mut buf, sequence);
        write_u64_le(&mut buf, issued_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.identity_id,
            self.control_seq,
            &self.device_id,
            self.max_idle_days,
            self.sequence,
            self.issued_at,
        )
    }

    /// The signature, and that the policy is alive at the chain's head: signed
    /// in the head's era, or carried by it.
    pub fn verify(&self, chain: &ControlChain) -> Result<()> {
        if self.identity_id != chain.identity_id() {
            return Err(anyhow!("idle policy is for another identity"));
        }
        chain.verify_signed_record(
            self.control_seq,
            &self.to_signing_bytes(),
            &self.signature,
            &self.record_hash()?,
        )
    }

    /// The hash a control record carries to keep this policy alive.
    pub fn record_hash(&self) -> Result<String> {
        signed_record_hash(&self.to_signing_bytes(), &self.signature)
    }
}
