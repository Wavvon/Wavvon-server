//! Device DM keys and what hangs off them (`docs/docs/multi-device-dms.md` §3,
//! `multi-device-dms-plan.md` §2): the signed record that publishes a device's
//! X25519 key, the retirement that ends it, and the idle policy that lets the
//! home hubs detach an unused device.
//!
//! A verifier trusts a record only through its chain: the signer's
//! [`SubkeyCert`] is checked against `master_pubkey`, then the record against
//! `cert.subkey_pubkey`. The retirement and the idle policy carry no cert of
//! their own: they are signed by the master, or by the signer of the device's
//! record, which the verifier passes in.

use anyhow::{anyhow, Result};
use serde::{Deserialize, Serialize};

use crate::wire::{check_sig, write_str, write_u32_le, write_u64_le};
use crate::SubkeyCert;

const MAX_LABEL_LEN: usize = 256;

/// `device_id` is 16 random bytes as 32 lowercase hex characters.
pub fn is_valid_device_id(device_id: &str) -> bool {
    device_id.len() == 32
        && device_id
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// A device's published DM key. Tag `wavvon/device-dh-key/v1\0`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRecord {
    pub master_pubkey: String,
    pub device_id: String,
    /// The Ed25519 key that signed this record: the device's subkey.
    pub signer_pubkey: String,
    /// The device's X25519 DM public key, 64 hex characters.
    pub dh_pubkey_hex: String,
    pub label: String,
    pub issued_at: u64,
    /// Chains `signer_pubkey` to `master_pubkey`. Every device holds one,
    /// including an install with the phrase (the self-cert of subkey 0).
    pub signer_cert: SubkeyCert,
    pub signature: String,
}

impl DeviceKeyRecord {
    pub fn signing_bytes(
        master_pubkey: &str,
        device_id: &str,
        signer_pubkey: &str,
        dh_pubkey_hex: &str,
        label: &str,
        issued_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/device-dh-key/v1\0".to_vec();
        write_str(&mut buf, master_pubkey);
        write_str(&mut buf, device_id);
        write_str(&mut buf, signer_pubkey);
        write_str(&mut buf, dh_pubkey_hex);
        write_str(&mut buf, label);
        write_u64_le(&mut buf, issued_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.master_pubkey,
            &self.device_id,
            &self.signer_pubkey,
            &self.dh_pubkey_hex,
            &self.label,
            self.issued_at,
        )
    }

    /// The field-shape checks plus both signatures. The cert's own
    /// `not_after` and any revocation of `signer_pubkey` are the caller's
    /// to apply: they depend on the clock and on the hub's revocation list.
    pub fn verify(&self) -> Result<()> {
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
        if self.signer_cert.master_pubkey != self.master_pubkey {
            return Err(anyhow!("signer_cert is for another master"));
        }
        if self.signer_cert.subkey_pubkey != self.signer_pubkey {
            return Err(anyhow!("signer_cert is for another subkey"));
        }
        self.signer_cert.verify()?;
        check_sig(
            &self.signer_pubkey,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}

/// Checks that `signer_pubkey` may speak for `device_id`: it is the master,
/// or it is the signer of the device's own (valid) record.
fn verify_master_or_device(
    master_pubkey: &str,
    device_id: &str,
    signer_pubkey: &str,
    device_record: Option<&DeviceKeyRecord>,
    signing_bytes: &[u8],
    signature: &str,
) -> Result<()> {
    if signer_pubkey != master_pubkey {
        let record = device_record.ok_or_else(|| anyhow!("no device record to check against"))?;
        if record.master_pubkey != master_pubkey || record.device_id != device_id {
            return Err(anyhow!("device record is for another device"));
        }
        if record.signer_pubkey != signer_pubkey {
            return Err(anyhow!("signer is neither the master nor the device"));
        }
        record.verify()?;
    }
    check_sig(signer_pubkey, signing_bytes, signature)
}

/// Ends a device's DM key. Tag `wavvon/device-retire/v1\0`. Signed by the
/// master, or by the retired device itself (a device may always give itself
/// up).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceKeyRetirement {
    pub master_pubkey: String,
    pub device_id: String,
    pub retired_at: u64,
    /// Who signed: `master_pubkey`, or the record's `signer_pubkey`.
    pub signer_pubkey: String,
    pub signature: String,
}

impl DeviceKeyRetirement {
    pub fn signing_bytes(master_pubkey: &str, device_id: &str, retired_at: u64) -> Vec<u8> {
        let mut buf = b"wavvon/device-retire/v1\0".to_vec();
        write_str(&mut buf, master_pubkey);
        write_str(&mut buf, device_id);
        write_u64_le(&mut buf, retired_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(&self.master_pubkey, &self.device_id, self.retired_at)
    }

    /// `device_record` is the record of `device_id`; it is only consulted
    /// when the signer is not the master.
    pub fn verify(&self, device_record: Option<&DeviceKeyRecord>) -> Result<()> {
        verify_master_or_device(
            &self.master_pubkey,
            &self.device_id,
            &self.signer_pubkey,
            device_record,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}

/// The idle threshold of one device. Tag `wavvon/device-idle/v1\0`. Signed
/// by the master or by the device it applies to; the highest `sequence`
/// wins. `max_idle_days` 0 means never.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceIdlePolicy {
    pub master_pubkey: String,
    pub device_id: String,
    pub max_idle_days: u32,
    pub sequence: u64,
    pub issued_at: u64,
    pub signer_pubkey: String,
    pub signature: String,
}

impl DeviceIdlePolicy {
    pub fn signing_bytes(
        master_pubkey: &str,
        device_id: &str,
        max_idle_days: u32,
        sequence: u64,
        issued_at: u64,
    ) -> Vec<u8> {
        let mut buf = b"wavvon/device-idle/v1\0".to_vec();
        write_str(&mut buf, master_pubkey);
        write_str(&mut buf, device_id);
        write_u32_le(&mut buf, max_idle_days);
        write_u64_le(&mut buf, sequence);
        write_u64_le(&mut buf, issued_at);
        buf
    }

    pub fn to_signing_bytes(&self) -> Vec<u8> {
        Self::signing_bytes(
            &self.master_pubkey,
            &self.device_id,
            self.max_idle_days,
            self.sequence,
            self.issued_at,
        )
    }

    /// See [`DeviceKeyRetirement::verify`].
    pub fn verify(&self, device_record: Option<&DeviceKeyRecord>) -> Result<()> {
        verify_master_or_device(
            &self.master_pubkey,
            &self.device_id,
            &self.signer_pubkey,
            device_record,
            &self.to_signing_bytes(),
            &self.signature,
        )
    }
}
