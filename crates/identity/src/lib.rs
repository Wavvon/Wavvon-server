pub mod device;
pub mod dm;
pub mod ecies;
mod master;
mod pow;
mod recovery;
mod subkey;
pub mod voice;
mod wire;

use anyhow::{Context, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fmt;
use std::fs;
use std::path::Path;
use zeroize::{Zeroize, Zeroizing};

pub use ecies::{unwrap_blob_key, wrap_blob_key, wrap_blob_key_with};

/// Write a file only its owner can read. On Unix it is created with mode
/// 0o600 from the start rather than chmod-ed after, so the secret is never
/// readable by other local accounts, and an existing file is narrowed too.
pub fn write_secret(path: impl AsRef<Path>, contents: impl AsRef<[u8]>) -> std::io::Result<()> {
    use std::io::Write;
    create_secret(path)?.write_all(contents.as_ref())
}

/// Create (or truncate) a file the way [`write_secret`] does, for a caller
/// that streams into it.
pub fn create_secret(path: impl AsRef<Path>) -> std::io::Result<fs::File> {
    let path = path.as_ref();
    let mut options = fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let file = options.mode(0o600).open(path)?;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
        Ok(file)
    }
    #[cfg(not(unix))]
    options.open(path)
}

/// Narrow a secret file written before [`write_secret`] existed to owner-only
/// (Unix). Best effort: a file the hub can read but not chmod still loads.
pub fn restrict_secret(path: impl AsRef<Path>) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(path.as_ref(), fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    let _ = path;
}
pub use device::{is_valid_device_id, DeviceIdlePolicy, DeviceKeyRecord, DeviceKeyRetirement};
pub use master::MasterIdentity;
pub use pow::{compute_security_level, leading_zero_bits, verify_security_level};
pub use subkey::DeviceSubkey;
pub use voice::{
    voice_key_unwrap, voice_key_wrap, voice_key_wrap_with_nonce, voice_packet_open,
    voice_packet_seal,
};
pub use wire::{
    auth_challenge_signing_bytes, bound_auth_challenge_signing_bytes, dm_envelope_signing_bytes,
    dm_v3_signing_bytes, dr_envelope_signing_bytes, federated_plaintext_dm_signing_bytes,
    federated_plaintext_dm_v2_signing_bytes, history_sha256_hex, hub_rotation_signing_bytes,
    outgoing_webhook_signing_key, recovery_attestation_signing_bytes,
    recovery_request_signing_bytes, verify_auth_challenge, verify_bound_auth_challenge,
    voice_grant_signing_bytes, webhook_delivery_signing_bytes, webhook_hmac_sha256, DhKeyRecord,
    DmEnvelopeV3, DmSlot, HomeHubList, PairingClaim, PairingComplete, PairingOffer, PairingStatus,
    PublicHubEntry, PublicHubProfile, RevocationEntry, SignedPrefsBlob, SubkeyCert,
    AUTH_CHALLENGE_LEN, AUTH_CHALLENGE_SCHEME, BOUND_AUTH_CHALLENGE_SCHEME, HEADER_HUB_PUBKEY,
    HEADER_SIGNATURE_V1, HEADER_TIMESTAMP, HEADER_WEBHOOK_ID,
};

pub struct Identity {
    signing_key: SigningKey,
    pub security_nonce: u64,
    pub security_level: u32,
}

/// A fresh Ed25519 key from the OS RNG. ed25519-dalek 3 takes a rand_core 0.10
/// RNG; filling the seed ourselves keeps the rest of the workspace on rand 0.8.
pub fn random_signing_key() -> SigningKey {
    let mut seed = zeroize::Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(&mut *seed);
    SigningKey::from_bytes(&seed)
}

impl Identity {
    pub fn generate() -> Self {
        let signing_key = random_signing_key();
        Self {
            signing_key,
            security_nonce: 0,
            security_level: 0,
        }
    }

    pub fn public_key_hex(&self) -> String {
        let verifying_key: VerifyingKey = self.signing_key.verifying_key();
        hex::encode(verifying_key.as_bytes())
    }

    /// Hex-encoded Ed25519 secret key (32 bytes = 64 hex chars). Same
    /// encoding `save()` writes to the identity file. Callers that persist
    /// this value are responsible for keeping it as confidential as any
    /// other private key material — it round-trips through
    /// `SigningKey::from_bytes`, so anyone holding it can reconstruct this
    /// identity in full.
    pub fn secret_key_hex(&self) -> Zeroizing<String> {
        let seed = Zeroizing::new(self.signing_key.to_bytes());
        Zeroizing::new(hex::encode(seed.as_ref()))
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        let mut data = SavedIdentity {
            secret_key: self.secret_key_hex().to_string(),
            security_nonce: Some(self.security_nonce),
            security_level: Some(self.security_level),
        };
        let json = serde_json::to_string_pretty(&data).map(Zeroizing::new);
        data.secret_key.zeroize();
        let json = json?;

        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).context("Failed to create identity directory")?;
        }

        write_secret(path, json.as_bytes()).context("Failed to write identity file")?;
        Ok(())
    }

    pub fn load(path: &Path) -> Result<Self> {
        restrict_secret(path);
        let json =
            Zeroizing::new(fs::read_to_string(path).context("Failed to read identity file")?);
        let mut data: SavedIdentity =
            serde_json::from_str(&json).context("Failed to parse identity file")?;
        let secret_bytes = hex::decode(&data.secret_key).map(Zeroizing::new);
        data.secret_key.zeroize();
        let secret_bytes = secret_bytes.context("Invalid hex in identity file")?;

        let secret_array = <[u8; 32]>::try_from(secret_bytes.as_slice())
            .map(Zeroizing::new)
            .map_err(|_| anyhow::anyhow!("Secret key must be exactly 32 bytes"))?;

        let signing_key = SigningKey::from_bytes(&secret_array);
        Ok(Self {
            signing_key,
            security_nonce: data.security_nonce.unwrap_or(0),
            security_level: data.security_level.unwrap_or(0),
        })
    }

    pub fn load_or_create(path: &Path) -> Result<(Self, bool)> {
        if path.exists() {
            let identity = Self::load(path)?;
            Ok((identity, false))
        } else {
            let identity = Self::generate();
            identity.save(path)?;
            Ok((identity, true))
        }
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }

    /// Improve security level by computing more proof-of-work.
    /// Starts from current nonce and tries to find a higher level.
    /// Returns the new level reached.
    pub fn improve_security_level(&mut self, target_level: u32) -> u32 {
        let pub_key = self.public_key_hex();
        let (nonce, level) = compute_security_level(&pub_key, self.security_nonce, target_level);
        self.security_nonce = nonce;
        self.security_level = level;
        level
    }

    /// Derive the master keypair from this identity's secret bytes.
    /// Phase-1 helper toward multi-device pairing — the secret bytes
    /// double as BIP39 entropy and as the seed input to HKDF.
    pub fn master(&self) -> Result<MasterIdentity> {
        let entropy = Zeroizing::new(self.signing_key.to_bytes());
        MasterIdentity::derive_from_entropy(&entropy)
    }

    /// Wrap this identity as subkey 0 with a user-facing label.
    /// Non-upgraded hubs see the same pubkey they always saw.
    pub fn as_subkey_zero(&self, label: String) -> DeviceSubkey {
        let entropy = Zeroizing::new(self.signing_key.to_bytes());
        DeviceSubkey::subkey_zero_from_entropy(&entropy, label)
    }

    /// Derive the X25519 DH keypair from this identity's Ed25519 seed.
    /// Uses the standard ed25519→x25519 conversion:
    /// SHA-512(seed)[0..32] → clamp → X25519 scalar.
    pub fn dh_keypair(&self) -> (x25519_dalek::StaticSecret, x25519_dalek::PublicKey) {
        let seed = Zeroizing::new(self.signing_key.to_bytes());
        let secret = ed25519_seed_to_x25519_secret(&seed);
        let public = x25519_dalek::PublicKey::from(&secret);
        (secret, public)
    }
}

/// Standard ed25519→x25519 conversion: SHA-512(seed)[0..32] → clamp →
/// X25519 scalar. Canonical derivation shared by `Identity::dh_keypair`
/// and every module (ecies, voice) that needs a static X25519 secret from
/// a raw Ed25519 seed without constructing a full `Identity`.
pub(crate) fn ed25519_seed_to_x25519_secret(seed: &[u8; 32]) -> x25519_dalek::StaticSecret {
    use sha2::{Digest, Sha512};
    let mut hash = Sha512::digest(seed);
    let mut scalar = Zeroizing::new([0u8; 32]);
    scalar.copy_from_slice(&hash[..32]);
    hash.as_mut_slice().zeroize();
    scalar[0] &= 248;
    scalar[31] &= 127;
    scalar[31] |= 64;
    x25519_dalek::StaticSecret::from(*scalar)
}

impl fmt::Display for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.public_key_hex())
    }
}

pub fn verify_signature(
    public_key_hex: &str,
    message: &[u8],
    signature_bytes: &[u8],
) -> Result<()> {
    let pub_bytes = hex::decode(public_key_hex).context("Invalid public key hex")?;
    let pub_array: [u8; 32] = pub_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Public key must be 32 bytes"))?;
    let verifying_key = VerifyingKey::from_bytes(&pub_array).context("Invalid public key bytes")?;

    let sig_array: [u8; 64] = signature_bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("Signature must be 64 bytes"))?;
    let signature = Signature::from_bytes(&sig_array);

    verifying_key
        .verify(message, &signature)
        .context("Signature verification failed")?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct SavedIdentity {
    secret_key: String,
    #[serde(default)]
    security_nonce: Option<u64>,
    #[serde(default)]
    security_level: Option<u32>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_and_verify() {
        let identity = Identity::generate();
        let message = b"hello wavvon";

        let signature = identity.sign(message);
        let pub_key_hex = identity.public_key_hex();

        let result = verify_signature(&pub_key_hex, message, &signature.to_bytes());
        assert!(result.is_ok());
    }

    #[test]
    fn secret_key_hex_round_trips_through_save() {
        let identity = Identity::generate();
        let secret_hex = identity.secret_key_hex();

        // 32 bytes, hex-encoded.
        assert_eq!(secret_hex.len(), 64);
        let bytes = hex::decode(&secret_hex).expect("secret_key_hex must be valid hex");
        let array: [u8; 32] = bytes.try_into().expect("secret key must be 32 bytes");
        let reconstructed = SigningKey::from_bytes(&array);

        assert_eq!(
            reconstructed.verifying_key().as_bytes(),
            identity.verifying_key().as_bytes()
        );
    }

    #[test]
    fn verify_rejects_wrong_message() {
        let identity = Identity::generate();
        let signature = identity.sign(b"correct message");
        let pub_key_hex = identity.public_key_hex();

        let result = verify_signature(&pub_key_hex, b"wrong message", &signature.to_bytes());
        assert!(result.is_err());
    }

    #[test]
    fn proof_of_work_computes_and_verifies() {
        let mut identity = Identity::generate();
        assert_eq!(identity.security_level, 0);

        let level = identity.improve_security_level(8);
        assert!(level >= 8);

        // Verify it
        let valid = verify_security_level(
            &identity.public_key_hex(),
            identity.security_nonce,
            identity.security_level,
        );
        assert!(valid);
    }

    #[test]
    fn recovery_phrase_roundtrip() {
        let identity = Identity::generate();
        let phrase = identity.recovery_phrase();
        let words: Vec<&str> = phrase.split_whitespace().collect();
        assert_eq!(words.len(), 24);

        let restored = Identity::from_recovery_phrase(&phrase).unwrap();
        assert_eq!(identity.public_key_hex(), restored.public_key_hex());
    }

    #[test]
    fn recovery_phrase_rejects_invalid() {
        let result = Identity::from_recovery_phrase("not a valid recovery phrase");
        assert!(result.is_err());
    }

    #[test]
    fn proof_of_work_rejects_fake_nonce() {
        let identity = Identity::generate();
        // Fake nonce should not verify at level 20
        let valid = verify_security_level(&identity.public_key_hex(), 12345, 20);
        assert!(!valid);
    }

    #[test]
    fn master_derivation_is_deterministic() {
        let identity = Identity::generate();
        let m1 = identity.master().unwrap();
        let m2 = identity.master().unwrap();
        assert_eq!(m1.public_key_hex(), m2.public_key_hex());
    }

    #[test]
    fn master_pubkey_distinct_from_subkey_zero() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        assert_ne!(master.public_key_hex(), identity.public_key_hex());
    }

    #[test]
    fn subkey_zero_preserves_existing_pubkey() {
        let identity = Identity::generate();
        let subkey = identity.as_subkey_zero("test-device".to_string());
        assert_eq!(subkey.public_key_hex(), identity.public_key_hex());
    }

    #[test]
    fn master_from_phrase_matches_master_from_identity() {
        let identity = Identity::generate();
        let phrase = identity.recovery_phrase();
        let m_from_phrase = MasterIdentity::derive_from_phrase(&phrase).unwrap();
        let m_from_identity = identity.master().unwrap();
        assert_eq!(
            m_from_phrase.public_key_hex(),
            m_from_identity.public_key_hex()
        );
    }

    #[test]
    fn master_sign_and_verify() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let message = b"phase 1 wiring";
        let signature = master.sign(message);

        let result = verify_signature(&master.public_key_hex(), message, &signature.to_bytes());
        assert!(result.is_ok());
    }

    #[test]
    fn dh_keypair_is_deterministic() {
        let identity = Identity::generate();
        let (_, pub1) = identity.dh_keypair();
        let (_, pub2) = identity.dh_keypair();
        assert_eq!(pub1.as_bytes(), pub2.as_bytes());
    }

    #[test]
    fn dh_key_agreement_works() {
        let alice = Identity::generate();
        let bob = Identity::generate();
        let (alice_sec, _) = alice.dh_keypair();
        let (bob_sec, bob_pub) = bob.dh_keypair();
        let (_, alice_pub) = alice.dh_keypair();
        let shared_alice = alice_sec.diffie_hellman(&bob_pub);
        let shared_bob = bob_sec.diffie_hellman(&alice_pub);
        assert_eq!(shared_alice.as_bytes(), shared_bob.as_bytes());
    }

    #[test]
    fn subkey_generate_is_random() {
        let a = DeviceSubkey::generate("a".to_string());
        let b = DeviceSubkey::generate("b".to_string());
        assert_ne!(a.public_key_hex(), b.public_key_hex());
    }

    #[test]
    fn subkey_secret_bytes_roundtrip() {
        let original = DeviceSubkey::generate("phone".to_string());
        let secret = original.secret_bytes();
        let restored = DeviceSubkey::from_secret_bytes(&secret, "phone".to_string());
        assert_eq!(restored.public_key_hex(), original.public_key_hex());

        // Both should produce the same signature on the same message.
        let msg = b"identity check";
        let sig_a = original.sign(msg).to_bytes();
        let sig_b = restored.sign(msg).to_bytes();
        assert_eq!(sig_a, sig_b);
    }

    #[test]
    fn home_hub_list_sign_and_verify_roundtrip() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let master_pubkey = master.public_key_hex();
        let hubs = vec![
            "https://a.example".to_string(),
            "https://b.example".to_string(),
        ];
        let issued_at = 1_700_000_000;
        let sequence = 1;

        let bytes = HomeHubList::signing_bytes(&master_pubkey, &hubs, issued_at, sequence);
        let signature = hex::encode(master.sign(&bytes).to_bytes());

        let entry = HomeHubList {
            master_pubkey,
            hubs,
            issued_at,
            sequence,
            signature,
        };
        assert!(entry.verify().is_ok());
    }

    #[test]
    fn home_hub_list_rejects_tampered_payload() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let master_pubkey = master.public_key_hex();
        let hubs = vec!["https://a.example".to_string()];

        let bytes = HomeHubList::signing_bytes(&master_pubkey, &hubs, 1, 1);
        let signature = hex::encode(master.sign(&bytes).to_bytes());

        let mut entry = HomeHubList {
            master_pubkey,
            hubs,
            issued_at: 1,
            sequence: 1,
            signature,
        };
        entry.hubs.push("https://attacker.example".to_string());
        assert!(entry.verify().is_err());
    }

    #[test]
    fn subkey_cert_sign_and_verify_roundtrip() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let master_pubkey = master.public_key_hex();
        let subkey = DeviceSubkey::generate("phone".to_string());
        let subkey_pubkey = subkey.public_key_hex();

        let bytes = SubkeyCert::signing_bytes(
            &master_pubkey,
            &subkey_pubkey,
            "phone",
            1_700_000_000,
            None,
            &[],
        );
        let signature = hex::encode(master.sign(&bytes).to_bytes());

        let cert = SubkeyCert {
            master_pubkey,
            subkey_pubkey,
            device_label: "phone".to_string(),
            issued_at: 1_700_000_000,
            not_after: None,
            fallback_hubs: vec![],
            signature,
        };
        assert!(cert.verify().is_ok());
    }

    #[test]
    fn revocation_entry_sign_and_verify_roundtrip() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let master_pubkey = master.public_key_hex();
        let revoked_subkey = DeviceSubkey::generate("compromised".to_string()).public_key_hex();

        let bytes = RevocationEntry::signing_bytes(&master_pubkey, &revoked_subkey, 1_700_000_500);
        let signature = hex::encode(master.sign(&bytes).to_bytes());

        let entry = RevocationEntry {
            master_pubkey,
            subkey_pubkey: revoked_subkey,
            revoked_at: 1_700_000_500,
            signature,
        };
        assert!(entry.verify().is_ok());
    }

    #[test]
    fn signed_prefs_blob_sign_and_verify_roundtrip() {
        let identity = Identity::generate();
        let master = identity.master().unwrap();
        let master_pubkey = master.public_key_hex();
        let ciphertext = b"opaque ciphertext bytes";
        let bytes = SignedPrefsBlob::signing_bytes(&master_pubkey, 7, ciphertext);
        let signature = hex::encode(master.sign(&bytes).to_bytes());

        let blob = SignedPrefsBlob {
            master_pubkey,
            blob_version: 7,
            ciphertext_hex: hex::encode(ciphertext),
            signature,
        };
        assert!(blob.verify().is_ok());
    }
}
