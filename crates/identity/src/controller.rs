use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

/// The controller key of an identity: a random Ed25519 key held by exactly one
/// master device. It signs device certs, unlinks, idle limits, the home hub
/// list, the recovery policy, transfers and recovery cancels, and never signs
/// daily traffic. It is not derived from anything: it is replaced by a
/// transfer or a recovery, and the old one is dead (identity-control.md §4).
pub struct ControllerKey {
    signing_key: SigningKey,
}

impl ControllerKey {
    pub fn generate() -> Self {
        Self {
            signing_key: crate::random_signing_key(),
        }
    }

    pub fn from_secret_bytes(secret: &[u8; 32]) -> Self {
        Self {
            signing_key: SigningKey::from_bytes(secret),
        }
    }

    /// Raw 32-byte secret, for the master device to persist.
    pub fn secret_bytes(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(self.signing_key.to_bytes())
    }

    pub fn public_key_hex(&self) -> String {
        hex::encode(self.signing_key.verifying_key().as_bytes())
    }

    pub fn sign(&self, message: &[u8]) -> Signature {
        self.signing_key.sign(message)
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message).to_bytes())
    }

    pub fn verifying_key(&self) -> VerifyingKey {
        self.signing_key.verifying_key()
    }
}
