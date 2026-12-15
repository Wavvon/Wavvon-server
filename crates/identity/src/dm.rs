//! E2E DM crypto: the key derivations and AEAD behind 1:1 DMs
//! (`docs/docs/e2e-encryption.md`, `docs/docs/sdk-dm.md`). Pure Rust, no I/O,
//! no randomness: callers pass nonces and ephemeral scalars in, so every
//! function is pinned by the `dm_key_v1` and `dr_session`
//! vectors in `wire-vectors.json`.
//!
//! This is the construction the desktop shell (`dm.rs`) and the web client
//! (`crypto.ts`) already implement, not a new design. Secrets and public keys
//! are raw 32-byte X25519 values (see `Identity::dh_keypair`). Every
//! ciphertext is AES-256-GCM with the tag appended.

use aes_gcm::{
    aead::{Aead, KeyInit},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};

fn dh(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    *StaticSecret::from(*secret)
        .diffie_hellman(&PublicKey::from(*public))
        .as_bytes()
}

fn hkdf32(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 32];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut out)
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

fn hkdf64(ikm: &[u8], salt: Option<&[u8]>, info: &[u8]) -> ([u8; 32], [u8; 32]) {
    let mut out = [0u8; 64];
    Hkdf::<Sha256>::new(salt, ikm)
        .expand(info, &mut out)
        .expect("64 bytes is a valid HKDF-SHA256 output length");
    let (mut a, mut b) = ([0u8; 32], [0u8; 32]);
    a.copy_from_slice(&out[..32]);
    b.copy_from_slice(&out[32..]);
    (a, b)
}

fn seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .encrypt(Nonce::from_slice(nonce), plaintext)
        .map_err(|e| anyhow!("AES-GCM encrypt: {e}"))
}

fn open(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        return Err(anyhow!("nonce must be 12 bytes"));
    }
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(key))
        .decrypt(Nonce::from_slice(nonce), ciphertext)
        .map_err(|_| anyhow!("decryption failed"))
}

// ---------------------------------------------------------------------------
// 1:1 v1 (static key, `dm-ciphertext/v1`; receive-only for new clients)
// ---------------------------------------------------------------------------

/// `HKDF-SHA256(X25519(my, peer), salt = conv_id UTF-8, info "wavvon/dm-key/v1")`.
pub fn dm_key_v1(my_dh_secret: &[u8; 32], peer_dh_pub: &[u8; 32], conv_id: &str) -> [u8; 32] {
    hkdf32(
        &dh(my_dh_secret, peer_dh_pub),
        Some(conv_id.as_bytes()),
        b"wavvon/dm-key/v1",
    )
}

pub fn dm_v1_seal(key: &[u8; 32], nonce: &[u8; 12], plaintext: &[u8]) -> Result<Vec<u8>> {
    seal(key, nonce, plaintext)
}

pub fn dm_v1_open(key: &[u8; 32], nonce: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    open(key, nonce, ciphertext)
}

// ---------------------------------------------------------------------------
// 1:1 v2 double ratchet (`dm-ciphertext/v2`)
// ---------------------------------------------------------------------------

/// `rk0 = HKDF(X25519(my static, their static), salt = conv_id, info "wavvon/dr-init/v2")`.
pub fn dr_root_key(
    my_static_secret: &[u8; 32],
    their_static_pub: &[u8; 32],
    conv_id: &str,
) -> [u8; 32] {
    hkdf32(
        &dh(my_static_secret, their_static_pub),
        Some(conv_id.as_bytes()),
        b"wavvon/dr-init/v2",
    )
}

/// KDF_RK: `(new_rk, new_ck) = HKDF(ikm = dh_output, salt = rk, info "wavvon/dr-rk/v2", 64 bytes)`.
pub fn dr_kdf_rk(rk: &[u8; 32], dh_output: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    hkdf64(dh_output, Some(rk), b"wavvon/dr-rk/v2")
}

/// KDF_CK: `(msg_key, next_ck) = HKDF(ikm = ck, no salt, info "wavvon/dr-ck-step/v2", 64 bytes)`.
pub fn dr_kdf_ck(ck: &[u8; 32]) -> ([u8; 32], [u8; 32]) {
    hkdf64(ck, None, b"wavvon/dr-ck-step/v2")
}

/// The AES-GCM nonce for a message key:
/// `HKDF(ikm = msg_key, no salt, info "wavvon/dr-nonce/v2", 12 bytes)`.
pub fn dr_derive_nonce(msg_key: &[u8; 32]) -> [u8; 12] {
    let mut out = [0u8; 12];
    Hkdf::<Sha256>::new(None, msg_key)
        .expand(b"wavvon/dr-nonce/v2", &mut out)
        .expect("12 bytes is a valid HKDF-SHA256 output length");
    out
}

pub fn dr_message_seal(msg_key: &[u8; 32], plaintext: &[u8]) -> Result<Vec<u8>> {
    seal(msg_key, &dr_derive_nonce(msg_key), plaintext)
}

pub fn dr_message_open(msg_key: &[u8; 32], ciphertext: &[u8]) -> Result<Vec<u8>> {
    open(msg_key, &dr_derive_nonce(msg_key), ciphertext)
}

/// A session as the initiator leaves it before its first message.
pub struct DrInitiator {
    pub rk: [u8; 32],
    /// Sending chain key.
    pub cks: [u8; 32],
    /// The ratchet public key sent as `dh_pubkey_hex` on the first message.
    pub eph_pub: [u8; 32],
}

/// Initiator session: `(rk, cks) = KDF_RK(rk0, X25519(eph, their static))`.
pub fn dr_initiator_init(
    my_static_secret: &[u8; 32],
    their_static_pub: &[u8; 32],
    conv_id: &str,
    eph_secret: &[u8; 32],
) -> DrInitiator {
    let rk0 = dr_root_key(my_static_secret, their_static_pub, conv_id);
    let (rk, cks) = dr_kdf_rk(&rk0, &dh(eph_secret, their_static_pub));
    DrInitiator {
        rk,
        cks,
        eph_pub: *PublicKey::from(&StaticSecret::from(*eph_secret)).as_bytes(),
    }
}

/// A session as the responder holds it after the first inbound envelope.
pub struct DrResponder {
    pub rk: [u8; 32],
    /// Receiving chain key; equals the initiator's `cks`.
    pub ckr: [u8; 32],
    /// Sending chain key, seeded by the responder's own fresh ratchet key.
    pub cks: [u8; 32],
    pub eph_pub: [u8; 32],
}

/// Responder session from the first envelope's `dh_pubkey_hex` (`incoming_dhr`):
/// `(rk1, ckr) = KDF_RK(rk0, X25519(my static, incoming))`, then
/// `(rk, cks) = KDF_RK(rk1, X25519(eph, incoming))`.
pub fn dr_responder_init(
    my_static_secret: &[u8; 32],
    their_static_pub: &[u8; 32],
    conv_id: &str,
    incoming_dhr: &[u8; 32],
    eph_secret: &[u8; 32],
) -> DrResponder {
    let rk0 = dr_root_key(my_static_secret, their_static_pub, conv_id);
    let (rk1, ckr) = dr_kdf_rk(&rk0, &dh(my_static_secret, incoming_dhr));
    let (rk, cks) = dr_kdf_rk(&rk1, &dh(eph_secret, incoming_dhr));
    DrResponder {
        rk,
        ckr,
        cks,
        eph_pub: *PublicKey::from(&StaticSecret::from(*eph_secret)).as_bytes(),
    }
}

/// X25519 shared secret, the `dh_output` of a DH-ratchet step for [`dr_kdf_rk`].
pub fn dr_dh(secret: &[u8; 32], public: &[u8; 32]) -> [u8; 32] {
    dh(secret, public)
}
