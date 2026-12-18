//! E2E DM crypto: the key derivations and AEAD behind 1:1 DMs
//! (`docs/docs/multi-device-dms.md`, `docs/docs/sdk-dm.md`). Pure Rust, no I/O,
//! no randomness except the explicit `generate_*` helpers: callers pass nonces
//! and ephemeral scalars in, so every function is pinned by the `dr_session_v3`
//! and `dm_envelope_v3` vectors in `wire-vectors.json`.
//!
//! A message is encrypted once under a fresh 32-byte key K
//! ([`dm_v3_body_seal`]). K is then wrapped for every device of both users
//! through a pairwise double ratchet ([`dr_message_seal`] over K), one
//! ratchet per pair of **device DM keys** (random X25519 keys, see
//! `DeviceKeyRecord`). Secrets and public keys are raw 32-byte X25519 values.
//! Every ciphertext is AES-256-GCM with the tag appended.

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use anyhow::{anyhow, Result};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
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
// Pairwise double ratchet between two devices (`dm-ciphertext/v3`)
// ---------------------------------------------------------------------------

/// `rk0 = HKDF(X25519(my static, their static), salt = conv_id, info "wavvon/dr-init/v3")`.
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

// ---------------------------------------------------------------------------
// Envelope v3: one body, one wrap per device
// ---------------------------------------------------------------------------

/// A fresh random X25519 device DM keypair `(secret, public)`. One per
/// install, never derived from a signing key and never rotated.
pub fn generate_device_dh_keypair() -> ([u8; 32], [u8; 32]) {
    let mut secret = [0u8; 32];
    OsRng.fill_bytes(&mut secret);
    let public = *PublicKey::from(&StaticSecret::from(secret)).as_bytes();
    (secret, public)
}

/// The public half of a device DM secret.
pub fn device_dh_public(secret: &[u8; 32]) -> [u8; 32] {
    *PublicKey::from(&StaticSecret::from(*secret)).as_bytes()
}

/// A fresh random 16-byte device id, lowercase hex.
pub fn generate_device_id() -> String {
    let mut id = [0u8; 16];
    OsRng.fill_bytes(&mut id);
    hex::encode(id)
}

/// A fresh random message key K.
pub fn generate_message_key() -> [u8; 32] {
    let mut k = [0u8; 32];
    OsRng.fill_bytes(&mut k);
    k
}

fn body_aad(conv_id: &str, message_id: &str) -> Vec<u8> {
    let mut aad = conv_id.as_bytes().to_vec();
    aad.extend_from_slice(message_id.as_bytes());
    aad
}

/// AES-256-GCM(K, nonce, plaintext) with AAD `conv_id || message_id` (UTF-8
/// bytes, plain concatenation). `plaintext` is the JSON
/// `{"content","attachments"}`.
pub fn dm_v3_body_seal(
    message_key: &[u8; 32],
    nonce: &[u8; 12],
    conv_id: &str,
    message_id: &str,
    plaintext: &[u8],
) -> Result<Vec<u8>> {
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(message_key))
        .encrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad: &body_aad(conv_id, message_id),
            },
        )
        .map_err(|e| anyhow!("AES-GCM encrypt: {e}"))
}

/// Inverse of [`dm_v3_body_seal`]; fails when the key, nonce, conversation
/// or message id differ from what sealed it.
pub fn dm_v3_body_open(
    message_key: &[u8; 32],
    nonce: &[u8],
    conv_id: &str,
    message_id: &str,
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    if nonce.len() != 12 {
        return Err(anyhow!("nonce must be 12 bytes"));
    }
    Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(message_key))
        .decrypt(
            Nonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad: &body_aad(conv_id, message_id),
            },
        )
        .map_err(|_| anyhow!("decryption failed"))
}

/// The slot ciphertext: AES-256-GCM(mk, `dr_derive_nonce(mk)`, K), 48 bytes.
pub fn dm_v3_slot_seal(msg_key: &[u8; 32], message_key: &[u8; 32]) -> Result<Vec<u8>> {
    dr_message_seal(msg_key, message_key)
}

/// Opens a slot ciphertext to K.
pub fn dm_v3_slot_open(msg_key: &[u8; 32], key_ct: &[u8]) -> Result<[u8; 32]> {
    dr_message_open(msg_key, key_ct)?
        .try_into()
        .map_err(|_| anyhow!("slot plaintext must be 32 bytes"))
}
