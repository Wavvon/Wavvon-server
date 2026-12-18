use axum::http::StatusCode;

use wavvon_identity::DmEnvelopeV3;

use crate::auth::middleware::AuthUser;

// ---------------------------------------------------------------------------
// Signing-bytes helpers — delegate to the identity crate
// ---------------------------------------------------------------------------

/// Largest number of slots an envelope may carry. There is no device limit
/// (the user's direction); this only keeps one request from being unbounded.
pub(super) const MAX_SLOTS: usize = 8192;

fn is_lower_hex(s: &str, bytes: usize) -> bool {
    s.len() == bytes * 2
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// The shape of a v3 envelope, checked the same way at every hub before its
/// signature is: field formats, and one slot per device.
pub(super) fn check_envelope_shape(
    env: &DmEnvelopeV3,
    conv_id: &str,
    message_id: &str,
) -> Result<(), (StatusCode, String)> {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, format!("encrypted_envelope: {m}"));
    if env.v != 3 {
        return Err(bad("only version 3 is accepted"));
    }
    if env.conv_id != conv_id {
        return Err(bad("conv_id does not match the conversation"));
    }
    if env.message_id != message_id || uuid::Uuid::parse_str(message_id).is_err() {
        return Err(bad("message_id must be the sender's fresh UUID"));
    }
    if !wavvon_identity::is_valid_device_id(&env.sender_device_id) {
        return Err(bad("sender_device_id must be 32 lowercase hex characters"));
    }
    if !is_lower_hex(&env.body_nonce_hex, 12) {
        return Err(bad("body_nonce_hex must be 12 bytes of lowercase hex"));
    }
    // AES-GCM adds a 16-byte tag, so an empty body is still 16 bytes.
    if env.body_ct_hex.len() < 32
        || !env.body_ct_hex.len().is_multiple_of(2)
        || !env
            .body_ct_hex
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(bad(
            "body_ct_hex must be lowercase hex of at least 16 bytes",
        ));
    }
    if !is_lower_hex(&env.signature_hex, 64) {
        return Err(bad("signature_hex must be 64 bytes of lowercase hex"));
    }
    if env.slots.is_empty() || env.slots.len() > MAX_SLOTS {
        return Err(bad("slots must hold between 1 and 8192 entries"));
    }
    let mut seen = std::collections::HashSet::new();
    for slot in &env.slots {
        if !wavvon_identity::is_valid_device_id(&slot.device_id) {
            return Err(bad(
                "a slot's device_id must be 32 lowercase hex characters",
            ));
        }
        if !seen.insert(slot.device_id.as_str()) {
            return Err(bad("two slots for one device"));
        }
        if !is_lower_hex(&slot.dh_pubkey_hex, 32) {
            return Err(bad(
                "a slot's dh_pubkey_hex must be 32 bytes of lowercase hex",
            ));
        }
        // K is 32 bytes and AES-GCM adds a 16-byte tag.
        if !is_lower_hex(&slot.key_ct_hex, 48) {
            return Err(bad("a slot's key_ct_hex must be 48 bytes of lowercase hex"));
        }
    }
    Ok(())
}

/// Verify a v3 envelope's signature, tiered by whether a `signer_cert` is
/// attached (docs/docs/decisions.md "Paired-device DMs attribute to canonical
/// via cert-chained envelopes").
///
/// `authoritative_sender` is the pubkey the caller already trusts as the
/// canonical sender: the authenticated session's canonical pubkey for
/// `send_dm`, or `req.sender` for `receive_federated_dm`.
///
/// - `signer_cert` absent: verifies `env.signature_hex` against
///   `authoritative_sender`. Returns `None`.
/// - `signer_cert` present: verifies the cert (master→subkey) and the
///   envelope signature against `cert.subkey_pubkey`. Returns
///   `Some(cert.master_pubkey)` so the caller can bind it to
///   `authoritative_sender` however is appropriate for that call site —
///   this helper does not perform that binding itself, since it differs
///   between an authenticated session (trivial) and a federated request
///   (may need a device-registry lookup).
pub(super) fn verify_envelope_sender(
    env: &DmEnvelopeV3,
    authoritative_sender: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    if env.sender_pubkey != authoritative_sender {
        return Err((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope.sender_pubkey must match the sender".to_string(),
        ));
    }
    verify_tiered_signature(
        &env.to_signing_bytes(),
        &env.signature_hex,
        env.signer_cert.as_ref(),
        authoritative_sender,
        "envelope",
    )
}

/// The tiered check itself, for every payload a paired device can sign.
///
/// Extracted because it is the same rule three times over — the 1:1 envelope,
/// the group envelope and the sender-key distribution — and it had been
/// implemented once. The other two verified against the canonical pubkey with
/// no cert tier at all, which a paired device cannot produce a signature for:
/// it holds its own subkey and the cert naming it, and nothing else. So group
/// DMs did not work from any device except the one that created the identity,
/// and neither did distributing the sender key needed to start one.
///
/// `what` names the payload in the error: three call sites all reporting
/// "Invalid signature" would tell an operator nothing.
pub(super) fn verify_tiered_signature(
    msg: &[u8],
    signature_hex: &str,
    signer_cert: Option<&wavvon_identity::SubkeyCert>,
    authoritative_sender: &str,
    what: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad signature hex: {e}")))?;

    match signer_cert {
        None => {
            wavvon_identity::verify_signature(authoritative_sender, msg, &sig_bytes).map_err(
                |e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("Invalid {what} signature: {e}"),
                    )
                },
            )?;
            Ok(None)
        }
        Some(cert) => {
            cert.verify()
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid signer cert: {e}")))?;
            wavvon_identity::verify_signature(&cert.subkey_pubkey, msg, &sig_bytes).map_err(
                |e| {
                    (
                        StatusCode::BAD_REQUEST,
                        format!("Invalid {what} signature: {e}"),
                    )
                },
            )?;
            Ok(Some(cert.master_pubkey.clone()))
        }
    }
}

/// The binding half: a cert only speaks for the identity it belongs to.
///
/// Without it a valid cert from *any* identity would let its holder sign as
/// this session — the signature checks out against that cert's subkey, and
/// nothing has said the cert is this user's.
pub(super) fn bind_cert_master(
    cert_master: Option<String>,
    user: &AuthUser,
) -> Result<(), (StatusCode, String)> {
    let Some(master) = cert_master else {
        return Ok(());
    };
    if Some(master.as_str()) != user.master_pubkey.as_deref() {
        return Err((
            StatusCode::BAD_REQUEST,
            "signer_cert master does not match the authenticated session".to_string(),
        ));
    }
    Ok(())
}
