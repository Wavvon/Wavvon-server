use axum::http::StatusCode;

use wavvon_identity::DmEnvelopeV3;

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
///   `Some(cert.identity_id)` so the caller can bind it to
///   `authoritative_sender` however is appropriate for that call site —
///   this helper does not perform that binding itself, since it differs
///   between an authenticated session (trivial) and a federated request
///   (may need a device-registry lookup).
pub(super) async fn verify_envelope_sender(
    state: &crate::state::AppState,
    env: &DmEnvelopeV3,
    authoritative_sender: &str,
    hint: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if env.sender_pubkey != authoritative_sender {
        return Err((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope.sender_pubkey must match the sender".to_string(),
        ));
    }
    verify_tiered_signature(
        state,
        &env.to_signing_bytes(),
        &env.signature_hex,
        env.signer_cert.as_ref(),
        authoritative_sender,
        "envelope",
        hint,
    )
    .await
}

/// The tiered check itself, for every payload a paired device can sign.
///
/// A device signs with its own subkey and carries the cert naming it. The cert
/// must belong to the sender (the identity id is the sender's key) and be live
/// under the sender's control chain: the one this hub holds, or else the one
/// the sender's hub serves (`hint`), which is verified and not stored.
///
/// `what` names the payload in the error: three call sites all reporting
/// "Invalid signature" would tell an operator nothing.
pub(super) async fn verify_tiered_signature(
    state: &crate::state::AppState,
    msg: &[u8],
    signature_hex: &str,
    signer_cert: Option<&wavvon_identity::SubkeyCert>,
    authoritative_sender: &str,
    what: &str,
    hint: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    let sig_bytes = hex::decode(signature_hex)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad signature hex: {e}")))?;
    let invalid = |e: String| {
        (
            StatusCode::BAD_REQUEST,
            format!("Invalid {what} signature: {e}"),
        )
    };

    match signer_cert {
        None => wavvon_identity::verify_signature(authoritative_sender, msg, &sig_bytes)
            .map_err(|e| invalid(e.to_string())),
        Some(cert) => {
            if cert.identity_id != authoritative_sender {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "signer_cert does not belong to the sender".to_string(),
                ));
            }
            verify_cert_live(state, cert, hint)
                .await
                .map_err(|e| (StatusCode::BAD_REQUEST, format!("Invalid signer cert: {e}")))?;
            wavvon_identity::verify_signature(&cert.subkey_pubkey, msg, &sig_bytes)
                .map_err(|e| invalid(e.to_string()))
        }
    }
}

/// Whether `cert` is live under its identity's chain, looked up here and then
/// at `hint`.
async fn verify_cert_live(
    state: &crate::state::AppState,
    cert: &wavvon_identity::SubkeyCert,
    hint: Option<&str>,
) -> Result<(), String> {
    let id = &cert.identity_id;
    if let Some(chain) = crate::identity_chain::load_chain(&state.db, id)
        .await
        .map_err(|(_, m)| m)?
    {
        if chain.verify_cert(cert).is_ok() {
            return Ok(());
        }
    }
    let hub = hint.ok_or_else(|| "no control chain covers this cert".to_string())?;
    let records = state
        .federation_client
        .get_control(hub, id)
        .await
        .map_err(|e| format!("could not read the control chain: {e}"))?;
    let chain = wavvon_identity::verify_control_chain(id, &records).map_err(|e| e.to_string())?;
    chain.verify_cert(cert).map_err(|e| e.to_string())
}
