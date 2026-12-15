use axum::http::StatusCode;

use crate::auth::middleware::AuthUser;

// ---------------------------------------------------------------------------
// Signing-bytes helpers — delegate to the identity crate
// ---------------------------------------------------------------------------

pub(super) fn envelope_signing_bytes(
    env: &crate::routes::dm_models::EncryptedDmEnvelope,
) -> Vec<u8> {
    if env.v == 2 {
        wavvon_identity::dr_envelope_signing_bytes(
            &env.conv_id,
            env.message_index.unwrap_or(0),
            env.prev_count.unwrap_or(0),
            &env.ciphertext_hex,
            &env.dh_pubkey_hex,
        )
    } else {
        wavvon_identity::dm_envelope_signing_bytes(
            &env.conv_id,
            &env.ciphertext_hex,
            &env.nonce_hex,
            &env.dh_pubkey_hex,
        )
    }
}

/// Verify a 1:1 encrypted DM envelope's signature, tiered by whether a
/// `signer_cert` is attached (docs/docs/decisions.md "Paired-device DMs
/// attribute to canonical via cert-chained envelopes").
///
/// `authoritative_sender` is the pubkey the caller already trusts as the
/// canonical sender: the authenticated session's canonical pubkey for
/// `send_dm`, or `req.sender` for `receive_federated_dm`.
///
/// - `signer_cert` absent: verifies `env.signature_hex` against
///   `authoritative_sender` — today's behavior, unchanged. Returns `None`.
/// - `signer_cert` present: verifies the cert (master→subkey) and the
///   envelope signature against `cert.subkey_pubkey`. Returns
///   `Some(cert.master_pubkey)` so the caller can bind it to
///   `authoritative_sender` however is appropriate for that call site —
///   this helper does not perform that binding itself, since it differs
///   between an authenticated session (trivial) and a federated request
///   (may need a device-registry lookup).
pub(super) fn verify_envelope_sender(
    env: &crate::routes::dm_models::EncryptedDmEnvelope,
    authoritative_sender: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    verify_tiered_signature(
        &envelope_signing_bytes(env),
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
