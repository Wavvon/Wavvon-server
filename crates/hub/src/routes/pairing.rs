use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::IntoResponse;
use axum::Json;
use sqlx::Row;
use wavvon_identity::{
    PairingClaim, PairingComplete, PairingOffer, PairingRefuse, PairingStatus, SubkeyCert,
};

use crate::auth::handlers::unix_timestamp;
use crate::routes::identity::{bad, db_err};
use crate::state::AppState;

const MAX_OFFER_LIFETIME_SECS: u64 = 300;

/// Largest history bundle the hub keeps for a pairing: the ciphertext of the
/// confirming device's local messages, attachments included
/// (multi-device-dms-plan.md §1).
pub const HISTORY_BODY_LIMIT: usize = 100 * 1024 * 1024;

/// How long a bundle outlives its offer, so a slow download still finds it.
const HISTORY_GRACE_SECS: i64 = 3600;

async fn prune_expired(pool: &sqlx::PgPool) {
    let now = unix_timestamp();
    let _ = sqlx::query("DELETE FROM pairing_offers WHERE expires_at < $1")
        .bind(now)
        .execute(pool)
        .await;
    let _ = sqlx::query("DELETE FROM pairing_history WHERE expires_at < $1")
        .bind(now)
        .execute(pool)
        .await;
}

pub async fn post_offer(
    State(state): State<Arc<AppState>>,
    Json(offer): Json<PairingOffer>,
) -> Result<StatusCode, (StatusCode, String)> {
    let chain = crate::identity_chain::require_chain(&state.db, &offer.identity_id).await?;
    let head_hash = chain
        .head_hash()
        .map_err(|e| db_err(format!("head hash: {e}")))?;
    if offer.control_seq != chain.sequence() || offer.head_hash != head_hash {
        return Err((
            StatusCode::CONFLICT,
            "The offer was made against another control head".to_string(),
        ));
    }
    offer
        .verify_signature(chain.head_controller())
        .map_err(|e| bad(format!("Bad signature: {e}")))?;

    if offer.expires_at <= offer.issued_at {
        return Err(bad("expires_at must exceed issued_at"));
    }
    if offer.expires_at.saturating_sub(offer.issued_at) > MAX_OFFER_LIFETIME_SECS {
        return Err(bad("offer lifetime exceeds 5 minutes"));
    }
    let now = unix_timestamp() as u64;
    if offer.expires_at <= now {
        return Err(bad("offer is already expired"));
    }
    if offer.pairing_token.len() < 32 {
        return Err(bad("pairing_token too short"));
    }

    prune_expired(&state.db).await;

    let home_hubs_json = serde_json::to_string(&offer.home_hubs)
        .map_err(|e| db_err(format!("serialize home_hubs: {e}")))?;

    sqlx::query(
        "INSERT INTO pairing_offers
            (pairing_token, identity_id, home_hubs_json, issued_at, expires_at,
             offer_signature, state, created_at, updated_at, control_seq, head_hash)
         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7, $8, $9, $10)
         ON CONFLICT(pairing_token) DO NOTHING",
    )
    .bind(&offer.pairing_token)
    .bind(&offer.identity_id)
    .bind(&home_hubs_json)
    .bind(offer.issued_at as i64)
    .bind(offer.expires_at as i64)
    .bind(&offer.signature)
    .bind(unix_timestamp())
    .bind(unix_timestamp())
    .bind(offer.control_seq as i64)
    .bind(&offer.head_hash)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(StatusCode::OK)
}

pub async fn post_claim(
    State(state): State<Arc<AppState>>,
    Json(claim): Json<PairingClaim>,
) -> Result<StatusCode, (StatusCode, String)> {
    claim.verify().map_err(|e| bad(format!("Bad proof: {e}")))?;

    prune_expired(&state.db).await;

    let row = sqlx::query("SELECT state, expires_at FROM pairing_offers WHERE pairing_token = $1")
        .bind(&claim.pairing_token)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or((
            StatusCode::NOT_FOUND,
            "Unknown or expired token".to_string(),
        ))?;

    let current_state: String = row.get("state");
    let expires_at: i64 = row.get("expires_at");
    if expires_at < unix_timestamp() {
        return Err((StatusCode::GONE, "Token expired".to_string()));
    }
    if current_state != "pending" {
        return Err((
            StatusCode::CONFLICT,
            format!("Offer already in state '{current_state}'"),
        ));
    }

    sqlx::query(
        "UPDATE pairing_offers SET
            state = 'claimed',
            subkey_pubkey = $1,
            device_label = $2,
            claim_proof = $3,
            updated_at = $4
         WHERE pairing_token = $5 AND state = 'pending'",
    )
    .bind(&claim.subkey_pubkey)
    .bind(&claim.device_label)
    .bind(&claim.proof)
    .bind(unix_timestamp())
    .bind(&claim.pairing_token)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(StatusCode::OK)
}

pub async fn post_complete(
    State(state): State<Arc<AppState>>,
    Json(complete): Json<PairingComplete>,
) -> Result<StatusCode, (StatusCode, String)> {
    let chain = crate::identity_chain::require_chain(&state.db, &complete.cert.identity_id).await?;
    chain
        .verify_cert(&complete.cert)
        .map_err(|e| bad(format!("Bad cert: {e}")))?;

    prune_expired(&state.db).await;

    let row = sqlx::query(
        "SELECT state, identity_id, subkey_pubkey, expires_at
         FROM pairing_offers WHERE pairing_token = $1",
    )
    .bind(&complete.pairing_token)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or((
        StatusCode::NOT_FOUND,
        "Unknown or expired token".to_string(),
    ))?;

    let current_state: String = row.get("state");
    let offer_master: String = row.get("identity_id");
    let claimed_subkey: Option<String> = row.get("subkey_pubkey");
    let expires_at: i64 = row.get("expires_at");

    if expires_at < unix_timestamp() {
        return Err((StatusCode::GONE, "Token expired".to_string()));
    }
    if current_state != "claimed" {
        return Err((
            StatusCode::CONFLICT,
            format!("Offer not in 'claimed' state (current: '{current_state}')"),
        ));
    }

    if complete.cert.identity_id != offer_master {
        return Err(bad("cert identity_id doesn't match offer"));
    }
    if Some(&complete.cert.subkey_pubkey) != claimed_subkey.as_ref() {
        return Err(bad("cert subkey_pubkey doesn't match claim"));
    }

    let cert_json = serde_json::to_string(&complete.cert)
        .map_err(|e| db_err(format!("serialize cert: {e}")))?;
    let fallback_json = serde_json::to_string(&complete.cert.fallback_hubs)
        .map_err(|e| db_err(format!("serialize fallback_hubs: {e}")))?;

    let mut tx = state.db.begin().await.map_err(db_err)?;

    sqlx::query(
        "INSERT INTO subkey_certs
            (identity_id, subkey_pubkey, device_label, issued_at,
             not_after, fallback_hubs_json, signature, registered_at, control_seq)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT(identity_id, subkey_pubkey) DO UPDATE SET
            control_seq = excluded.control_seq,
            device_label = excluded.device_label,
            issued_at = excluded.issued_at,
            not_after = excluded.not_after,
            fallback_hubs_json = excluded.fallback_hubs_json,
            signature = excluded.signature",
    )
    .bind(&complete.cert.identity_id)
    .bind(&complete.cert.subkey_pubkey)
    .bind(&complete.cert.device_label)
    .bind(complete.cert.issued_at as i64)
    .bind(complete.cert.not_after.map(|t| t as i64))
    .bind(&fallback_json)
    .bind(&complete.cert.signature)
    .bind(unix_timestamp())
    .bind(complete.cert.control_seq as i64)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    sqlx::query(
        "UPDATE pairing_offers SET
            state = 'complete',
            cert_json = $1,
            wrapped_key_hex = $2,
            wrapped_history_key_hex = $3,
            history_sha256 = $4,
            updated_at = $5
         WHERE pairing_token = $6 AND state = 'claimed'",
    )
    .bind(&cert_json)
    .bind(&complete.wrapped_blob_key_hex)
    .bind(&complete.wrapped_history_key_hex)
    .bind(&complete.history_sha256)
    .bind(unix_timestamp())
    .bind(&complete.pairing_token)
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    tx.commit().await.map_err(db_err)?;

    Ok(StatusCode::OK)
}

/// The master turned the claiming device down: that device stops waiting, and
/// the offer can no longer be claimed or completed. A completed one stands.
pub async fn post_refuse(
    State(state): State<Arc<AppState>>,
    Json(refuse): Json<PairingRefuse>,
) -> Result<StatusCode, (StatusCode, String)> {
    let done = sqlx::query(
        "UPDATE pairing_offers SET state = 'refused', updated_at = $1
         WHERE pairing_token = $2 AND state <> 'complete'",
    )
    .bind(unix_timestamp())
    .bind(&refuse.pairing_token)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err((
            StatusCode::NOT_FOUND,
            "Unknown or completed token".to_string(),
        ));
    }
    Ok(StatusCode::OK)
}

pub async fn get_status(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Json<PairingStatus>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT state, expires_at, subkey_pubkey, device_label, cert_json, wrapped_key_hex,
                wrapped_history_key_hex, history_sha256,
                EXISTS (SELECT 1 FROM identity_control c
                         WHERE c.identity_id = o.identity_id AND c.sequence > o.control_seq)
                    AS outdated
         FROM pairing_offers o WHERE pairing_token = $1",
    )
    .bind(&token)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let row = row.ok_or((StatusCode::NOT_FOUND, "Unknown token".to_string()))?;

    let expires_at: i64 = row.get("expires_at");
    if expires_at < unix_timestamp() {
        return Ok(Json(PairingStatus::Expired));
    }

    let state_str: String = row.get("state");
    let status = match state_str.as_str() {
        // The new device would refuse it: the control chain moved on since.
        "pending" if row.get("outdated") => PairingStatus::Expired,
        "pending" => PairingStatus::Pending,
        "refused" => PairingStatus::Refused,
        "claimed" => {
            let subkey_pubkey: String = row.get("subkey_pubkey");
            let device_label: String = row.get("device_label");
            PairingStatus::Claimed {
                subkey_pubkey,
                device_label,
            }
        }
        "complete" => {
            let cert_json: String = row.get("cert_json");
            let wrapped_blob_key_hex: String = row.get("wrapped_key_hex");
            let wrapped_history_key_hex: Option<String> = row.get("wrapped_history_key_hex");
            let history_sha256: Option<String> = row.get("history_sha256");
            let cert: SubkeyCert = serde_json::from_str(&cert_json)
                .map_err(|e| db_err(format!("parse cert_json: {e}")))?;
            PairingStatus::Complete {
                cert,
                wrapped_blob_key_hex,
                wrapped_history_key_hex,
                history_sha256,
            }
        }
        other => {
            return Err(db_err(format!("unknown state: {other}")));
        }
    };

    Ok(Json(status))
}

/// The confirming device uploads the history bundle it encrypted under a fresh
/// key H, after the new device has claimed the offer. The hub holds opaque
/// ciphertext for at most an hour past the offer's expiry and never the key:
/// H travels in `PairingComplete.wrapped_history_key_hex`. The token is the
/// unguessable secret, as for the status route.
pub async fn post_history(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    body: Bytes,
) -> Result<StatusCode, (StatusCode, String)> {
    if body.is_empty() {
        return Err(bad("empty history bundle"));
    }
    prune_expired(&state.db).await;
    let row = sqlx::query("SELECT state, expires_at FROM pairing_offers WHERE pairing_token = $1")
        .bind(&token)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or((StatusCode::NOT_FOUND, "Unknown token".to_string()))?;
    let state_str: String = row.get("state");
    if state_str != "claimed" && state_str != "complete" {
        return Err((
            StatusCode::CONFLICT,
            format!("Offer not claimed yet (current: '{state_str}')"),
        ));
    }
    let expires_at: i64 = row.get("expires_at");
    let inserted = sqlx::query(
        "INSERT INTO pairing_history (pairing_token, data, sha256, expires_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT (pairing_token) DO NOTHING",
    )
    .bind(&token)
    .bind(body.as_ref())
    .bind(wavvon_identity::history_sha256_hex(&body))
    .bind(expires_at + HISTORY_GRACE_SECS)
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected();
    if inserted == 0 {
        return Err((
            StatusCode::CONFLICT,
            "A history bundle was already uploaded".to_string(),
        ));
    }
    Ok(StatusCode::OK)
}

/// The new device downloads the bundle once; it is deleted as it is read.
pub async fn get_history(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    prune_expired(&state.db).await;
    let data: Option<Vec<u8>> =
        sqlx::query_scalar("DELETE FROM pairing_history WHERE pairing_token = $1 RETURNING data")
            .bind(&token)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    let data = data.ok_or((
        StatusCode::NOT_FOUND,
        "No history for that token".to_string(),
    ))?;
    Ok(([(header::CONTENT_TYPE, "application/octet-stream")], data))
}
