/// POST /farm/auth/revoke-check — belt-and-braces revocation check for hubs.
///
/// Hubs that want stronger-than-expiry revocation guarantees call this endpoint
/// with the token's `jti` and cache the answer for 60s. The `jti` is not
/// guessable so no auth is required on this endpoint.
use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::state::FarmState;

#[derive(Deserialize)]
pub struct RevokeCheckRequest {
    pub jti: String,
}

#[derive(Serialize)]
pub struct RevokeCheckResponse {
    pub revoked: bool,
}

pub async fn revoke_check(
    State(state): State<Arc<FarmState>>,
    Json(req): Json<RevokeCheckRequest>,
) -> Result<Json<RevokeCheckResponse>, (StatusCode, String)> {
    let revoked = !session_is_live(&state.db, &req.jti).await;
    Ok(Json(RevokeCheckResponse { revoked }))
}

/// A session is live when its jti is known, not revoked and not expired. A
/// database error reads as not live: this gates authentication, so it fails
/// closed.
pub(crate) async fn session_is_live(db: &sqlx::PgPool, jti: &str) -> bool {
    let row: Result<Option<(Option<i64>, i64)>, _> =
        sqlx::query_as("SELECT revoked_at, expires_at FROM farm_sessions WHERE jti = $1")
            .bind(jti)
            .fetch_optional(db)
            .await;
    matches!(row, Ok(Some((None, expires_at))) if crate::unix_now() < expires_at)
}

/// A revocation and the chain that makes it checkable: the farm keeps no
/// chain of its own to judge it against until one reaches it.
#[derive(Deserialize)]
pub struct RevocationBody {
    pub entry: wavvon_identity::RevocationEntry,
    pub control: Vec<wavvon_identity::ControlRecord>,
}

/// The chain to judge `identity_id` by: of the stored and the presented one,
/// what the fork rule prefers. The winner is stored, and a recovery ends the
/// sessions of every device but the one that recovered.
pub async fn judge_chain(
    db: &sqlx::PgPool,
    identity_id: &str,
    presented: Option<&[wavvon_identity::ControlRecord]>,
) -> Result<wavvon_identity::ControlChain, (StatusCode, String)> {
    let err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    let stored_json: Option<String> =
        sqlx::query_scalar("SELECT chain_json FROM farm_control_chains WHERE identity_id = $1")
            .bind(identity_id)
            .fetch_optional(db)
            .await
            .map_err(err)?;
    let stored = stored_json
        .as_deref()
        .and_then(|j| serde_json::from_str::<Vec<wavvon_identity::ControlRecord>>(j).ok())
        .and_then(|r| wavvon_identity::verify_control_chain(identity_id, &r).ok());
    let submitted = match presented {
        Some(r) if !r.is_empty() => Some(
            wavvon_identity::verify_control_chain(identity_id, r)
                .map_err(|e| (StatusCode::UNAUTHORIZED, format!("Bad control chain: {e}")))?,
        ),
        _ => None,
    };
    let (chain, fresh) = match (stored, submitted) {
        (Some(s), Some(n)) => {
            let before = s.head().clone();
            let chain = wavvon_identity::preferred_chain(s, n);
            let fresh = *chain.head() != before;
            (chain, fresh)
        }
        (Some(s), None) => (s, false),
        (None, Some(n)) => (n, true),
        (None, None) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                "A cert needs the control chain it was issued under".to_string(),
            ))
        }
    };
    if fresh {
        let json = serde_json::to_string(chain.records()).unwrap_or_default();
        let mut tx = db.begin().await.map_err(err)?;
        // A row that changed since it was read is left for the next request.
        let taken = sqlx::query(
            "INSERT INTO farm_control_chains (identity_id, chain_json, sequence)
             VALUES ($1, $2, $3)
             ON CONFLICT (identity_id) DO UPDATE SET
                chain_json = excluded.chain_json, sequence = excluded.sequence
             WHERE farm_control_chains.chain_json = $4",
        )
        .bind(identity_id)
        .bind(&json)
        .bind(chain.sequence() as i64)
        .bind(&stored_json)
        .execute(&mut *tx)
        .await
        .map_err(err)?;
        if taken.rows_affected() > 0 && chain.head().kind == wavvon_identity::ControlKind::Recovery
        {
            sqlx::query(
                "UPDATE farm_sessions SET revoked_at = $1
                  WHERE revoked_at IS NULL AND public_key <> $2
                    AND public_key IN
                        (SELECT public_key FROM farm_users WHERE master_pubkey = $3)",
            )
            .bind(crate::unix_now())
            .bind(&chain.head().controller_subkey)
            .bind(identity_id)
            .execute(&mut *tx)
            .await
            .map_err(err)?;
        }
        tx.commit().await.map_err(err)?;
    }
    Ok(chain)
}

/// POST /farm/revocations — a device revocation a hosted hub learned of.
///
/// Unauthenticated like the hub's own revocation route: the master's
/// signature is the whole proof, and anyone relaying a validly signed
/// revocation is doing the user a favour. On a new one, every farm session
/// that device opened is revoked (a session row records the signing device).
pub async fn receive_revocation(
    State(state): State<Arc<FarmState>>,
    Json(body): Json<RevocationBody>,
) -> Result<StatusCode, (StatusCode, String)> {
    let entry = body.entry;
    let chain = judge_chain(&state.db, &entry.identity_id, Some(&body.control)).await?;
    chain
        .verify_revocation(&entry)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad revocation: {e}")))?;
    let now = crate::unix_now();
    let inserted = sqlx::query(
        "INSERT INTO farm_subkey_revocations
            (master_pubkey, subkey_pubkey, revoked_at, signature, received_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (master_pubkey, subkey_pubkey) DO NOTHING",
    )
    .bind(&entry.identity_id)
    .bind(&entry.subkey_pubkey)
    .bind(entry.revoked_at as i64)
    .bind(&entry.signature)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if inserted.rows_affected() > 0 {
        sqlx::query(
            "UPDATE farm_sessions SET revoked_at = $1
             WHERE public_key = $2 AND revoked_at IS NULL",
        )
        .bind(now)
        .bind(&entry.subkey_pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Whether `subkey` is a device `master` has revoked. Fails closed.
pub(crate) async fn device_revoked(db: &sqlx::PgPool, master: &str, subkey: &str) -> bool {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM farm_subkey_revocations
                        WHERE master_pubkey = $1 AND subkey_pubkey = $2)",
    )
    .bind(master)
    .bind(subkey)
    .fetch_one(db)
    .await
    .unwrap_or(true)
}
