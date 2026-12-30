//! The recovery policy (`docs/docs/identity-recovery-guardians.md` §3-§4): the
//! controller-signed document that names the guardians, the threshold, the
//! wait and the home hubs, and the lookup a recovering device uses to find an
//! identity by its recovery phrase.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use wavvon_identity::{FactorKind, RecoveryPolicy};

use crate::auth::handlers::unix_timestamp;
use crate::identity_chain;
use crate::identity_recovery::{self as recovery, ApiErr};
use crate::recovery_way_back as way_back;
use crate::state::AppState;

fn bad(msg: impl Into<String>) -> ApiErr {
    (StatusCode::BAD_REQUEST, msg.into())
}

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// `GET /identity/{id}/recovery-policy`: public, because a peer needs it to
/// check a recovery. Friends appear only as commitments.
pub async fn get_policy(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<RecoveryPolicy>, ApiErr> {
    recovery::load_policy(&state.db, &identity_id)
        .await?
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No recovery policy".to_string()))
}

/// The longest wait a policy may ask for: a request holds its place until the
/// wait is over.
const MAX_WAIT_SECONDS: u64 = 90 * 86_400;

fn normalized(url: &str) -> &str {
    url.trim_end_matches('/')
}

/// The checks every home hub applies to a policy: its own shape (at least two
/// guardians, K in range, a wait of 1 to 90 days, no single hub able to reach K), the
/// controller's signature, the head of the chain carrying it, and the home hubs
/// matching the designation this hub holds.
pub async fn check_policy(
    state: &AppState,
    identity_id: &str,
    policy: &RecoveryPolicy,
) -> Result<(), ApiErr> {
    if policy.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    policy.validate().map_err(|e| {
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("Refused policy: {e}"),
        )
    })?;
    if policy.wait_seconds > MAX_WAIT_SECONDS {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            format!("The wait is at most {} days", MAX_WAIT_SECONDS / 86_400),
        ));
    }
    let chain = identity_chain::require_chain(&state.db, identity_id).await?;
    let hash = policy.record_hash().map_err(|e| bad(e.to_string()))?;
    chain
        .verify_signed_record(
            policy.control_seq,
            &policy.to_signing_bytes(),
            &policy.signature,
            &hash,
        )
        .map_err(|e| bad(format!("Bad policy: {e}")))?;
    if !chain.anchors_policy(&hash) {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "The control chain does not carry that policy: transfer to a new controller key that does"
                .to_string(),
        ));
    }

    let designation = recovery::load_designation(&state.db, identity_id)
        .await?
        .ok_or((
            StatusCode::CONFLICT,
            "This hub holds no home hub list for the identity".to_string(),
        ))?;
    let mut listed: Vec<&str> = designation.hubs.iter().map(|u| normalized(u)).collect();
    let mut named: Vec<&str> = policy
        .home_hubs
        .iter()
        .map(|h| normalized(&h.url))
        .collect();
    listed.sort_unstable();
    named.sort_unstable();
    if listed != named {
        return Err((
            StatusCode::CONFLICT,
            "The policy's home hubs are not the identity's home hub list".to_string(),
        ));
    }
    if !policy.has_hub(&state.hub_identity.public_key_hex()) {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub is not a home hub in that policy".to_string(),
        ));
    }
    Ok(())
}

/// `PUT /identity/{id}/recovery-policy`: store a controller-signed policy.
/// Unauthenticated like every personal-axis write (the master writes to every
/// home hub and holds a session with at most one); the signature is the proof.
/// A higher `sequence` replaces the stored one, which stays a way back for 30
/// days, and a locked request (every guardian proven) refuses it.
pub async fn put_policy(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(policy): Json<RecoveryPolicy>,
) -> Result<StatusCode, ApiErr> {
    let held = way_back::current(&state.db, &identity_id).await?;
    // Two paths of a client may send the policy it just signed.
    if held.as_ref().is_some_and(|h| h.policy == policy) {
        return Ok(StatusCode::OK);
    }
    if recovery::has_locked_request(&state.db, &identity_id).await? {
        return Err((
            StatusCode::CONFLICT,
            "A recovery that used every guardian is running: no new policy until it ends"
                .to_string(),
        ));
    }
    check_policy(&state, &identity_id, &policy).await?;
    // A policy the head no longer carries is dead, and so is its sequence.
    if let Some(seq) = held.as_ref().map(|h| h.policy.sequence) {
        if policy.sequence <= seq {
            return Err((
                StatusCode::CONFLICT,
                format!("sequence must exceed current ({seq})"),
            ));
        }
    }
    crate::routes::recovery_guardians::check_factors_enrolled(&state, &identity_id, &policy)
        .await?;
    if let Some(held) = &held {
        way_back::remember(&state.db, &identity_id, held, unix_timestamp()).await?;
    }
    store_policy(&state, &identity_id, &policy).await?;
    recovery::void_stale(&state.db, &identity_id, None).await?;
    Ok(StatusCode::OK)
}

pub(crate) async fn store_policy(
    state: &AppState,
    identity_id: &str,
    policy: &RecoveryPolicy,
) -> Result<(), ApiErr> {
    let hash = policy.record_hash().map_err(|e| bad(e.to_string()))?;
    let json = serde_json::to_string(policy).map_err(|e| db_err(e.to_string()))?;
    let mut tx = state.db.begin().await.map_err(db_err)?;
    sqlx::query(
        "INSERT INTO recovery_policies
            (identity_id, sequence, control_seq, policy_json, policy_hash, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (identity_id) DO UPDATE SET
            sequence = excluded.sequence, control_seq = excluded.control_seq,
            policy_json = excluded.policy_json, policy_hash = excluded.policy_hash,
            updated_at = excluded.updated_at",
    )
    .bind(identity_id)
    .bind(policy.sequence as i64)
    .bind(policy.control_seq as i64)
    .bind(&json)
    .bind(&hash)
    .bind(unix_timestamp())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    sqlx::query("DELETE FROM recovery_phrase_keys WHERE identity_id = $1")
        .bind(identity_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for factor in policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Phrase)
    {
        sqlx::query(
            "INSERT INTO recovery_phrase_keys (phrase_pubkey, identity_id) VALUES ($1, $2)
             ON CONFLICT DO NOTHING",
        )
        .bind(&factor.public_data[0])
        .bind(identity_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(())
}

#[derive(Deserialize)]
pub struct LookupQuery {
    pub phrase_pubkey: String,
}

#[derive(Serialize)]
pub struct LookupHit {
    pub identity_id: String,
    pub policy_sequence: u64,
}

/// `GET /identity/recovery-lookup?phrase_pubkey=`: the identities whose policy
/// names this recovery-phrase key, or did up to 30 days ago, for a device that holds only the words
/// (identity-recovery-flow.md §1, step 1). The policy is public already.
pub async fn lookup(
    State(state): State<Arc<AppState>>,
    Query(q): Query<LookupQuery>,
) -> Result<Json<Vec<LookupHit>>, ApiErr> {
    if q.phrase_pubkey.len() != 64 || !q.phrase_pubkey.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(bad("phrase_pubkey must be 64 hex characters"));
    }
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT identity_id, MAX(sequence) FROM (
             SELECT k.identity_id, p.sequence FROM recovery_phrase_keys k
               JOIN recovery_policies p ON p.identity_id = k.identity_id
              WHERE k.phrase_pubkey = $1
             UNION ALL
             SELECT identity_id, (policy_json::jsonb->>'sequence')::BIGINT
               FROM recovery_way_backs WHERE $1 = ANY(phrase_keys) AND until > $2
         ) t GROUP BY identity_id ORDER BY identity_id LIMIT 20",
    )
    .bind(q.phrase_pubkey.to_ascii_lowercase())
    .bind(unix_timestamp())
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(
        rows.into_iter()
            .map(|(identity_id, seq)| LookupHit {
                identity_id,
                policy_sequence: seq as u64,
            })
            .collect(),
    ))
}
