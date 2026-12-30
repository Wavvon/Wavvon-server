//! Recovery requests at a home hub (`docs/docs/identity-recovery-flow.md`).
//!
//! A request runs at one home hub, the "running hub", and is announced to the
//! others before its clock starts. Every home hub keeps the request, the proofs
//! and the cancels it hears of; only the running hub signs the vouch. This
//! module holds the rules; `routes/recovery_requests.rs` is the HTTP shell and
//! `recovery_worker.rs` the clock.

use futures_util::StreamExt;
use std::sync::Arc;

use axum::http::StatusCode;
use serde::Serialize;
use sqlx::{PgPool, Row};
use wavvon_identity::{
    ControlChain, ControlKind, FactorProof, HomeHubList, RecoveryCancel, RecoveryPolicy,
    RecoveryRequest, RecoveryVouch, MAX_OPEN_REQUESTS, REQUEST_EXPIRY_SECONDS,
};

use crate::auth::handlers::unix_timestamp;
use crate::identity_chain;
use crate::recovery_way_back::{self as way_back, Basis};
use crate::state::AppState;

pub type ApiErr = (StatusCode, String);

/// Announcement passes before a running hub starts its clock without a home
/// hub it could not reach (the worker makes one pass every half minute).
pub const ANNOUNCE_MAX_ATTEMPTS: i32 = 5;
/// How far a new request's `opened_at` may be from the hub's clock.
pub const OPEN_SKEW_SECS: i64 = 600;

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

fn is_key_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn valid_request_id(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// A request as this hub stores it.
pub struct StoredRequest {
    pub request: RecoveryRequest,
    pub request_hash: String,
    pub state: String,
    pub locked: bool,
    pub clock_started_at: Option<i64>,
    pub wait_seconds: i64,
    pub announced: Vec<String>,
    pub attempts: i32,
    /// A change came after it: it needs every guardian for good.
    pub earlier: bool,
}

impl StoredRequest {
    pub fn is_open(&self) -> bool {
        self.state == "open"
    }

    /// When the wait ends by this hub's clock: from the later of the hub
    /// starting its clock and the request's own `opened_at`, so a backdated
    /// request never shortens it.
    pub fn wait_ends_at(&self) -> Option<i64> {
        self.clock_started_at
            .map(|c| c.max(self.request.opened_at as i64) + self.wait_seconds)
    }

    pub fn expires_at(&self) -> Option<i64> {
        self.wait_ends_at()
            .map(|t| t + REQUEST_EXPIRY_SECONDS as i64)
    }
}

fn stored_from_row(row: &sqlx::postgres::PgRow) -> Result<StoredRequest, ApiErr> {
    let request = serde_json::from_str(&row.get::<String, _>("request_json"))
        .map_err(|e| db_err(format!("recovery_requests.request_json: {e}")))?;
    let announced =
        serde_json::from_str(&row.get::<String, _>("announced_json")).unwrap_or_default();
    Ok(StoredRequest {
        request,
        request_hash: row.get("request_hash"),
        state: row.get("state"),
        locked: row.get("locked"),
        clock_started_at: row.get("clock_started_at"),
        wait_seconds: row.get("wait_seconds"),
        announced,
        attempts: row.get("announce_attempts"),
        earlier: row.get("earlier"),
    })
}

const REQUEST_COLUMNS: &str = "request_hash, request_json, state, locked, clock_started_at,
     wait_seconds, announced_json, announce_attempts, earlier";

pub async fn load_request(
    db: &PgPool,
    identity_id: &str,
    request_id: &str,
) -> Result<Option<StoredRequest>, ApiErr> {
    let row = sqlx::query(&format!(
        "SELECT {REQUEST_COLUMNS} FROM recovery_requests
          WHERE identity_id = $1 AND request_id = $2"
    ))
    .bind(identity_id)
    .bind(request_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    row.as_ref().map(stored_from_row).transpose()
}

pub async fn load_request_by_hash(
    db: &PgPool,
    request_hash: &str,
) -> Result<Option<StoredRequest>, ApiErr> {
    let row = sqlx::query(&format!(
        "SELECT {REQUEST_COLUMNS} FROM recovery_requests WHERE request_hash = $1"
    ))
    .bind(request_hash)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    row.as_ref().map(stored_from_row).transpose()
}

pub async fn list_open(db: &PgPool, identity_id: &str) -> Result<Vec<StoredRequest>, ApiErr> {
    let rows = sqlx::query(&format!(
        "SELECT {REQUEST_COLUMNS} FROM recovery_requests
          WHERE identity_id = $1 AND state = 'open' ORDER BY opened_at"
    ))
    .bind(identity_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    rows.iter().map(stored_from_row).collect()
}

pub async fn load_policy(db: &PgPool, identity_id: &str) -> Result<Option<RecoveryPolicy>, ApiErr> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT policy_json FROM recovery_policies WHERE identity_id = $1")
            .bind(identity_id)
            .fetch_optional(db)
            .await
            .map_err(db_err)?;
    json.map(|j| {
        serde_json::from_str(&j).map_err(|e| db_err(format!("recovery_policies.policy_json: {e}")))
    })
    .transpose()
}

/// The home hub list this hub holds, or `None`.
pub async fn load_designation(
    db: &PgPool,
    identity_id: &str,
) -> Result<Option<HomeHubList>, ApiErr> {
    let row = sqlx::query(
        "SELECT identity_id, control_seq, hubs_json, issued_at, sequence, signature
           FROM home_hub_designations WHERE identity_id = $1",
    )
    .bind(identity_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    let Some(row) = row else { return Ok(None) };
    let hubs = serde_json::from_str(&row.get::<String, _>("hubs_json"))
        .map_err(|e| db_err(format!("hubs_json: {e}")))?;
    Ok(Some(HomeHubList {
        identity_id: row.get("identity_id"),
        control_seq: row.get::<i64, _>("control_seq") as u64,
        hubs,
        issued_at: row.get::<i64, _>("issued_at") as u64,
        sequence: row.get::<i64, _>("sequence") as u64,
        signature: row.get("signature"),
    }))
}

pub async fn load_proofs(db: &PgPool, request_hash: &str) -> Result<Vec<FactorProof>, ApiErr> {
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT proof_json FROM recovery_proofs WHERE request_hash = $1 ORDER BY factor_id",
    )
    .bind(request_hash)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|j| {
            serde_json::from_str(j).map_err(|e| db_err(format!("recovery_proofs.proof_json: {e}")))
        })
        .collect()
}

pub async fn load_vouch(db: &PgPool, request_hash: &str) -> Result<Option<RecoveryVouch>, ApiErr> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT vouch_json FROM recovery_vouches WHERE request_hash = $1")
            .bind(request_hash)
            .fetch_optional(db)
            .await
            .map_err(db_err)?;
    json.map(|j| {
        serde_json::from_str(&j).map_err(|e| db_err(format!("recovery_vouches.vouch_json: {e}")))
    })
    .transpose()
}

/// The other home hubs of `policy`: every hub but this one.
pub fn other_hubs(state: &AppState, policy: &RecoveryPolicy) -> Vec<String> {
    let own = state.hub_identity.public_key_hex();
    policy
        .home_hubs
        .iter()
        .filter(|h| h.hub_pubkey != own)
        .map(|h| h.url.clone())
        .collect()
}

async fn void(db: &PgPool, request_hash: &str) -> Result<(), ApiErr> {
    sqlx::query(
        "UPDATE recovery_requests SET state = 'void' WHERE request_hash = $1 AND state = 'open'",
    )
    .bind(request_hash)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// What an opened request is judged by, or `None` when nothing here answers for
/// it any more. A request that was once from before a change stays one, even if
/// the settings it was made against are saved again.
pub async fn basis_of(
    db: &PgPool,
    stored: &StoredRequest,
    chain: &ControlChain,
) -> Result<Option<Basis>, ApiErr> {
    let basis = way_back::resolve(db, &stored.request, chain, None).await?;
    Ok(basis.map(|b| Basis {
        earlier: b.earlier || stored.earlier,
        ..b
    }))
}

/// Closes every open request of the identity that nothing here answers for any
/// more, except `keep`. Used when the head, the policy or the home hub list
/// changes: a
/// request made before the change goes on through the way back, and from then on
/// needs every guardian.
pub async fn void_stale(db: &PgPool, identity_id: &str, keep: Option<&str>) -> Result<(), ApiErr> {
    let chain = identity_chain::load_chain(db, identity_id).await?;
    for stored in list_open(db, identity_id).await? {
        if keep == Some(stored.request_hash.as_str()) {
            continue;
        }
        let basis = match &chain {
            Some(chain) => basis_of(db, &stored, chain).await?,
            None => None,
        };
        match basis {
            None => void(db, &stored.request_hash).await?,
            Some(b) if b.earlier && !stored.earlier => {
                sqlx::query("UPDATE recovery_requests SET earlier = TRUE WHERE request_hash = $1")
                    .bind(&stored.request_hash)
                    .execute(db)
                    .await
                    .map_err(db_err)?;
            }
            Some(_) => {}
        }
    }
    Ok(())
}

/// Writes a home hub list as the one this hub holds. The caller has checked it.
pub async fn store_designation(db: &PgPool, list: &HomeHubList) -> Result<(), ApiErr> {
    let hubs_json = serde_json::to_string(&list.hubs).map_err(db_err)?;
    sqlx::query(
        "INSERT INTO home_hub_designations
            (identity_id, control_seq, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT(identity_id) DO UPDATE SET
            control_seq = excluded.control_seq,
            hubs_json = excluded.hubs_json,
            issued_at = excluded.issued_at,
            sequence  = excluded.sequence,
            signature = excluded.signature,
            updated_at = excluded.updated_at",
    )
    .bind(&list.identity_id)
    .bind(list.control_seq as i64)
    .bind(&hubs_json)
    .bind(list.issued_at as i64)
    .bind(list.sequence as i64)
    .bind(&list.signature)
    .bind(unix_timestamp())
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Is a locked request open for the identity? A hub then refuses a new policy,
/// a new home hub list and a transfer: nothing may change under a recovery that
/// proved every guardian (`RecoveryPolicy::locks_when_all_proven`).
pub async fn has_locked_request(db: &PgPool, identity_id: &str) -> Result<bool, ApiErr> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recovery_requests
                         WHERE identity_id = $1 AND state = 'open' AND locked)",
    )
    .bind(identity_id)
    .fetch_one(db)
    .await
    .map_err(db_err)
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Origin {
    /// The recovering device opened it here: this hub is the running hub.
    Direct,
    /// The running hub announced it.
    Forwarded,
}

/// What a request was made against must still be what the hub holds, or a way
/// back. A request that is neither is voided on the spot.
pub(crate) async fn ensure_current(
    db: &PgPool,
    stored: &StoredRequest,
    chain: &ControlChain,
) -> Result<Basis, ApiErr> {
    if let Some(basis) = basis_of(db, stored, chain).await? {
        return Ok(basis);
    }
    void(db, &stored.request_hash).await?;
    Err((
        StatusCode::CONFLICT,
        "The request was made against a head or a policy that has since changed".to_string(),
    ))
}

/// Stores a request after checking it against the chain, the policy and the
/// home hub list this hub holds. `Ok((stored, true))` when it is new here.
pub async fn accept_request(
    state: &Arc<AppState>,
    identity_id: &str,
    req: RecoveryRequest,
    origin: Origin,
) -> Result<(StoredRequest, bool), ApiErr> {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
    let conflict = |m: &str| (StatusCode::CONFLICT, m.to_string());
    if req.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    if !valid_request_id(&req.request_id) {
        return Err(bad("request_id must be 1-64 letters, digits, - or _"));
    }
    if !is_key_hex(&req.new_controller) || !is_key_hex(&req.new_subkey) {
        return Err(bad("keys must be 64 lowercase hex characters"));
    }
    if req.device_label.len() > 100 {
        return Err(bad("device_label is too long"));
    }
    req.verify()
        .map_err(|e| bad(&format!("Bad signature: {e}")))?;
    let hash = req.request_hash().map_err(|e| db_err(e.to_string()))?;

    let chain = identity_chain::require_chain(&state.db, identity_id).await?;
    let now = unix_timestamp();
    let Basis { policy, earlier } =
        match way_back::resolve(&state.db, &req, &chain, Some(now)).await? {
            Some(basis) => basis,
            None => return Err(why_not_current(&state.db, &req, &chain).await?),
        };
    let own = state.hub_identity.public_key_hex();
    if !policy.has_hub(&own) {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub is not a home hub in the recovery policy".to_string(),
        ));
    }
    match origin {
        Origin::Direct if req.running_hub != own => {
            return Err(bad("running_hub is not this hub"));
        }
        Origin::Forwarded if req.running_hub == own || !policy.has_hub(&req.running_hub) => {
            return Err(bad("running_hub is not another home hub of the policy"));
        }
        _ => {}
    }
    if origin == Origin::Direct && (req.opened_at as i64 - now).abs() > OPEN_SKEW_SECS {
        return Err(bad("This device's clock and the hub's do not agree. Check the time on the device, then try again."));
    }
    if chain
        .records()
        .iter()
        .any(|r| r.controller_pubkey == req.new_controller)
    {
        return Err(bad("That controller key was already used by this identity"));
    }

    if let Some(existing) = load_request_by_hash(&state.db, &hash).await? {
        return Ok((existing, false));
    }
    if !earlier {
        ensure_room_for_a_proven_request(&state.db, &req).await?;
    }

    let cancelled: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recovery_cancels WHERE request_hash = $1)",
    )
    .bind(&hash)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    let others = other_hubs(state, &policy);
    let clock = (origin == Origin::Forwarded || others.is_empty()).then_some(now);
    let json = serde_json::to_string(&req).map_err(|e| db_err(e.to_string()))?;
    let inserted = sqlx::query(
        "INSERT INTO recovery_requests
            (request_hash, identity_id, request_id, request_json, running_hub, based_on_seq,
             policy_hash, opened_at, wait_seconds, received_at, clock_started_at, state, earlier)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13)
         ON CONFLICT DO NOTHING",
    )
    .bind(&hash)
    .bind(identity_id)
    .bind(&req.request_id)
    .bind(&json)
    .bind(&req.running_hub)
    .bind(req.based_on_seq as i64)
    .bind(&req.policy_hash)
    .bind(req.opened_at as i64)
    .bind(policy.wait_seconds as i64)
    .bind(now)
    .bind(clock)
    .bind(if cancelled && !earlier {
        "cancelled"
    } else {
        "open"
    })
    .bind(earlier)
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected();
    if inserted == 0 {
        return Err(conflict("That request id is taken"));
    }
    close_replaced(&state.db, identity_id, &req.new_controller, &hash).await?;
    let stored = load_request_by_hash(&state.db, &hash)
        .await?
        .ok_or_else(|| db_err("request vanished"))?;
    Ok((stored, true))
}

/// One device recovers with one request: of those signed by the same new
/// controller only the newest stays open, whatever order they arrive in; of
/// two from the same second, the one that just arrived (`latest`). One that
/// proved every guardian stays.
async fn close_replaced(
    db: &PgPool,
    identity_id: &str,
    new_controller: &str,
    latest: &str,
) -> Result<(), ApiErr> {
    let age = |s: &StoredRequest| (s.request.opened_at, s.request_hash == latest);
    let mut own: Vec<StoredRequest> = list_open(db, identity_id)
        .await?
        .into_iter()
        .filter(|s| s.request.new_controller == new_controller)
        .collect();
    let newest = own.iter().map(age).max();
    own.retain(|s| !s.locked && Some(age(s)) != newest);
    for stored in own {
        void(db, &stored.request_hash).await?;
    }
    Ok(())
}

/// Why a request that nothing here answers for is refused.
async fn why_not_current(
    db: &PgPool,
    req: &RecoveryRequest,
    chain: &ControlChain,
) -> Result<ApiErr, ApiErr> {
    let conflict = |m: &str| (StatusCode::CONFLICT, m.to_string());
    let Some(policy) = load_policy(db, &req.identity_id).await? else {
        return Ok((StatusCode::NOT_FOUND, "No recovery policy".to_string()));
    };
    if req.based_on_seq != chain.sequence() {
        return Ok(conflict("The request was made against another head"));
    }
    if policy.record_hash().ok().as_deref() != Some(req.policy_hash.as_str()) {
        return Ok(conflict("The request was made against another policy"));
    }
    if !chain.anchors_policy(&req.policy_hash) {
        return Ok(conflict(
            "The control chain does not carry the recovery policy: save the guardians again",
        ));
    }
    Ok(match load_designation(db, &req.identity_id).await? {
        None => conflict("This hub holds no home hub list for the identity"),
        Some(_) => conflict("The request was made against another home hub list"),
    })
}

/// Refuses when the identity already has `MAX_OPEN_REQUESTS` open requests
/// that passed a proof under the same policy and record: requests under
/// another policy never take the place of these. One that starts before the
/// last change is not counted at all: nobody can cancel it, so a few of them
/// must not hold up the one that proves every guardian. A request with no proof yet holds no place: anyone can
/// open one, and nobody but the owner can prove one, so junk cannot fill the
/// cap (decisions.md, "A recovery request counts toward the cap after its
/// first proof").
async fn ensure_room_for_a_proven_request(
    db: &sqlx::PgPool,
    req: &RecoveryRequest,
) -> Result<(), ApiErr> {
    let proven: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM recovery_requests r
          WHERE r.identity_id = $1 AND r.state = 'open'
            AND r.policy_hash = $2 AND r.based_on_seq = $3
            AND EXISTS (SELECT 1 FROM recovery_proofs p WHERE p.request_hash = r.request_hash)",
    )
    .bind(&req.identity_id)
    .bind(&req.policy_hash)
    .bind(req.based_on_seq as i64)
    .fetch_one(db)
    .await
    .map_err(db_err)?;
    if proven as usize >= MAX_OPEN_REQUESTS {
        return Err((
            // A definitive answer, not "not now": it stays so until a proven
            // request ends, so a client must not retry it as a 429.
            StatusCode::CONFLICT,
            format!("At most {MAX_OPEN_REQUESTS} proven recovery requests may be open"),
        ));
    }
    Ok(())
}

/// What storing a proof did.
pub struct ProofOutcome {
    pub stored: bool,
    pub locked: bool,
}

/// Verifies and stores one proof of an open request. A proof this hub already
/// holds is `stored: false`, which is what ends the hub-to-hub exchange.
pub async fn accept_proof(
    state: &AppState,
    identity_id: &str,
    request_id: &str,
    proof: FactorProof,
) -> Result<(StoredRequest, ProofOutcome), ApiErr> {
    let stored = load_request(&state.db, identity_id, request_id)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No such request".to_string()))?;
    if !stored.is_open() {
        return Err((
            StatusCode::CONFLICT,
            format!("The request is {}", stored.state),
        ));
    }
    let chain = identity_chain::require_chain(&state.db, identity_id).await?;
    let Basis { policy, earlier } = ensure_current(&state.db, &stored, &chain).await?;
    proof
        .verify(
            &stored.request,
            &stored.request_hash,
            &policy,
            &stored.request.running_hub,
        )
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad proof: {e}")))?;

    // Its first proof is what makes a request count toward the cap.
    let first: bool = sqlx::query_scalar(
        "SELECT NOT EXISTS (SELECT 1 FROM recovery_proofs WHERE request_hash = $1)",
    )
    .bind(&stored.request_hash)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if first && !earlier {
        ensure_room_for_a_proven_request(&state.db, &stored.request).await?;
    }

    let json = serde_json::to_string(&proof).map_err(|e| db_err(e.to_string()))?;
    let inserted = sqlx::query(
        "INSERT INTO recovery_proofs (request_hash, factor_id, proof_json, received_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(&stored.request_hash)
    .bind(proof.factor_id())
    .bind(&json)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected();

    let proven: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recovery_proofs WHERE request_hash = $1")
            .bind(&stored.request_hash)
            .fetch_one(&state.db)
            .await
            .map_err(db_err)?;
    let locked = policy.locks_when_all_proven() && proven as usize >= policy.factors.len();
    if locked {
        sqlx::query("UPDATE recovery_requests SET locked = TRUE WHERE request_hash = $1")
            .bind(&stored.request_hash)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
    }
    Ok((
        stored,
        ProofOutcome {
            stored: inserted > 0,
            locked,
        },
    ))
}

/// Verifies and stores a cancel. Returns whether it was new here. A locked
/// request refuses it, and so does one that starts before the last change: it
/// needs every guardian, and the key made since has no say on it. A policy that
/// does not lock (`RecoveryPolicy::locks_when_all_proven`) can always be
/// cancelled. A cancel for a request this hub has not heard of yet is kept, so the request is born cancelled when the announcement arrives.
pub async fn accept_cancel(
    state: &AppState,
    identity_id: &str,
    cancel: &RecoveryCancel,
) -> Result<bool, ApiErr> {
    if cancel.identity_id != identity_id {
        return Err((
            StatusCode::BAD_REQUEST,
            "identity_id mismatch between URL and body".to_string(),
        ));
    }
    let chain = identity_chain::require_chain(&state.db, identity_id).await?;
    cancel
        .verify(&chain)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad cancel: {e}")))?;
    let known: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM recovery_cancels WHERE request_hash = $1)",
    )
    .bind(&cancel.request_hash)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if known {
        return Ok(false);
    }
    if let Some(stored) = load_request_by_hash(&state.db, &cancel.request_hash).await? {
        if stored.identity_id_mismatch(identity_id) {
            return Err((
                StatusCode::BAD_REQUEST,
                "The request belongs to another identity".to_string(),
            ));
        }
        if stored.is_open() && stored.locked {
            return Err((
                StatusCode::CONFLICT,
                "This recovery used all your guardians and cannot be cancelled".to_string(),
            ));
        }
        if stored.is_open()
            && basis_of(&state.db, &stored, &chain)
                .await?
                .is_some_and(|b| b.earlier && b.policy.locks_when_all_proven())
        {
            return Err((
                StatusCode::CONFLICT,
                "This recovery uses the guardians from before the last change and cannot be cancelled"
                    .to_string(),
            ));
        }
    }
    let json = serde_json::to_string(cancel).map_err(|e| db_err(e.to_string()))?;
    sqlx::query(
        "INSERT INTO recovery_cancels (request_hash, identity_id, cancel_json, received_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(&cancel.request_hash)
    .bind(identity_id)
    .bind(&json)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    sqlx::query(
        "UPDATE recovery_requests SET state = 'cancelled'
          WHERE request_hash = $1 AND identity_id = $2 AND state = 'open'",
    )
    .bind(&cancel.request_hash)
    .bind(identity_id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(true)
}

impl StoredRequest {
    fn identity_id_mismatch(&self, identity_id: &str) -> bool {
        self.request.identity_id != identity_id
    }
}

/// Checked before a control record is stored: what the recovery or transfer
/// would override must not be protected by a lock or a cancel this hub holds.
pub async fn check_incoming_records(
    db: &PgPool,
    identity_id: &str,
    new_records: &[wavvon_identity::ControlRecord],
) -> Result<(), ApiErr> {
    for rec in new_records {
        match rec.kind {
            ControlKind::Transfer => {
                if has_locked_request(db, identity_id).await? {
                    return Err((
                        StatusCode::CONFLICT,
                        "A recovery that used every guardian is running: no transfer until it ends"
                            .to_string(),
                    ));
                }
            }
            ControlKind::Recovery => {
                let Some(evidence) = &rec.evidence else {
                    continue;
                };
                let hash = evidence
                    .request
                    .request_hash()
                    .map_err(|e| (StatusCode::BAD_REQUEST, e.to_string()))?;
                // Every guardian proved it: a cancel that got here before the
                // last proof does not stop it.
                let proven: std::collections::HashSet<&str> =
                    evidence.proofs.iter().map(|p| p.factor_id()).collect();
                if evidence.policy.locks_when_all_proven()
                    && proven.len() >= evidence.policy.factors.len()
                {
                    continue;
                }
                if let Some(stored) = load_request_by_hash(db, &hash).await? {
                    if matches!(stored.state.as_str(), "cancelled" | "void") {
                        return Err((
                            StatusCode::CONFLICT,
                            format!("That recovery request is {} here", stored.state),
                        ));
                    }
                }
            }
            ControlKind::Genesis => {}
        }
    }
    Ok(())
}

/// What a new head does here: the request that completed is marked, every
/// open request that no longer stands is void, and a recovery puts back the
/// policy and the home hub list it carries and unlinks every device (their
/// sessions and certs go; the new master links again what it wants).
pub async fn after_head_change(state: &AppState, chain: &ControlChain) -> Result<(), ApiErr> {
    let id = chain.identity_id();
    let head = chain.head();
    let completed = match (head.kind, &head.evidence) {
        (ControlKind::Recovery, Some(e)) => e.request.request_hash().ok(),
        _ => None,
    };
    if let Some(hash) = &completed {
        sqlx::query(
            "UPDATE recovery_requests SET state = 'completed'
              WHERE request_hash = $1",
        )
        .bind(hash)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    }
    if head.kind == ControlKind::Recovery {
        way_back::restore(state, chain).await?;
    }
    void_stale(&state.db, id, completed.as_deref()).await?;

    if head.kind == ControlKind::Recovery {
        let certs = sqlx::query_scalar::<_, String>(
            "SELECT subkey_pubkey FROM subkey_certs WHERE identity_id = $1",
        )
        .bind(id)
        .fetch_all(&state.db)
        .await
        .map_err(db_err)?;
        for subkey in certs {
            let live = crate::routes::identity::load_cert(&state.db, id, &subkey)
                .await?
                .is_some_and(|c| chain.verify_cert(&c).is_ok());
            if !live {
                sqlx::query(
                    "DELETE FROM subkey_certs WHERE identity_id = $1 AND subkey_pubkey = $2",
                )
                .bind(id)
                .bind(&subkey)
                .execute(&state.db)
                .await
                .map_err(db_err)?;
            }
        }
        sqlx::query("DELETE FROM sessions WHERE public_key = $1")
            .bind(id)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
        state.close_sessions_of(id).await;
    }
    Ok(())
}

/// The request as a client reads it.
#[derive(Serialize)]
pub struct RequestView {
    pub request: RecoveryRequest,
    pub request_hash: String,
    /// `open`, `cancelled`, `void`, `completed` or `expired`.
    pub state: String,
    /// Every guardian is proven: nobody can cancel it any more. Never set for a
    /// policy that does not lock (`RecoveryPolicy::locks_when_all_proven`).
    pub locked: bool,
    /// The master may still cancel it: open, not locked, and not one from
    /// before the last change under a policy that locks.
    pub cancellable: bool,
    /// How many guardians this request needs: all of them when `earlier`.
    pub threshold: u32,
    /// The request starts before the last change of the head, the policy or the
    /// home hub list.
    pub earlier: bool,
    pub factor_count: usize,
    pub wait_seconds: u64,
    pub clock_started_at: Option<u64>,
    pub wait_ends_at: Option<u64>,
    pub expires_at: Option<u64>,
    pub proven_factor_ids: Vec<String>,
    /// The WebAuthn challenge a passkey ceremony signs, lowercase hex.
    pub webauthn_challenge: String,
    pub vouch: Option<RecoveryVouch>,
    /// What the recovering device puts in its recovery record's evidence.
    /// Present once the running hub has vouched: friend approvals name the
    /// friend, so they are not served before the request has succeeded.
    pub proofs: Option<Vec<FactorProof>>,
}

pub async fn view(db: &PgPool, stored: StoredRequest) -> Result<RequestView, ApiErr> {
    let basis = match identity_chain::load_chain(db, &stored.request.identity_id).await? {
        Some(chain) if stored.is_open() => basis_of(db, &stored, &chain).await?,
        _ => None,
    };
    let basis = match basis {
        Some(b) => Some(b),
        None => way_back::policy_of(db, &stored.request)
            .await?
            .map(|policy| Basis {
                policy,
                earlier: false,
            }),
    };
    let proofs = load_proofs(db, &stored.request_hash).await?;
    let vouch = load_vouch(db, &stored.request_hash).await?;
    Ok(RequestView {
        request_hash: stored.request_hash.clone(),
        state: stored.state.clone(),
        locked: stored.locked,
        cancellable: stored.is_open()
            && !stored.locked
            && !basis
                .as_ref()
                .is_some_and(|b| b.earlier && b.policy.locks_when_all_proven()),
        threshold: basis.as_ref().map_or(0, |b| b.needed() as u32),
        earlier: basis.as_ref().is_some_and(|b| b.earlier),
        factor_count: basis.as_ref().map_or(0, |b| b.policy.factors.len()),
        wait_seconds: stored.wait_seconds as u64,
        clock_started_at: stored.clock_started_at.map(|t| t as u64),
        wait_ends_at: stored.wait_ends_at().map(|t| t as u64),
        expires_at: stored.expires_at().map(|t| t as u64),
        proven_factor_ids: proofs.iter().map(|p| p.factor_id().to_string()).collect(),
        webauthn_challenge: hex::encode(stored.request.webauthn_challenge()),
        proofs: vouch.is_some().then_some(proofs),
        vouch,
        request: stored.request,
    })
}

/// Tells the identity's sessions and push subscriptions that a request exists.
pub async fn notify_request(state: &Arc<AppState>, stored: &StoredRequest) {
    let id = stored.request.identity_id.clone();
    let _ = state
        .send_to_user(
            &id,
            crate::routes::chat_models::WsServerMessage::IdentityRecoveryRequested {
                identity_id: id.clone(),
                request_id: stored.request.request_id.clone(),
                request_hash: stored.request_hash.clone(),
                running_hub: stored.request.running_hub.clone(),
                device_label: stored.request.device_label.clone(),
                opened_at: stored.request.opened_at,
                wait_ends_at: stored.wait_ends_at().map(|t| t as u64),
            },
        )
        .await;
    crate::push::notify_identity(state.clone(), id, "identity_recovery");
}

/// One announcement pass for a request this hub runs: sends it to the home
/// hubs that have not acknowledged it, and starts the clock once every one has
/// or enough passes have gone by.
pub async fn announce(state: &Arc<AppState>, request_hash: &str) {
    let stored = match load_request_by_hash(&state.db, request_hash).await {
        Ok(Some(s)) if s.is_open() && s.clock_started_at.is_none() => s,
        _ => return,
    };
    let Ok(Some(policy)) = way_back::policy_of(&state.db, &stored.request).await else {
        return;
    };
    let mut announced = stored.announced.clone();
    for url in other_hubs(state, &policy) {
        if announced.contains(&url) {
            continue;
        }
        match state
            .federation_client
            .post_recovery_request(&url, &stored.request.identity_id, &stored.request)
            .await
        {
            Ok(()) => announced.push(url),
            Err(e) => tracing::debug!("could not announce a recovery request to {url}: {e}"),
        }
    }
    let attempts = stored.attempts + 1;
    let done = other_hubs(state, &policy)
        .iter()
        .all(|u| announced.contains(u))
        || attempts >= ANNOUNCE_MAX_ATTEMPTS;
    let announced_json = serde_json::to_string(&announced).unwrap_or_else(|_| "[]".into());
    let _ = sqlx::query(
        "UPDATE recovery_requests
            SET announced_json = $2, announce_attempts = $3,
                clock_started_at = CASE WHEN $4 THEN COALESCE(clock_started_at, $5)
                                        ELSE clock_started_at END
          WHERE request_hash = $1",
    )
    .bind(request_hash)
    .bind(&announced_json)
    .bind(attempts)
    .bind(done)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await;
}

/// Owes a proof to the other home hubs: kept in the outbox and sent until
/// each one has taken it.
pub fn forward_proof(
    state: &Arc<AppState>,
    policy_hubs: Vec<String>,
    identity_id: String,
    request_id: String,
    proof: FactorProof,
) {
    let body = serde_json::to_string(&proof).unwrap_or_default();
    enqueue(
        state,
        policy_hubs,
        identity_id,
        OUTBOX_PROOF,
        Some(request_id),
        body,
    );
}

/// Owes a cancel to the other home hubs: kept in the outbox and sent until
/// each one has taken it, so a hub that was down cannot complete a recovery
/// the master stopped.
pub fn forward_cancel(
    state: &Arc<AppState>,
    policy_hubs: Vec<String>,
    identity_id: String,
    cancel: RecoveryCancel,
) {
    let body = serde_json::to_string(&cancel).unwrap_or_default();
    enqueue(state, policy_hubs, identity_id, OUTBOX_CANCEL, None, body);
}

const OUTBOX_PROOF: &str = "proof";
const OUTBOX_CANCEL: &str = "cancel";
const OUTBOX_DESIGNATION: &str = "designation";
const OUTBOX_APPROVAL: &str = "approval";

/// Owes each hub in `targets` the new home hub list: a hub it drops forgets
/// the identity's recovery, a hub it names learns that it is a home hub. Either
/// may be down now, so the list waits in the outbox until it answers.
pub fn forward_designation(state: &Arc<AppState>, targets: Vec<String>, list: &HomeHubList) {
    if targets.is_empty() {
        return;
    }
    let body = serde_json::to_string(list).unwrap_or_default();
    enqueue(
        state,
        targets,
        list.identity_id.clone(),
        OUTBOX_DESIGNATION,
        None,
        body,
    );
}

/// Everything this hub holds to recover an identity: what a hub dropped from
/// its home hubs must not keep. Its requests go too, so none can finish here.
pub async fn forget_recovery(db: &PgPool, identity_id: &str) -> Result<(), ApiErr> {
    let mut tx = db.begin().await.map_err(db_err)?;
    for table in [
        "recovery_proofs",
        "recovery_vouches",
        "recovery_totp_attempts",
        "recovery_admin_decisions",
    ] {
        sqlx::query(&format!(
            "DELETE FROM {table} WHERE request_hash IN
               (SELECT request_hash FROM recovery_requests WHERE identity_id = $1)"
        ))
        .bind(identity_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    for table in [
        "recovery_requests",
        "recovery_cancels",
        "recovery_policies",
        "recovery_phrase_keys",
        "recovery_passkeys",
        "recovery_passkey_registrations",
        "recovery_friend_guardians",
        "recovery_totp",
        "recovery_outbox",
        "recovery_approval_requests",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE identity_id = $1"))
            .bind(identity_id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)
}
/// The longest a request can stay open: the longest wait (30 days) plus the
/// expiry after it. Past that nothing owed is worth sending.
pub const OUTBOX_MAX_AGE_SECS: i64 = 30 * 86_400 + REQUEST_EXPIRY_SECONDS as i64;
const OUTBOX_MAX_BACKOFF_SECS: i64 = 6 * 3600;
/// How long a pass holds the rows it took: another pass (the worker's, or one
/// started by a fresh row) leaves them alone until then. A pass that died with
/// rows in hand gives them back when it runs out.
const OUTBOX_LEASE_SECS: i64 = 600;
/// Hubs sent to at once in one pass. Rows to one hub go one after the other.
const OUTBOX_PARALLEL_HUBS: usize = 8;
const OUTBOX_COLUMNS: &str =
    "id, target_url, identity_id, kind, request_id, body_json, attempts, created_at";

/// Asks a friend guardian at their other home hubs, one that is down included.
pub fn enqueue_approval(
    state: &Arc<AppState>,
    targets: Vec<String>,
    msg: &crate::routes::recovery_guardians::ApprovalRequest,
) {
    let Ok(body) = serde_json::to_string(msg) else {
        return;
    };
    enqueue(
        state,
        targets,
        msg.identity_id.clone(),
        OUTBOX_APPROVAL,
        Some(msg.request_id.clone()),
        body,
    );
}

fn enqueue(
    state: &Arc<AppState>,
    targets: Vec<String>,
    identity_id: String,
    kind: &'static str,
    request_id: Option<String>,
    body: String,
) {
    let state = state.clone();
    tokio::spawn(async move {
        let now = unix_timestamp();
        let mut rows = Vec::new();
        for url in targets {
            // Written already held by this task: the worker's pass skips it,
            // and only these rows are sent here, not the whole backlog.
            match sqlx::query_as::<_, OutboxRow>(&format!(
                "INSERT INTO recovery_outbox
                    (target_url, identity_id, kind, request_id, body_json, next_at, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7)
                 RETURNING {OUTBOX_COLUMNS}"
            ))
            .bind(&url)
            .bind(&identity_id)
            .bind(kind)
            .bind(&request_id)
            .bind(&body)
            .bind(now + OUTBOX_LEASE_SECS)
            .bind(now)
            .fetch_one(&state.db)
            .await
            {
                Ok(row) => rows.push(row),
                Err(e) => tracing::warn!("could not keep a recovery {kind} for {url}: {e}"),
            }
        }
        deliver_rows(&state, rows, now, now + OUTBOX_LEASE_SECS).await;
    });
}

/// The status a home hub refused with, when it answered at all.
fn refusal_status(e: &anyhow::Error) -> Option<u16> {
    e.chain()
        .find_map(|c| c.downcast_ref::<reqwest::Error>())
        .and_then(|r| r.status())
        .map(|s| s.as_u16())
}

/// id, target_url, identity_id, kind, request_id, body_json, attempts, created_at
type OutboxRow = (
    i64,
    String,
    String,
    String,
    Option<String>,
    String,
    i32,
    i64,
);

/// One delivery pass over what is due at `now`. A row goes when its hub takes
/// it (or already had it: 409), or refuses it for good (any other 4xx but
/// 404, 408 and 429, which may change), or once it is too old to matter; the
/// rest waits longer each time. The rows are taken first, so two passes never
/// send the same row. Public for tests.
pub async fn deliver_outbox(state: &Arc<AppState>, now: i64) {
    let rows: Vec<OutboxRow> = match sqlx::query_as(&format!(
        "UPDATE recovery_outbox SET next_at = $2
          WHERE id IN (SELECT id FROM recovery_outbox WHERE next_at <= $1
                        ORDER BY id LIMIT 200 FOR UPDATE SKIP LOCKED)
          RETURNING {OUTBOX_COLUMNS}"
    ))
    .bind(now)
    .bind(now + OUTBOX_LEASE_SECS)
    .fetch_all(&state.db)
    .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("recovery outbox: {e}");
            return;
        }
    };
    deliver_rows(state, rows, now, now + OUTBOX_LEASE_SECS).await;
}

/// Sends rows already taken: a few hubs at once, one row at a time per hub. A
/// hub that does not answer at all costs one timeout per pass: its other rows
/// wait for the next one without being tried.
async fn deliver_rows(state: &Arc<AppState>, rows: Vec<OutboxRow>, now: i64, held: i64) {
    let mut by_hub: std::collections::BTreeMap<String, Vec<OutboxRow>> = Default::default();
    for row in rows {
        by_hub.entry(row.1.clone()).or_default().push(row);
    }
    futures_util::stream::iter(by_hub.into_values())
        .for_each_concurrent(OUTBOX_PARALLEL_HUBS, |rows| async move {
            let mut unreachable = false;
            for row in rows {
                if unreachable {
                    settle(state, &row, now, held, None).await;
                    continue;
                }
                // A pass can outlast its lease (one slow hub, many rows): the
                // row is taken again just before it goes, and one another
                // pass took meanwhile is left to it.
                let Some(held) = renew(state, row.0, held, now).await else {
                    continue;
                };
                let sent = send_row(state, &row).await;
                unreachable = sent.as_ref().is_err_and(|e| {
                    refusal_status(e).is_none()
                        && e.chain()
                            .any(|c| c.downcast_ref::<reqwest::Error>().is_some())
                });
                settle(state, &row, now, held, Some(sent)).await;
            }
        })
        .await;
}

/// The clock a pass reads: the wall clock, or the time a test hands it.
fn pass_clock(now: i64) -> i64 {
    unix_timestamp().max(now)
}

/// Holds a row for another lease if this pass still holds it; None when
/// another pass took it once this pass's lease ran out.
async fn renew(state: &Arc<AppState>, id: i64, held: i64, now: i64) -> Option<i64> {
    let lease = pass_clock(now) + OUTBOX_LEASE_SECS;
    match sqlx::query("UPDATE recovery_outbox SET next_at = $3 WHERE id = $1 AND next_at = $2")
        .bind(id)
        .bind(held)
        .bind(lease)
        .execute(&state.db)
        .await
    {
        Ok(r) if r.rows_affected() == 1 => Some(lease),
        Ok(_) => None,
        Err(e) => {
            tracing::warn!("recovery outbox: {e}");
            None
        }
    }
}

async fn send_row(state: &Arc<AppState>, row: &OutboxRow) -> anyhow::Result<()> {
    let (_, url, identity_id, kind, request_id, body, _, _) = row;
    match (kind.as_str(), request_id.as_deref()) {
        (OUTBOX_PROOF, Some(request_id)) => match serde_json::from_str::<FactorProof>(body) {
            Ok(proof) => {
                state
                    .federation_client
                    .post_recovery_proof(url, identity_id, request_id, &proof)
                    .await
            }
            Err(e) => Err(anyhow::anyhow!("unreadable proof: {e}")),
        },
        (OUTBOX_CANCEL, _) => match serde_json::from_str::<RecoveryCancel>(body) {
            Ok(cancel) => {
                state
                    .federation_client
                    .post_recovery_cancel(url, identity_id, &cancel)
                    .await
            }
            Err(e) => Err(anyhow::anyhow!("unreadable cancel: {e}")),
        },
        (OUTBOX_DESIGNATION, _) => match serde_json::from_str::<HomeHubList>(body) {
            Ok(list) => {
                // The chain first: a hub that was down may hold an older one,
                // and the list is checked against the controller it names.
                if let Ok(records) =
                    crate::identity_chain::load_records(&state.db, identity_id).await
                {
                    if let Err(e) = state
                        .federation_client
                        .post_identity_control(url, identity_id, &records)
                        .await
                    {
                        tracing::debug!("recovery outbox: chain to {url}: {e}");
                    }
                }
                state
                    .federation_client
                    .post_designation(url, identity_id, &list)
                    .await
            }
            Err(e) => Err(anyhow::anyhow!("unreadable home hub list: {e}")),
        },
        (OUTBOX_APPROVAL, Some(request_id)) => {
            // Nothing to ask once the request is over.
            let open = load_request(&state.db, identity_id, request_id)
                .await
                .map_err(|(_, e)| anyhow::anyhow!("{e}"))?
                .is_some_and(|r| r.is_open());
            if !open {
                return Ok(());
            }
            let msg: serde_json::Value = serde_json::from_str(body)?;
            crate::federation::post_authed(
                state,
                url,
                "/federation/recovery-approval-request",
                &msg,
            )
            .await
        }
        _ => Err(anyhow::anyhow!("unknown outbox row {kind}")),
    }
}

/// Deletes a row that is done, or gives it back for later. `sent` is None
/// for a row not tried because its hub did not answer this pass.
async fn settle(
    state: &Arc<AppState>,
    row: &OutboxRow,
    now: i64,
    held: i64,
    sent: Option<anyhow::Result<()>>,
) {
    let (id, url, _, kind, _, _, attempts, created_at) = row;
    let done = match &sent {
        Some(Ok(())) => true,
        Some(Err(e)) => match refusal_status(e) {
            Some(409) => true,
            Some(s) if (400..500).contains(&s) && !matches!(s, 404 | 408 | 429) => {
                tracing::info!("{url} refused a recovery {kind} for good ({s})");
                true
            }
            // A hub this one cannot sign in to may only be down.
            None if kind != OUTBOX_APPROVAL
                && e.chain()
                    .all(|c| c.downcast_ref::<reqwest::Error>().is_none()) =>
            {
                tracing::warn!("recovery outbox row {id}: {e}");
                true
            }
            _ => now - created_at > OUTBOX_MAX_AGE_SECS,
        },
        None => now - created_at > OUTBOX_MAX_AGE_SECS,
    };
    let result = if done {
        sqlx::query("DELETE FROM recovery_outbox WHERE id = $1 AND next_at = $2")
            .bind(id)
            .bind(held)
            .execute(&state.db)
            .await
    } else {
        let wait = (30i64 << (*attempts).clamp(0, 20)).min(OUTBOX_MAX_BACKOFF_SECS);
        if let Some(Err(e)) = &sent {
            tracing::debug!("could not send a recovery {kind} to {url} yet: {e}");
        }
        // From when it was tried, not from when the pass began.
        sqlx::query(
            "UPDATE recovery_outbox SET attempts = attempts + 1, next_at = $2
              WHERE id = $1 AND next_at = $3",
        )
        .bind(id)
        .bind(pass_clock(now) + wait)
        .bind(held)
        .execute(&state.db)
        .await
    };
    if let Err(e) = result {
        tracing::warn!("recovery outbox: {e}");
    }
}
