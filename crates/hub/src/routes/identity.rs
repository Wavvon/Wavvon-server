use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use wavvon_identity::{
    ControlChain, ControlRecord, ControllerCandidate, HomeHubList, RevocationEntry,
    SignedPrefsBlob, SubkeyCert,
};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::AuthUser;
use crate::identity_chain::{self, Accepted};
use crate::recovery_way_back as way_back;
use crate::state::AppState;

pub(crate) fn bad(msg: impl Into<String>) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.into())
}

pub(crate) fn db_err(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// How long a controller candidate waits for the master to confirm it.
const CANDIDATE_TTL_SECS: i64 = 600;
/// Candidates one identity may have waiting at a hub.
const MAX_CANDIDATES: i64 = 8;

// --- Control chain ---

/// `GET /identity/{id}/control`: the chain this hub holds, genesis first.
/// Public: a peer needs it to verify anything the identity signed, and it
/// holds no secret.
pub async fn get_control(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<ControlRecord>>, (StatusCode, String)> {
    let records = identity_chain::load_records(&state.db, &identity_id).await?;
    if records.is_empty() {
        return Err((StatusCode::NOT_FOUND, "No control chain".to_string()));
    }
    Ok(Json(records))
}

/// `POST /identity/{id}/control`: a whole chain, or the records after what this
/// hub holds. Unauthenticated, as every personal-axis write is: a master
/// publishes to every home hub and holds a session with at most one, and a
/// lost master cannot publish at all. The signatures are the proof and
/// `identity_is_known_here` bounds the volume.
pub async fn post_control(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(records): Json<Vec<ControlRecord>>,
) -> Result<Json<ControlAnswer>, (StatusCode, String)> {
    let accepted = accept_control(&state, &identity_id, records).await?;
    Ok(Json(accepted))
}

#[derive(Serialize)]
pub struct ControlAnswer {
    /// The control sequence this hub now holds.
    pub sequence: u64,
    pub head_hash: String,
    /// `unchanged`, `advanced`, `replaced` or `conflict`.
    pub outcome: &'static str,
}

/// Shared by the client route and the hub-to-hub one.
pub(crate) async fn accept_control(
    state: &Arc<AppState>,
    identity_id: &str,
    records: Vec<ControlRecord>,
) -> Result<ControlAnswer, (StatusCode, String)> {
    let chain = identity_chain::assemble(&state.db, identity_id, records).await?;
    let known = identity_is_known_here(&state.db, identity_id).await?
        || identity_chain::load_chain(&state.db, identity_id)
            .await?
            .is_some();
    if !known {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that identity".to_string(),
        ));
    }
    let (outcome, stored) = adopt_chain(state, &chain).await?;
    Ok(ControlAnswer {
        sequence: stored.sequence(),
        head_hash: stored
            .head_hash()
            .map_err(|e| db_err(format!("head hash: {e}")))?,
        outcome: match outcome {
            Accepted::Unchanged => "unchanged",
            Accepted::Advanced => "advanced",
            Accepted::Replaced => "replaced",
            Accepted::Conflict => "conflict",
        },
    })
}

/// The one way a verified chain from outside gets in, whoever brought it (this
/// route, a sign-in, another home hub): what a running recovery protects is
/// checked first, what the change replaces is kept as a way back, and a new
/// head has its effects. Answers the outcome and the chain now held.
pub(crate) async fn adopt_chain(
    state: &Arc<AppState>,
    chain: &ControlChain,
) -> Result<(Accepted, ControlChain), (StatusCode, String)> {
    let identity_id = chain.identity_id();
    let held: std::collections::HashSet<String> =
        identity_chain::load_records(&state.db, identity_id)
            .await?
            .iter()
            .filter_map(|r| r.hash().ok())
            .collect();
    let incoming: Vec<ControlRecord> = chain
        .records()
        .iter()
        .filter(|r| r.hash().is_ok_and(|h| !held.contains(&h)))
        .cloned()
        .collect();
    crate::identity_recovery::check_incoming_records(&state.db, identity_id, &incoming).await?;
    let before = way_back::current(&state.db, identity_id).await?;
    let outcome = identity_chain::accept_chain(&state.db, chain).await?;
    let stored = identity_chain::require_chain(&state.db, identity_id).await?;
    if matches!(outcome, Accepted::Advanced | Accepted::Replaced) {
        if let Some(before) = &before {
            way_back::remember(&state.db, identity_id, before, unix_timestamp()).await?;
        }
        crate::identity_recovery::after_head_change(state, &stored).await?;
        on_head_changed(state, &stored).await;
    }
    Ok((outcome, stored))
}

/// What a new head sets in motion: the identity's sessions hear of it, and the
/// other home hubs are sent the chain.
async fn on_head_changed(state: &Arc<AppState>, chain: &ControlChain) {
    let id = chain.identity_id().to_string();
    let _ = state
        .send_to_user(
            &id,
            crate::routes::chat_models::WsServerMessage::IdentityControlChanged {
                identity_id: id.clone(),
                sequence: chain.sequence(),
            },
        )
        .await;
    let state = state.clone();
    let records = chain.records().to_vec();
    tokio::spawn(async move {
        forward_chain(&state, &id, &records).await;
    });
}

/// Sends the chain to the other home hubs of the identity: those listed in the
/// designation this hub holds, and for a recovery those of the policy it used. A hub that already has it answers `unchanged`
/// and forwards nothing, so the exchange ends by itself.
async fn forward_chain(state: &AppState, identity_id: &str, records: &[ControlRecord]) {
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(identity_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let listed = hubs_json
        .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
        .unwrap_or_default();
    let used: Vec<String> = records
        .last()
        .and_then(|r| r.evidence.as_ref())
        .map(|e| e.policy.home_hubs.iter().map(|h| h.url.clone()).collect())
        .unwrap_or_default();
    let hubs: std::collections::BTreeSet<String> = listed
        .into_iter()
        .chain(used)
        .map(|h| h.trim_end_matches('/').to_string())
        .collect();
    let own = state.public_url().await;
    for hub in hubs
        .iter()
        .filter(|h| *h != own.trim_end_matches('/'))
        .take(2 * MAX_HOME_HUBS)
    {
        if let Err(e) = state
            .federation_client
            .post_identity_control(hub, identity_id, records)
            .await
        {
            tracing::debug!("could not forward a control chain to {hub}: {e}");
        }
    }
}

/// `POST /federation/identity-control/{id}`: the same records, from another
/// home hub. Verified independently, like everything else here.
pub async fn post_federated_control(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(records): Json<Vec<ControlRecord>>,
) -> Result<Json<ControlAnswer>, (StatusCode, String)> {
    Ok(Json(accept_control(&state, &identity_id, records).await?))
}

// --- Controller candidates (transfer, identity-control.md §7) ---

/// `POST /identity/{id}/controller-candidates`: a linked slave offers a new
/// controller key. Unauthenticated and short-lived like a pairing offer; the
/// master polls for it and shows its fingerprint.
pub async fn post_candidate(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(cand): Json<ControllerCandidate>,
) -> Result<StatusCode, (StatusCode, String)> {
    if cand.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    cand.verify_signature()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;
    let chain = identity_chain::require_chain(&state.db, &identity_id).await?;
    if cand.head_hash != chain.head_hash().map_err(|e| db_err(e.to_string()))? {
        return Err((
            StatusCode::CONFLICT,
            "The candidate was made against another head".to_string(),
        ));
    }
    let cert = load_cert(&state.db, &identity_id, &cand.subkey)
        .await?
        .ok_or((
            StatusCode::FORBIDDEN,
            "The candidate's device is not linked here".to_string(),
        ))?;
    chain.verify_cert(&cert).map_err(|e| {
        (
            StatusCode::FORBIDDEN,
            format!("The device is not linked: {e}"),
        )
    })?;

    let now = unix_timestamp();
    let _ = sqlx::query("DELETE FROM controller_candidates WHERE expires_at < $1")
        .bind(now)
        .execute(&state.db)
        .await;
    let waiting: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM controller_candidates WHERE identity_id = $1")
            .bind(&identity_id)
            .fetch_one(&state.db)
            .await
            .map_err(db_err)?;
    if waiting >= MAX_CANDIDATES {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many candidates waiting".to_string(),
        ));
    }
    let json = serde_json::to_string(&cand).map_err(|e| db_err(e.to_string()))?;
    sqlx::query(
        "INSERT INTO controller_candidates
            (identity_id, candidate_pubkey, candidate_json, expires_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (identity_id, candidate_pubkey) DO UPDATE SET
            candidate_json = excluded.candidate_json, expires_at = excluded.expires_at",
    )
    .bind(&identity_id)
    .bind(&cand.candidate_pubkey)
    .bind(&json)
    .bind(now + CANDIDATE_TTL_SECS)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(StatusCode::OK)
}

/// `GET /identity/{id}/controller-candidates`: the candidates still waiting.
pub async fn list_candidates(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<ControllerCandidate>>, (StatusCode, String)> {
    let rows = sqlx::query_scalar::<_, String>(
        "SELECT candidate_json FROM controller_candidates
          WHERE identity_id = $1 AND expires_at >= $2",
    )
    .bind(&identity_id)
    .bind(unix_timestamp())
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|j| serde_json::from_str(j).map_err(|e| db_err(format!("candidate_json: {e}"))))
        .collect::<Result<Vec<_>, _>>()
        .map(Json)
}

// --- Designation (HomeHubList) ---

pub async fn get_designation(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<HomeHubList>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT identity_id, control_seq, hubs_json, issued_at, sequence, signature
         FROM home_hub_designations WHERE identity_id = $1",
    )
    .bind(&identity_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let row = row.ok_or((StatusCode::NOT_FOUND, "No designation".to_string()))?;
    let hubs_json: String = row.get("hubs_json");
    let hubs: Vec<String> =
        serde_json::from_str(&hubs_json).map_err(|e| db_err(format!("hubs_json: {e}")))?;

    Ok(Json(HomeHubList {
        identity_id: row.get("identity_id"),
        control_seq: row.get::<i64, _>("control_seq") as u64,
        hubs,
        issued_at: row.get::<i64, _>("issued_at") as u64,
        sequence: row.get::<i64, _>("sequence") as u64,
        signature: row.get("signature"),
    }))
}

/// Has this hub met the identity?
///
/// The bound on every unauthenticated personal-axis write: the home-hub
/// designation, a device revocation, the encrypted prefs blob, the control
/// chain and the device records. Each is unauthenticated on purpose, because a
/// client publishes them to every hub in its home-hub list while holding a
/// session with at most one; the signatures make them unspoofable and this
/// makes them finite.
///
/// The identity id is the roster key now, so "met" is a `users` row under it,
/// which `/auth/verify` writes when a device presents its cert and chain.
pub(crate) async fn identity_is_known_here(
    db: &sqlx::PgPool,
    identity_id: &str,
) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar::<_, bool>("SELECT EXISTS (SELECT 1 FROM users WHERE public_key = $1)")
        .bind(identity_id)
        .fetch_one(db)
        .await
        .map_err(db_err)
}

fn unknown_identity() -> (StatusCode, String) {
    (
        StatusCode::FORBIDDEN,
        "This hub has no member linked to that identity".to_string(),
    )
}

/// Every home hub is told of each change, so a list has an end.
const MAX_HOME_HUBS: usize = 16;

/// Store a controller-signed `HomeHubList`.
///
/// Deliberately **unauthenticated**, which is why the gate above exists
/// instead: the client publishes one designation to *every* hub in the list it
/// just signed and holds a session with at most the hub it is on. The signature
/// is checked against the control chain this hub holds, and what the head does
/// not carry from an older era is dead.
pub async fn put_designation(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(body): Json<HomeHubList>,
) -> Result<StatusCode, (StatusCode, String)> {
    if body.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    if body.hubs.len() > MAX_HOME_HUBS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("An identity has at most {MAX_HOME_HUBS} home hubs"),
        ));
    }
    if !identity_is_known_here(&state.db, &identity_id).await? {
        return Err(unknown_identity());
    }
    let chain = identity_chain::require_chain(&state.db, &identity_id).await?;
    chain
        .verify_home_hub_list(&body)
        .map_err(|e| bad(format!("Bad home hub list: {e}")))?;

    let previous = crate::identity_recovery::load_designation(&state.db, &identity_id).await?;

    // The same list again (the client publishing to every home hub while
    // another one already handed it on) is delivered, not a conflict.
    if previous
        .as_ref()
        .is_some_and(|p| p.sequence == body.sequence && p.signature == body.signature)
    {
        return Ok(StatusCode::OK);
    }
    if crate::identity_recovery::has_locked_request(&state.db, &identity_id).await? {
        return Err((
            StatusCode::CONFLICT,
            "A recovery that used every guardian is running: no new home hub list until it ends"
                .to_string(),
        ));
    }
    // A list the head does not carry is dead, and so is its sequence.
    let live = previous
        .as_ref()
        .filter(|p| chain.verify_home_hub_list(p).is_ok());
    if let Some(seq) = live.map(|p| p.sequence as i64) {
        if (body.sequence as i64) <= seq {
            return Err((
                StatusCode::CONFLICT,
                format!("sequence must exceed current ({seq})"),
            ));
        }
    }

    if let Some(held) = way_back::current(&state.db, &identity_id).await? {
        way_back::remember(&state.db, &identity_id, &held, unix_timestamp()).await?;
    }
    crate::identity_recovery::store_designation(&state.db, &body).await?;
    crate::identity_recovery::void_stale(&state.db, &identity_id, None).await?;

    // A hub the new list drops lets go of the identity's recovery (what a way
    // back needs goes after its 30 days); one it keeps
    // owes the list to each hub dropped and to every other hub it names, any
    // of which may be down right now (Wavvon-clients#1053). A hub that has
    // it already answers 409, which ends that delivery.
    let own = own_home_hub_url(&state, &identity_id).await?;
    let listed = |url: &str| {
        body.hubs
            .iter()
            .any(|h| h.trim_end_matches('/') == url.trim_end_matches('/'))
    };
    let was_listed = previous
        .as_ref()
        .is_some_and(|p| p.hubs.iter().any(|h| h.trim_end_matches('/') == own));
    if was_listed && !listed(&own) {
        way_back::let_go(&state.db, &identity_id).await?;
        return Ok(StatusCode::OK);
    }
    let mut owed: Vec<String> = previous
        .map(|p| p.hubs)
        .unwrap_or_default()
        .into_iter()
        .filter(|h| !listed(h) && h.trim_end_matches('/') != own)
        .collect();
    owed.extend(
        body.hubs
            .iter()
            .filter(|h| h.trim_end_matches('/') != own)
            .cloned(),
    );
    crate::identity_recovery::forward_designation(&state, owed, &body);

    let replicate = state.clone();
    let id = identity_id.clone();
    tokio::spawn(async move {
        crate::routes::recovery_totp::replicate_all(&replicate, &id).await;
        crate::device_keys_worker::replicate_one(&replicate, &id).await;
    });
    Ok(StatusCode::OK)
}

/// This hub's URL as the identity knows it: the one its recovery policy names
/// beside this hub's key, else the URL this hub advertises.
async fn own_home_hub_url(
    state: &Arc<AppState>,
    identity_id: &str,
) -> Result<String, (StatusCode, String)> {
    let key = state.hub_identity.public_key_hex();
    let named = crate::identity_recovery::load_policy(&state.db, identity_id)
        .await?
        .and_then(|p| p.home_hubs.into_iter().find(|h| h.hub_pubkey == key))
        .map(|h| h.url.trim_end_matches('/').to_string());
    Ok(match named {
        Some(url) => url,
        None => state.public_url().await,
    })
}

// --- Device registry (subkey certs) ---

pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<SubkeyCert>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT identity_id, control_seq, subkey_pubkey, device_label, issued_at,
                not_after, fallback_hubs_json, signature
         FROM subkey_certs WHERE identity_id = $1
         ORDER BY issued_at",
    )
    .bind(&identity_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let chain = identity_chain::load_chain(&state.db, &identity_id).await?;
    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let cert = cert_from_row(&row)?;
        // A cert the head no longer carries is not a device any more: it stays
        // out of the list instead of being served and refused by every reader.
        if chain.as_ref().is_some_and(|c| c.verify_cert(&cert).is_ok()) {
            out.push(cert);
        }
    }
    Ok(Json(out))
}

fn cert_from_row(row: &sqlx::postgres::PgRow) -> Result<SubkeyCert, (StatusCode, String)> {
    let fallback_json: String = row.get("fallback_hubs_json");
    let fallback_hubs: Vec<String> = serde_json::from_str(&fallback_json)
        .map_err(|e| db_err(format!("fallback_hubs_json: {e}")))?;
    let not_after: Option<i64> = row.get("not_after");
    Ok(SubkeyCert {
        identity_id: row.get("identity_id"),
        control_seq: row.get::<i64, _>("control_seq") as u64,
        subkey_pubkey: row.get("subkey_pubkey"),
        device_label: row.get("device_label"),
        issued_at: row.get::<i64, _>("issued_at") as u64,
        not_after: not_after.map(|t| t as u64),
        fallback_hubs,
        signature: row.get("signature"),
    })
}

/// The stored cert of one device, if any.
pub(crate) async fn load_cert(
    db: &sqlx::PgPool,
    identity_id: &str,
    subkey: &str,
) -> Result<Option<SubkeyCert>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT identity_id, control_seq, subkey_pubkey, device_label, issued_at,
                not_after, fallback_hubs_json, signature
         FROM subkey_certs WHERE identity_id = $1 AND subkey_pubkey = $2",
    )
    .bind(identity_id)
    .bind(subkey)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    row.as_ref().map(cert_from_row).transpose()
}

/// Register a device cert, **as the identity it names**.
///
/// The cert is signed by the controller key, so only the master can make one,
/// and the chain this hub holds says whether it is live. The session has to be
/// the identity's own (any of its devices), so a stranger cannot park certs
/// under an identity this hub knows.
pub async fn post_device(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(identity_id): Path<String>,
    Json(cert): Json<SubkeyCert>,
) -> Result<StatusCode, (StatusCode, String)> {
    if cert.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    if user.public_key != identity_id {
        return Err((
            StatusCode::FORBIDDEN,
            "Can only register a device cert for your own identity".to_string(),
        ));
    }
    let chain = identity_chain::require_chain(&state.db, &identity_id).await?;
    chain
        .verify_cert(&cert)
        .map_err(|e| bad(format!("Bad cert: {e}")))?;
    let claimed: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subkey_certs WHERE subkey_pubkey = $1 AND identity_id <> $2)",
    )
    .bind(&cert.subkey_pubkey)
    .bind(&identity_id)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if claimed {
        return Err((
            StatusCode::CONFLICT,
            "That key is already a device of another identity".to_string(),
        ));
    }

    upsert_subkey_cert(&state.db, &cert)
        .await
        .map_err(|e| db_err(e.to_string()))?;

    Ok(StatusCode::OK)
}

/// Record a device cert in the registry, replacing whatever was there for the
/// same (identity, subkey) — renaming a device re-issues its cert rather than
/// editing the row.
///
/// The caller must have verified the cert against the chain: this writes what
/// it is handed. Auth calls it too, so a device that presents a cert shows up
/// in its owner's device list without a second round trip.
pub async fn upsert_subkey_cert(db: &sqlx::PgPool, cert: &SubkeyCert) -> Result<(), sqlx::Error> {
    let fallback_json = serde_json::to_string(&cert.fallback_hubs).unwrap_or_else(|_| "[]".into());
    let home_hub_url = cert.fallback_hubs.first().cloned().unwrap_or_default();

    sqlx::query(
        "INSERT INTO subkey_certs
            (identity_id, control_seq, subkey_pubkey, device_label, issued_at,
             not_after, fallback_hubs_json, home_hub_url, signature, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
         ON CONFLICT(identity_id, subkey_pubkey) DO UPDATE SET
            control_seq = excluded.control_seq,
            device_label = excluded.device_label,
            issued_at = excluded.issued_at,
            not_after = excluded.not_after,
            fallback_hubs_json = excluded.fallback_hubs_json,
            home_hub_url = excluded.home_hub_url,
            signature = excluded.signature",
    )
    .bind(&cert.identity_id)
    .bind(cert.control_seq as i64)
    .bind(&cert.subkey_pubkey)
    .bind(&cert.device_label)
    .bind(cert.issued_at as i64)
    .bind(cert.not_after.map(|t| t as i64))
    .bind(&fallback_json)
    .bind(&home_hub_url)
    .bind(&cert.signature)
    .bind(unix_timestamp())
    .execute(db)
    .await?;

    Ok(())
}

// --- Revocations ---

#[derive(serde::Deserialize, Default)]
pub struct RevocationsQuery {
    pub since: Option<i64>,
}

pub async fn list_revocations(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Query(params): Query<RevocationsQuery>,
) -> Result<Json<Vec<RevocationEntry>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT identity_id, control_seq, subkey_pubkey, revoked_at, signature
         FROM subkey_revocations WHERE identity_id = $1 AND revoked_at >= $2
         ORDER BY revoked_at",
    )
    .bind(&identity_id)
    .bind(params.since.unwrap_or(0))
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let out = rows
        .into_iter()
        .map(|row| RevocationEntry {
            identity_id: row.get("identity_id"),
            control_seq: row.get::<i64, _>("control_seq") as u64,
            subkey_pubkey: row.get("subkey_pubkey"),
            revoked_at: row.get::<i64, _>("revoked_at") as u64,
            signature: row.get("signature"),
        })
        .collect();
    Ok(Json(out))
}

/// Record that the master unlinked one of its devices.
///
/// Unauthenticated for the same reason `put_designation` is: a client publishes
/// a revocation to *every* hub in its home-hub list and holds a session with
/// at most one of them, so requiring `AuthUser` would quietly reduce "revoked
/// everywhere" to "revoked where I am signed in". Bounded the same way: the
/// signature must verify under the head's controller key, and the identity must
/// be known here.
pub async fn post_revocation(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(entry): Json<RevocationEntry>,
) -> Result<StatusCode, (StatusCode, String)> {
    if entry.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    if !identity_is_known_here(&state.db, &identity_id).await? {
        return Err(unknown_identity());
    }
    let chain = identity_chain::require_chain(&state.db, &identity_id).await?;
    chain
        .verify_revocation(&entry)
        .map_err(|e| bad(format!("Bad revocation: {e}")))?;

    sqlx::query(
        "INSERT INTO subkey_revocations
            (identity_id, control_seq, subkey_pubkey, revoked_at, signature, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT(identity_id, subkey_pubkey) DO NOTHING",
    )
    .bind(&entry.identity_id)
    .bind(entry.control_seq as i64)
    .bind(&entry.subkey_pubkey)
    .bind(entry.revoked_at as i64)
    .bind(&entry.signature)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    state
        .close_sessions_of_revoked(&entry.identity_id, &entry.subkey_pubkey)
        .await;
    state.forward_revocation_to_farm(&entry, chain.records());

    Ok(StatusCode::OK)
}

// --- Prefs blob ---

pub async fn get_prefs(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<SignedPrefsBlob>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT identity_id, blob_version, ciphertext_hex, signer_pubkey, signer_cert_json, signature
         FROM prefs_blobs WHERE identity_id = $1",
    )
    .bind(&identity_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let row = row.ok_or((StatusCode::NOT_FOUND, "No prefs blob".to_string()))?;
    let cert_json: String = row.get("signer_cert_json");
    Ok(Json(SignedPrefsBlob {
        identity_id: row.get("identity_id"),
        blob_version: row.get::<i64, _>("blob_version") as u64,
        ciphertext_hex: row.get("ciphertext_hex"),
        signer_pubkey: row.get("signer_pubkey"),
        signer_cert: serde_json::from_str(&cert_json)
            .map_err(|e| db_err(format!("signer_cert_json: {e}")))?,
        signature: row.get("signature"),
    }))
}

/// Store the encrypted prefs blob. The hub holds ciphertext only.
///
/// Unauthenticated for the same reason as the designation and the revocation —
/// personal-axis state is published to every home hub, not just the one with a
/// live session. Any linked device may write it (slaves change preferences
/// too): the blob is signed by that device's subkey and its cert is checked
/// against the chain.
pub async fn put_prefs(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(blob): Json<SignedPrefsBlob>,
) -> Result<StatusCode, (StatusCode, String)> {
    if blob.identity_id != identity_id {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    if !identity_is_known_here(&state.db, &identity_id).await? {
        return Err(unknown_identity());
    }
    let chain = identity_chain::require_chain(&state.db, &identity_id).await?;
    blob.verify_signature()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;
    chain
        .verify_cert(&blob.signer_cert)
        .map_err(|e| bad(format!("The signing device is not linked: {e}")))?;

    let current: Option<i64> =
        sqlx::query_scalar("SELECT blob_version FROM prefs_blobs WHERE identity_id = $1")
            .bind(&identity_id)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;

    if let Some(v) = current {
        if (blob.blob_version as i64) <= v {
            return Err((
                StatusCode::CONFLICT,
                format!("blob_version must exceed current ({v})"),
            ));
        }
    }

    let cert_json = serde_json::to_string(&blob.signer_cert).map_err(|e| db_err(e.to_string()))?;
    sqlx::query(
        "INSERT INTO prefs_blobs
            (identity_id, blob_version, ciphertext_hex, signer_pubkey, signer_cert_json,
             signature, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT(identity_id) DO UPDATE SET
            blob_version = excluded.blob_version,
            ciphertext_hex = excluded.ciphertext_hex,
            signer_pubkey = excluded.signer_pubkey,
            signer_cert_json = excluded.signer_cert_json,
            signature = excluded.signature,
            updated_at = excluded.updated_at",
    )
    .bind(&blob.identity_id)
    .bind(blob.blob_version as i64)
    .bind(&blob.ciphertext_hex)
    .bind(&blob.signer_pubkey)
    .bind(&cert_json)
    .bind(&blob.signature)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(StatusCode::OK)
}

// ---------------------------------------------------------------------------
// DM block set (Task #25)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct DmBlocksRequest {
    pub pubkeys: Vec<String>,
}

#[derive(Serialize)]
pub struct DmBlocksResponse {
    pub pubkeys: Vec<String>,
}

/// PUT /identity/dm-blocks — replace the caller's DM-block set.
pub async fn put_dm_blocks(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<DmBlocksRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    sqlx::query("DELETE FROM dm_blocks WHERE owner_pubkey = $1")
        .bind(&user.public_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for pk in &req.pubkeys {
        sqlx::query(
            "INSERT INTO dm_blocks (owner_pubkey, blocked_pubkey) VALUES ($1, $2)
             ON CONFLICT (owner_pubkey, blocked_pubkey) DO NOTHING",
        )
        .bind(&user.public_key)
        .bind(pk)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    Ok(StatusCode::OK)
}

/// GET /identity/dm-blocks — read the caller's current DM-block set.
pub async fn get_dm_blocks(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<DmBlocksResponse>, (StatusCode, String)> {
    let pubkeys: Vec<String> =
        sqlx::query_scalar("SELECT blocked_pubkey FROM dm_blocks WHERE owner_pubkey = $1")
            .bind(&user.public_key)
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(DmBlocksResponse { pubkeys }))
}

/// Helper: check whether `sender` is in `recipient`'s DM-block set.
/// Returns false on any DB error so the caller degrades safely.
pub async fn is_dm_blocked(db: &sqlx::PgPool, recipient: &str, sender: &str) -> bool {
    sqlx::query_scalar::<_, i64>(
        "SELECT COUNT(*) FROM dm_blocks WHERE owner_pubkey = $1 AND blocked_pubkey = $2",
    )
    .bind(recipient)
    .bind(sender)
    .fetch_one(db)
    .await
    .unwrap_or(0)
        > 0
}
