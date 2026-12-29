//! Recovery requests (`docs/docs/identity-recovery-flow.md` §1): open one at a
//! home hub, prove factors, cancel it, and the hub-to-hub routes that keep
//! every home hub informed. None of these needs a session: the recovering
//! device has no linked device left, and every body is signed.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::Json;
use serde::Serialize;
use wavvon_identity::{FactorProof, RecoveryCancel, RecoveryRequest};

use crate::identity_recovery::{self as recovery, ApiErr, Origin, RequestView};
use crate::recovery_way_back as way_back;
use crate::state::AppState;

/// The other home hubs of the policy a request was made against.
async fn hubs_to_inform(state: &AppState, req: &RecoveryRequest) -> Vec<String> {
    match way_back::policy_of(&state.db, req).await {
        Ok(Some(policy)) => recovery::other_hubs(state, &policy),
        _ => Vec::new(),
    }
}

async fn open(
    state: &Arc<AppState>,
    identity_id: &str,
    req: RecoveryRequest,
    origin: Origin,
) -> Result<Json<RequestView>, ApiErr> {
    let (stored, created) = recovery::accept_request(state, identity_id, req, origin).await?;
    if created && stored.is_open() {
        recovery::notify_request(state, &stored).await;
        crate::routes::recovery_guardians::notify_admins(state, &stored).await;
        if origin == Origin::Direct {
            let state = state.clone();
            let hash = stored.request_hash.clone();
            tokio::spawn(async move {
                recovery::announce(&state, &hash).await;
                if let Ok(Some(stored)) = recovery::load_request_by_hash(&state.db, &hash).await {
                    crate::routes::recovery_guardians::notify_friends(&state, &stored).await;
                }
            });
        }
    }
    Ok(Json(recovery::view(&state.db, stored).await?))
}

/// `POST /identity/{id}/recovery/requests`: the recovering device opens a
/// request at the home hub it went to; that hub becomes the running hub.
pub async fn post_open(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(req): Json<RecoveryRequest>,
) -> Result<Json<RequestView>, ApiErr> {
    open(&state, &identity_id, req, Origin::Direct).await
}

/// `POST /federation/recovery/{id}/request`: the running hub announcing one.
pub async fn post_federated_request(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(req): Json<RecoveryRequest>,
) -> Result<Json<RequestView>, ApiErr> {
    open(&state, &identity_id, req, Origin::Forwarded).await
}

/// `GET /identity/{id}/recovery/earlier`: the policies a recovery may still
/// start from after a change, newest first. Public like the policy itself: a
/// recovering device has no session.
pub async fn list_earlier(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<way_back::EarlierView>>, ApiErr> {
    let now = crate::auth::handlers::unix_timestamp();
    Ok(Json(way_back::usable(&state.db, &identity_id, now).await?))
}

/// `GET /identity/{id}/recovery/requests`: the requests still open here.
pub async fn list_requests(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<RequestView>>, ApiErr> {
    let mut out = Vec::new();
    for stored in recovery::list_open(&state.db, &identity_id).await? {
        out.push(recovery::view(&state.db, stored).await?);
    }
    Ok(Json(out))
}

/// `GET /identity/{id}/recovery/requests/{request_id}`.
pub async fn get_request(
    State(state): State<Arc<AppState>>,
    Path((identity_id, request_id)): Path<(String, String)>,
) -> Result<Json<RequestView>, ApiErr> {
    let stored = recovery::load_request(&state.db, &identity_id, &request_id)
        .await?
        .ok_or((
            axum::http::StatusCode::NOT_FOUND,
            "No such request".to_string(),
        ))?;
    Ok(Json(recovery::view(&state.db, stored).await?))
}

pub(crate) async fn prove(
    state: &Arc<AppState>,
    identity_id: &str,
    request_id: &str,
    proof: FactorProof,
) -> Result<Json<RequestView>, ApiErr> {
    let (stored, outcome) =
        recovery::accept_proof(state, identity_id, request_id, proof.clone()).await?;
    if outcome.stored {
        recovery::forward_proof(
            state,
            hubs_to_inform(state, &stored.request).await,
            identity_id.to_string(),
            request_id.to_string(),
            proof,
        );
    }
    let fresh = recovery::load_request_by_hash(&state.db, &stored.request_hash)
        .await?
        .unwrap_or(stored);
    Ok(Json(recovery::view(&state.db, fresh).await?))
}

/// `POST /identity/{id}/recovery/requests/{request_id}/proofs`: one factor
/// proof. Every kind a peer can re-check is verified here; a TOTP or admin
/// attestation is the hub's own signature and is made by the hub, not posted by
/// the recovering device.
pub async fn post_proof(
    State(state): State<Arc<AppState>>,
    Path((identity_id, request_id)): Path<(String, String)>,
    Json(proof): Json<FactorProof>,
) -> Result<Json<RequestView>, ApiErr> {
    prove(&state, &identity_id, &request_id, proof).await
}

/// `POST /federation/recovery/{id}/request/{request_id}/proof`: a proof
/// forwarded by another home hub (the running hub, or an admin's hub).
pub async fn post_federated_proof(
    State(state): State<Arc<AppState>>,
    Path((identity_id, request_id)): Path<(String, String)>,
    Json(proof): Json<FactorProof>,
) -> Result<Json<RequestView>, ApiErr> {
    prove(&state, &identity_id, &request_id, proof).await
}

#[derive(Serialize)]
pub struct CancelAnswer {
    /// `stored` when this hub had not seen the cancel, `unchanged` otherwise.
    pub outcome: &'static str,
}

async fn cancel(
    state: &Arc<AppState>,
    identity_id: &str,
    cancel: RecoveryCancel,
) -> Result<Json<CancelAnswer>, ApiErr> {
    let changed = recovery::accept_cancel(state, identity_id, &cancel).await?;
    if changed {
        let known = recovery::load_request_by_hash(&state.db, &cancel.request_hash).await?;
        let hubs = match (&known, recovery::load_policy(&state.db, identity_id).await?) {
            (Some(stored), _) => hubs_to_inform(state, &stored.request).await,
            (None, Some(policy)) => recovery::other_hubs(state, &policy),
            (None, None) => Vec::new(),
        };
        recovery::forward_cancel(state, hubs, identity_id.to_string(), cancel);
    }
    Ok(Json(CancelAnswer {
        outcome: if changed { "stored" } else { "unchanged" },
    }))
}

/// `POST /identity/{id}/recovery/cancel`: the master stops a request. Any home
/// hub takes it and forwards it to the others, the running hub included. A
/// locked request (every guardian proven) refuses with `409`.
pub async fn post_cancel(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(body): Json<RecoveryCancel>,
) -> Result<Json<CancelAnswer>, ApiErr> {
    cancel(&state, &identity_id, body).await
}

/// `POST /federation/recovery/{id}/cancel`: a cancel forwarded by a home hub.
pub async fn post_federated_cancel(
    State(state): State<Arc<AppState>>,
    Path(identity_id): Path<String>,
    Json(body): Json<RecoveryCancel>,
) -> Result<Json<CancelAnswer>, ApiErr> {
    cancel(&state, &identity_id, body).await
}
