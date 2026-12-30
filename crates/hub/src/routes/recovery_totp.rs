//! The authenticator-app guardian (`docs/docs/identity-recovery-guardians.md`
//! §2): enrolled once at the first home hub, copied to every other home hub
//! named in the identity's signed home hub list, and checked at the hub that
//! runs a recovery, which signs a `FactorAttestation` for a good code.
//!
//! The user accepted that every home hub, and so every admin of one, knows
//! this one factor. The hub says so wherever it reports the factor
//! (`shared_with_every_home_hub`, `holders`); the client turns that into the
//! warning.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};
use wavvon_identity::{totp_code_signing_bytes, FactorAttestation, FactorKind, FactorProof};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::identity_recovery::{self as recovery, ApiErr};
use crate::routes::recovery_guardians::require_master;
use crate::routes::recovery_requests::prove;
use crate::state::AppState;

/// Wrong codes a request tolerates per factor at one hub.
const MAX_WRONG_CODES: i32 = 5;
/// Factors (pending or active) one identity may hold at one hub.
const MAX_TOTP_FACTORS: i64 = 8;
/// How long an enrolment may wait for its first code.
const PENDING_TTL_SECS: i64 = 3600;
/// How long a confirmed factor may wait for the policy that names it: a setup
/// lost with the app that held it is never dropped by the user.
const UNUSED_TTL_SECS: i64 = 86_400;

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

fn bad(msg: &str) -> ApiErr {
    (StatusCode::BAD_REQUEST, msg.to_string())
}

fn totp_for(secret_b32: &str, account: &str) -> Result<TOTP, ApiErr> {
    let bytes = Secret::Encoded(secret_b32.to_string())
        .to_bytes()
        .map_err(|_| bad("the secret is not base32"))?;
    TOTP::new(
        Algorithm::SHA1,
        6,
        1,
        30,
        bytes,
        Some("Wavvon".to_string()),
        account.to_string(),
    )
    .map_err(|e| db_err(format!("totp: {e}")))
}

fn constant_time_eq(a: &str, b: &str) -> bool {
    a.len() == b.len()
        && a.bytes()
            .zip(b.bytes())
            .fold(0u8, |acc, (x, y)| acc | (x ^ y))
            == 0
}

/// The time step of a good code, or `None`. A step at or below `last_step` is a
/// reuse and does not count.
fn check_code(
    secret_b32: &str,
    code: &str,
    now: i64,
    last_step: i64,
) -> Result<Option<i64>, ApiErr> {
    let totp = totp_for(secret_b32, "check")?;
    let current = now / 30;
    let mut found = None;
    for step in [current + 1, current, current - 1] {
        if step <= last_step || step < 0 {
            continue;
        }
        if constant_time_eq(&totp.generate(step as u64 * 30), code) {
            found = Some(step);
            break;
        }
    }
    Ok(found)
}

/// The home hubs the identity's signed list names.
async fn home_hub_urls(state: &AppState, identity_id: &str) -> Result<Vec<String>, ApiErr> {
    Ok(recovery::load_designation(&state.db, identity_id)
        .await?
        .map(|l| {
            l.hubs
                .into_iter()
                .map(|u| u.trim_end_matches('/').to_string())
                .collect()
        })
        .unwrap_or_default())
}

/// Whether a recovery can still ask this factor's code: today's policy, the
/// earlier ones a recovery may start from, and those of the open requests.
async fn in_use(state: &AppState, identity_id: &str, factor_id: &str) -> Result<bool, ApiErr> {
    let mut policies = Vec::from_iter(recovery::load_policy(&state.db, identity_id).await?);
    let earlier =
        crate::recovery_way_back::usable(&state.db, identity_id, unix_timestamp()).await?;
    policies.extend(earlier.into_iter().map(|e| e.policy));
    for r in recovery::list_open(&state.db, identity_id).await? {
        policies.extend(crate::recovery_way_back::policy_of(&state.db, &r.request).await?);
    }
    Ok(policies.iter().any(|p| p.factor(factor_id).is_some()))
}

async fn delete_factor(state: &AppState, identity_id: &str, factor_id: &str) -> Result<(), ApiErr> {
    sqlx::query("DELETE FROM recovery_totp WHERE identity_id = $1 AND factor_id = $2")
        .bind(identity_id)
        .bind(factor_id)
        .execute(&state.db)
        .await
        .map(|_| ())
        .map_err(db_err)
}

/// Drops the confirmed factors no policy has named for a day.
pub async fn drop_unused(state: &AppState, now: i64) -> Result<(), ApiErr> {
    let old: Vec<(String, String)> = sqlx::query_as(
        "SELECT identity_id, factor_id FROM recovery_totp t
          WHERE state = 'active' AND created_at < $1
            AND NOT EXISTS (SELECT 1 FROM recovery_policies p
                             WHERE p.identity_id = t.identity_id
                               AND strpos(p.policy_json, t.factor_id) > 0)",
    )
    .bind(now - UNUSED_TTL_SECS)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    for (identity_id, factor) in old {
        if !in_use(state, &identity_id, &factor).await? {
            delete_factor(state, &identity_id, &factor).await?;
        }
    }
    Ok(())
}

#[derive(Serialize)]
pub struct EnrolResponse {
    pub factor_id: String,
    /// Shown once, here: the hub never returns it again.
    pub secret_base32: String,
    pub otpauth_uri: String,
    /// Always true: every home hub of the identity will hold this secret.
    pub shared_with_every_home_hub: bool,
    /// The hubs the secret is copied to after the first good code.
    pub home_hubs: Vec<String>,
}

/// `POST /identity/{id}/recovery/totp`: the master device starts an
/// enrolment. The secret is created here and kept as pending until a code
/// proves the user's app has it.
pub async fn post_enrol(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
) -> Result<Json<EnrolResponse>, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    let home_hubs = home_hub_urls(&state, &identity_id).await?;
    if home_hubs.is_empty() {
        return Err((
            StatusCode::CONFLICT,
            "Choose home hubs first: every one of them holds the TOTP secret".to_string(),
        ));
    }
    let now = unix_timestamp();
    sqlx::query("DELETE FROM recovery_totp WHERE state = 'pending' AND created_at < $1")
        .bind(now - PENDING_TTL_SECS)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM recovery_totp WHERE identity_id = $1")
        .bind(&identity_id)
        .fetch_one(&state.db)
        .await
        .map_err(db_err)?;
    if held >= MAX_TOTP_FACTORS {
        return Err((
            StatusCode::CONFLICT,
            "Too many authenticator factors".to_string(),
        ));
    }

    let mut raw = [0u8; 20];
    rand::rngs::OsRng.fill_bytes(&mut raw);
    let secret_base32 = Secret::Raw(raw.to_vec()).to_encoded().to_string();
    let mut id_bytes = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id_bytes);
    let factor_id = hex::encode(id_bytes);
    let account = format!("{}…", &identity_id[..identity_id.len().min(8)]);
    let uri = totp_for(&secret_base32, &account)?.get_url();
    sqlx::query(
        "INSERT INTO recovery_totp (identity_id, factor_id, secret, state, created_at)
         VALUES ($1, $2, $3, 'pending', $4)",
    )
    .bind(&identity_id)
    .bind(&factor_id)
    .bind(&secret_base32)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(EnrolResponse {
        factor_id,
        secret_base32,
        otpauth_uri: uri,
        shared_with_every_home_hub: true,
        home_hubs,
    }))
}

#[derive(Deserialize)]
pub struct ConfirmBody {
    pub code: String,
}

#[derive(Serialize)]
pub struct TotpStatus {
    pub factor_id: String,
    /// `pending` or `active`.
    pub state: String,
    pub shared_with_every_home_hub: bool,
    /// The home hubs known to hold the secret.
    pub holders: Vec<String>,
    /// Every hub of the home hub list holds it.
    pub every_home_hub_holds_secret: bool,
}

pub(crate) async fn status(
    state: &AppState,
    identity_id: &str,
    factor_id: &str,
) -> Result<Option<TotpStatus>, ApiErr> {
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT state, holders_json FROM recovery_totp WHERE identity_id = $1 AND factor_id = $2",
    )
    .bind(identity_id)
    .bind(factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let Some((st, holders_json)) = row else {
        return Ok(None);
    };
    let holders: Vec<String> = serde_json::from_str(&holders_json).unwrap_or_default();
    let listed = home_hub_urls(state, identity_id).await?;
    Ok(Some(TotpStatus {
        factor_id: factor_id.to_string(),
        every_home_hub_holds_secret: !listed.is_empty()
            && listed.iter().all(|u| holders.iter().any(|h| h == u)),
        state: st,
        shared_with_every_home_hub: true,
        holders,
    }))
}

/// `POST /identity/{id}/recovery/totp/{factor_id}/confirm`: the first good
/// code activates the factor and copies the secret to the other home hubs.
pub async fn post_confirm(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((identity_id, factor_id)): Path<(String, String)>,
    Json(body): Json<ConfirmBody>,
) -> Result<Json<TotpStatus>, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT secret, state FROM recovery_totp WHERE identity_id = $1 AND factor_id = $2",
    )
    .bind(&identity_id)
    .bind(&factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let (secret, st) = row.ok_or((StatusCode::NOT_FOUND, "No such enrolment".to_string()))?;
    if st == "pending" {
        let step = check_code(&secret, body.code.trim(), unix_timestamp(), 0)?
            .ok_or_else(|| bad("That code is not right"))?;
        let own = state.public_url().await;
        let holders = serde_json::to_string(&[own]).unwrap_or_else(|_| "[]".into());
        sqlx::query(
            "UPDATE recovery_totp SET state = 'active', last_step = $3, holders_json = $4
              WHERE identity_id = $1 AND factor_id = $2",
        )
        .bind(&identity_id)
        .bind(&factor_id)
        .bind(step)
        .bind(&holders)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    }
    replicate(&state, &identity_id, &factor_id).await?;
    status(&state, &identity_id, &factor_id)
        .await?
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No such enrolment".to_string()))
}

/// `POST /identity/{id}/recovery/totp/{factor_id}/replicate`: try again to copy
/// the secret to the home hubs that do not hold it yet (a hub that was down, a
/// home hub added later).
pub async fn post_replicate(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((identity_id, factor_id)): Path<(String, String)>,
) -> Result<Json<TotpStatus>, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    replicate(&state, &identity_id, &factor_id).await?;
    status(&state, &identity_id, &factor_id)
        .await?
        .map(Json)
        .ok_or((StatusCode::NOT_FOUND, "No such enrolment".to_string()))
}

/// `DELETE /identity/{id}/recovery/totp/{factor_id}`: the master takes back a
/// factor that no recovery can ask for, here and at the hubs holding a copy.
/// One already gone is a success: a repeat changes nothing.
pub async fn delete_totp(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((identity_id, factor_id)): Path<(String, String)>,
) -> Result<StatusCode, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    if in_use(&state, &identity_id, &factor_id).await? {
        return Err((
            StatusCode::CONFLICT,
            "A recovery can still use this authenticator".to_string(),
        ));
    }
    let own = state.public_url().await;
    let holders = status(&state, &identity_id, &factor_id)
        .await?
        .map(|s| s.holders)
        .unwrap_or_default();
    delete_factor(&state, &identity_id, &factor_id).await?;
    for url in holders.into_iter().filter(|u| *u != own) {
        let path = format!("/federation/recovery-totp/{identity_id}/{factor_id}/drop");
        let body = DropBody {
            from_url: own.clone(),
        };
        if let Err(e) = crate::federation::post_authed(&state, &url, &path, &body).await {
            tracing::warn!("could not drop a recovery TOTP secret at {url}: {e}");
        }
    }
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize)]
pub struct DropBody {
    pub from_url: String,
}

/// `POST /federation/recovery-totp/{id}/{factor_id}/drop`: the home hub where
/// the master dropped a factor tells the ones it copied it to.
pub async fn post_federated_drop(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Path((identity_id, factor_id)): Path<(String, String)>,
    Json(body): Json<DropBody>,
) -> Result<StatusCode, ApiErr> {
    home_hub_sender(&state, &peer, &identity_id, &body.from_url).await?;
    if in_use(&state, &identity_id, &factor_id).await? {
        return Err((
            StatusCode::CONFLICT,
            "A recovery can still use this authenticator".to_string(),
        ));
    }
    delete_factor(&state, &identity_id, &factor_id).await?;
    Ok(StatusCode::NO_CONTENT)
}

#[derive(Serialize, Deserialize)]
pub struct CopyBody {
    pub factor_id: String,
    pub secret_base32: String,
    /// The sending hub's address: it must be in the signed home hub list, and
    /// answer `/info` with the key that authenticated this call.
    pub from_url: String,
    pub holders: Vec<String>,
}

/// Copies an active factor to every home hub of the signed list that does not
/// hold it, and records who answered.
pub(crate) async fn replicate(
    state: &Arc<AppState>,
    identity_id: &str,
    factor_id: &str,
) -> Result<(), ApiErr> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT secret, state, holders_json FROM recovery_totp
          WHERE identity_id = $1 AND factor_id = $2",
    )
    .bind(identity_id)
    .bind(factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let Some((secret, st, holders_json)) = row else {
        return Ok(());
    };
    if st != "active" {
        return Ok(());
    }
    let own = state.public_url().await;
    let mut holders: Vec<String> = serde_json::from_str(&holders_json).unwrap_or_default();
    if !own.is_empty() && !holders.contains(&own) {
        holders.push(own.clone());
    }
    for url in home_hub_urls(state, identity_id).await? {
        if url == own || holders.contains(&url) {
            continue;
        }
        let body = CopyBody {
            factor_id: factor_id.to_string(),
            secret_base32: secret.clone(),
            from_url: own.clone(),
            holders: holders.clone(),
        };
        match crate::federation::post_authed(
            state,
            &url,
            &format!("/federation/recovery-totp/{identity_id}"),
            &body,
        )
        .await
        {
            Ok(()) => holders.push(url),
            Err(e) => tracing::warn!("could not copy a recovery TOTP secret to {url}: {e}"),
        }
    }
    sqlx::query(
        "UPDATE recovery_totp SET holders_json = $3 WHERE identity_id = $1 AND factor_id = $2",
    )
    .bind(identity_id)
    .bind(factor_id)
    .bind(serde_json::to_string(&holders).unwrap_or_else(|_| "[]".into()))
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// Copies every active factor of the identity to the hubs that lack it: called
/// when the home hub list changes, so a hub added later receives the secret.
pub async fn replicate_all(state: &Arc<AppState>, identity_id: &str) {
    let factors: Vec<String> = sqlx::query_scalar(
        "SELECT factor_id FROM recovery_totp WHERE identity_id = $1 AND state = 'active'",
    )
    .bind(identity_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for factor in factors {
        if let Err((_, e)) = replicate(state, identity_id, &factor).await {
            tracing::warn!("recovery TOTP replication: {e}");
        }
    }
}

/// Refuses a call unless its sender and this hub are both home hubs of the
/// identity; answers the two addresses, this hub's first.
async fn home_hub_sender(
    state: &AppState,
    peer: &PeerHub,
    identity_id: &str,
    from_url: &str,
) -> Result<[String; 2], ApiErr> {
    let listed = home_hub_urls(state, identity_id).await?;
    let own = state.public_url().await;
    let from = from_url.trim_end_matches('/').to_string();
    if own.is_empty() || !listed.contains(&own) || !listed.contains(&from) {
        return Err((
            StatusCode::FORBIDDEN,
            "Both hubs must be in the identity's signed home hub list".to_string(),
        ));
    }
    let info = state
        .federation_client
        .get_info(&from)
        .await
        .map_err(|e| (StatusCode::BAD_GATEWAY, format!("Cannot reach {from}: {e}")))?;
    if info.public_key != peer.public_key {
        return Err((
            StatusCode::FORBIDDEN,
            "The sender is not the hub at that address".to_string(),
        ));
    }
    Ok([own, from])
}

/// `POST /federation/recovery-totp/{id}`: another home hub copies a secret to
/// this one. Accepted only from a hub that authenticated with its key, whose
/// address is in the identity's signed home hub list that this hub holds, and
/// when this hub is in that list too.
pub async fn post_federated_copy(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Path(identity_id): Path<String>,
    Json(body): Json<CopyBody>,
) -> Result<StatusCode, ApiErr> {
    let sender = home_hub_sender(&state, &peer, &identity_id, &body.from_url).await?;
    if body.factor_id.is_empty() || body.factor_id.len() > 64 {
        return Err(bad("bad factor_id"));
    }
    totp_for(&body.secret_base32, "copy")?;

    let existing: Option<String> = sqlx::query_scalar(
        "SELECT secret FROM recovery_totp WHERE identity_id = $1 AND factor_id = $2",
    )
    .bind(&identity_id)
    .bind(&body.factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    if existing.as_deref().is_some_and(|s| s != body.secret_base32) {
        return Err((
            StatusCode::CONFLICT,
            "This hub already holds a different secret for that factor".to_string(),
        ));
    }
    let mut holders = body.holders;
    for h in sender {
        if !holders.contains(&h) {
            holders.push(h);
        }
    }
    sqlx::query(
        "INSERT INTO recovery_totp (identity_id, factor_id, secret, state, holders_json, created_at)
         VALUES ($1, $2, $3, 'active', $4, $5)
         ON CONFLICT (identity_id, factor_id) DO UPDATE SET
            state = 'active', holders_json = excluded.holders_json",
    )
    .bind(&identity_id)
    .bind(&body.factor_id)
    .bind(&body.secret_base32)
    .bind(serde_json::to_string(&holders).unwrap_or_else(|_| "[]".into()))
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(StatusCode::OK)
}

#[derive(Deserialize)]
pub struct CodeBody {
    pub factor_id: String,
    pub code: String,
    /// By the request's new controller key, over `totp_code_signing_bytes`.
    #[serde(default)]
    pub signature: String,
}

/// `POST /identity/{id}/recovery/requests/{request_id}/totp`: the recovering
/// device sends a code, signed by the key that opened the request, to the hub
/// running it. A code anyone else sends does not count as a try. A good code becomes a
/// `FactorAttestation` signed with the hub key and is stored and forwarded like
/// any other proof. Five wrong codes per request and factor, and a time step
/// that was used is refused.
pub async fn post_code(
    State(state): State<Arc<AppState>>,
    Path((identity_id, request_id)): Path<(String, String)>,
    Json(body): Json<CodeBody>,
) -> Result<Json<recovery::RequestView>, ApiErr> {
    let stored = recovery::load_request(&state.db, &identity_id, &request_id)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No such request".to_string()))?;
    let own = state.hub_identity.public_key_hex();
    if stored.request.running_hub != own {
        return Err((
            StatusCode::CONFLICT,
            "Send the code to the hub running the request".to_string(),
        ));
    }
    if !stored.is_open() {
        return Err((
            StatusCode::CONFLICT,
            format!("The request is {}", stored.state),
        ));
    }
    let code = body.code.trim();
    wavvon_identity::verify_signature(
        &stored.request.new_controller,
        &totp_code_signing_bytes(&stored.request_hash, &body.factor_id, code),
        &hex::decode(&body.signature).unwrap_or_default(),
    )
    .map_err(|_| {
        (
            StatusCode::FORBIDDEN,
            "The code is not signed by the device that opened the request".to_string(),
        )
    })?;
    let policy = crate::recovery_way_back::policy_of(&state.db, &stored.request)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No recovery policy".to_string()))?;
    if !policy
        .factor(&body.factor_id)
        .is_some_and(|f| f.kind == FactorKind::Totp)
    {
        return Err(bad("That factor is not an authenticator app in the policy"));
    }
    let row: Option<(String, i64)> = sqlx::query_as(
        "SELECT secret, last_step FROM recovery_totp
          WHERE identity_id = $1 AND factor_id = $2 AND state = 'active'",
    )
    .bind(&identity_id)
    .bind(&body.factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let (secret, last_step) = row.ok_or((
        StatusCode::CONFLICT,
        "This hub does not hold that secret".to_string(),
    ))?;

    let wrong: i32 = sqlx::query_scalar(
        "SELECT wrong FROM recovery_totp_attempts WHERE request_hash = $1 AND factor_id = $2",
    )
    .bind(&stored.request_hash)
    .bind(&body.factor_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .unwrap_or(0);
    if wrong >= MAX_WRONG_CODES {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many wrong codes for this request".to_string(),
        ));
    }

    let now = unix_timestamp();
    let step = check_code(&secret, code, now, last_step)?;
    let claimed = match step {
        Some(step) => {
            sqlx::query(
                "UPDATE recovery_totp SET last_step = $3
                  WHERE identity_id = $1 AND factor_id = $2 AND last_step < $3",
            )
            .bind(&identity_id)
            .bind(&body.factor_id)
            .bind(step)
            .execute(&state.db)
            .await
            .map_err(db_err)?
            .rows_affected()
                > 0
        }
        None => false,
    };
    if !claimed {
        sqlx::query(
            "INSERT INTO recovery_totp_attempts (request_hash, factor_id, wrong) VALUES ($1, $2, 1)
             ON CONFLICT (request_hash, factor_id) DO UPDATE
                SET wrong = recovery_totp_attempts.wrong + 1",
        )
        .bind(&stored.request_hash)
        .bind(&body.factor_id)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        return Err(bad("That code is not right, or was already used"));
    }

    let attested_at = now as u64;
    let signature = hex::encode(
        state
            .hub_identity
            .sign(&FactorAttestation::signing_bytes(
                &identity_id,
                &stored.request_hash,
                &body.factor_id,
                FactorKind::Totp,
                &own,
                attested_at,
            ))
            .to_bytes(),
    );
    let proof = FactorProof::Totp {
        attestation: FactorAttestation {
            identity_id: identity_id.clone(),
            request_hash: stored.request_hash.clone(),
            factor_id: body.factor_id,
            kind: FactorKind::Totp,
            hub_pubkey: own,
            attested_at,
            signature,
        },
    };
    prove(&state, &identity_id, &request_id, proof).await
}
