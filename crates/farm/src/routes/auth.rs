/// Farm auth routes: challenge / verify / renew.
///
/// The wire bodies are identical to the hub's existing auth routes — only the
/// host they're sent to changes. That's deliberate: the client migration is
/// "switch the base URL," nothing else.
use std::sync::Arc;

use axum::extract::State;
use axum::http::HeaderMap;
use axum::http::StatusCode;
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use totp_rs::{Algorithm, Secret, TOTP};

use crate::state::FarmState;
use crate::token::{sign_token, verify_token, FarmTokenPayload};
use crate::unix_now;

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct ChallengeRequest {
    pub public_key: String,
}

#[derive(Serialize)]
pub struct ChallengeResponse {
    pub challenge: String,
    /// See the hub's ChallengeResponse: the tagged scheme is accepted here too.
    pub scheme: &'static str,
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub public_key: String,
    pub signature: String,
    /// The challenge being answered. Optional for backward compatibility:
    /// when present the lookup is race-free (keyed by nonce); when absent
    /// the farm falls back to "the newest challenge for this pubkey".
    #[serde(default)]
    pub challenge: Option<String>,
    /// Optional scope override. Clients may request `"lobby"` explicitly; the
    /// farm will honour `"member"` or `"lobby"` (anything else defaults to
    /// `"member"`).
    pub scope: Option<String>,
    /// TOTP code — required when the admin account has TOTP enabled.
    pub totp_code: Option<String>,
    /// Multi-device: the cert the master identity signed for this device's
    /// subkey. Present it and the session speaks for the master identity —
    /// the farm's half of `resolve_canonical_identity`.
    #[serde(default)]
    pub subkey_cert: Option<wavvon_identity::SubkeyCert>,
    /// The control chain the cert was issued under (identity-control.md).
    #[serde(default)]
    pub control_chain: Option<Vec<wavvon_identity::ControlRecord>>,
}

#[derive(Serialize)]
pub struct TokenResponse {
    pub token: String,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// 30 days in seconds.
const SESSION_TTL: i64 = 30 * 24 * 60 * 60;

// ---------------------------------------------------------------------------
// POST /auth/challenge
// ---------------------------------------------------------------------------

pub async fn challenge(
    State(state): State<Arc<FarmState>>,
    Json(req): Json<ChallengeRequest>,
) -> Result<Json<ChallengeResponse>, (StatusCode, String)> {
    let mut nonce = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce);
    let challenge_hex = hex::encode(&nonce);
    let expires_at = unix_now() + 60;

    // Keyed by the nonce so concurrent auth flows for the same pubkey never
    // stomp each other; prune expired rows lazily while we're here.
    let _ = sqlx::query("DELETE FROM pending_challenges_v2 WHERE expires_at < $1")
        .bind(unix_now())
        .execute(&state.db)
        .await;
    sqlx::query(
        "INSERT INTO pending_challenges_v2 (challenge_hex, public_key, expires_at)
         VALUES ($1, $2, $3)",
    )
    .bind(&challenge_hex)
    .bind(&req.public_key)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(ChallengeResponse {
        challenge: challenge_hex,
        scheme: wavvon_identity::BOUND_AUTH_CHALLENGE_SCHEME,
    }))
}

// ---------------------------------------------------------------------------
// POST /auth/verify
// ---------------------------------------------------------------------------

pub async fn verify(
    State(state): State<Arc<FarmState>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<TokenResponse>, (StatusCode, String)> {
    let now = unix_now();

    // Pull and validate the pending challenge. When the client echoes the
    // challenge back (new wire shape) the lookup is race-free; otherwise
    // fall back to the newest challenge issued to this pubkey.
    let row: Option<(String, i64)> = if let Some(ch) = &req.challenge {
        sqlx::query_as(
            "SELECT challenge_hex, expires_at FROM pending_challenges_v2
             WHERE challenge_hex = $1 AND public_key = $2",
        )
        .bind(ch)
        .bind(&req.public_key)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    } else {
        sqlx::query_as(
            "SELECT challenge_hex, expires_at FROM pending_challenges_v2
             WHERE public_key = $1 ORDER BY expires_at DESC LIMIT 1",
        )
        .bind(&req.public_key)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    };

    let (challenge_hex, expires_at) = row.ok_or((
        StatusCode::UNAUTHORIZED,
        "No pending challenge for this key".to_string(),
    ))?;

    if now >= expires_at {
        // Delete expired challenge before returning.
        let _ = sqlx::query("DELETE FROM pending_challenges_v2 WHERE challenge_hex = $1")
            .bind(&challenge_hex)
            .execute(&state.db)
            .await;
        return Err((StatusCode::UNAUTHORIZED, "Challenge expired".to_string()));
    }

    // Verify the Ed25519 signature over the challenge bytes.
    let challenge_bytes = hex::decode(&challenge_hex).map_err(|_| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            "Bad challenge hex in DB".to_string(),
        )
    })?;
    let sig_bytes = hex::decode(&req.signature)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid signature hex".to_string()))?;

    // Bound to this farm's key: an unbound answer is what a hostile hub could
    // collect and relay here.
    wavvon_identity::verify_bound_auth_challenge(
        &req.public_key,
        &state.public_key_hex(),
        &challenge_bytes,
        &sig_bytes,
    )
    .map_err(|_| (StatusCode::UNAUTHORIZED, "Invalid signature".to_string()))?;

    // Delete the used challenge (single-use).
    sqlx::query("DELETE FROM pending_challenges_v2 WHERE challenge_hex = $1")
        .bind(&challenge_hex)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Resolve the canonical identity: a paired device authenticates as its own
    // subkey and presents the cert its master signed, and the session has to
    // speak for the master or the device shows up as a stranger. The hub does
    // this in its own /auth/verify — but a farm-hosted hub's client sends
    // /auth/* here (`/info.farm_url`), so the hub never sees the cert, and a
    // paired device landed on every farm-hosted hub as a brand-new user.
    let master_pubkey: Option<String> = match &req.subkey_cert {
        None => None,
        Some(cert) => {
            if cert.subkey_pubkey != req.public_key {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "subkey_cert is for a different key".to_string(),
                ));
            }
            if cert.not_after.is_some_and(|exp| (now as u64) >= exp) {
                return Err((StatusCode::UNAUTHORIZED, "subkey_cert expired".to_string()));
            }
            let chain = crate::routes::revoke::judge_chain(
                &state.db,
                &cert.identity_id,
                req.control_chain.as_deref(),
            )
            .await?;
            chain.verify_cert(cert).map_err(|_| {
                (
                    StatusCode::UNAUTHORIZED,
                    "subkey_cert is not live under the control chain".to_string(),
                )
            })?;
            if crate::routes::revoke::device_revoked(
                &state.db,
                &cert.identity_id,
                &cert.subkey_pubkey,
            )
            .await
            {
                return Err((StatusCode::UNAUTHORIZED, "Key has been revoked".to_string()));
            }
            Some(cert.identity_id.clone())
        }
    };
    // What the token speaks for, and what every hub of this farm will read as
    // the user's identity.
    let canonical_pubkey = master_pubkey
        .clone()
        .unwrap_or_else(|| req.public_key.clone());

    // TOTP check — only applies when the identity being authenticated is the
    // admin. It has to compare `canonical_pubkey`, not `req.public_key`: a
    // paired device authenticates as its own subkey, which never equals the
    // stored admin key, and comparing the raw request key skipped the second
    // factor in full for exactly the devices the token then promotes to admin.
    {
        let admin_row: Option<(Option<String>, bool)> =
            sqlx::query_as("SELECT totp_secret, totp_enabled FROM farms WHERE id = 1")
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        let admin_pubkey: Option<String> =
            sqlx::query_scalar("SELECT admin_pubkey FROM farms WHERE id = 1")
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
                .flatten();

        if admin_pubkey.as_deref() == Some(canonical_pubkey.as_str()) {
            if let Some((totp_secret, totp_enabled)) = admin_row {
                if totp_enabled {
                    let secret = totp_secret.ok_or_else(|| {
                        (
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "totp_secret_missing".to_string(),
                        )
                    })?;
                    let code = req
                        .totp_code
                        .as_deref()
                        .ok_or_else(|| (StatusCode::UNAUTHORIZED, "totp_required".to_string()))?;
                    let valid = (|| -> Option<bool> {
                        let bytes = Secret::Encoded(secret.clone()).to_bytes().ok()?;
                        let totp = TOTP::new(
                            Algorithm::SHA1,
                            6,
                            1,
                            30,
                            bytes,
                            None,
                            "wavvon-farm".to_string(),
                        )
                        .ok()?;
                        totp.check_current(code).ok()
                    })()
                    .unwrap_or(false);
                    if !valid {
                        return Err((StatusCode::UNAUTHORIZED, "invalid_totp".to_string()));
                    }
                }
            }
        }
    }

    // Upsert the farm_users row — the device's own key, carrying the master it
    // resolved to.
    sqlx::query(
        "INSERT INTO farm_users (public_key, master_pubkey, first_seen_at, last_seen_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT(public_key) DO UPDATE SET
             last_seen_at = EXCLUDED.last_seen_at,
             master_pubkey = COALESCE(EXCLUDED.master_pubkey, farm_users.master_pubkey)",
    )
    .bind(&req.public_key)
    .bind(&master_pubkey)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Mint a fresh session record.
    let jti = {
        let mut bytes = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    let exp = now + SESSION_TTL;
    let scope = normalise_scope(req.scope.as_deref());

    sqlx::query(
        "INSERT INTO farm_sessions (jti, public_key, issued_at, expires_at, scope)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&jti)
    .bind(&req.public_key)
    .bind(now)
    .bind(exp)
    .bind(&scope)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let payload = FarmTokenPayload {
        v: 1,
        iss: state.farm_url.clone(),
        iss_pk: state.public_key_hex(),
        sub: canonical_pubkey,
        master: master_pubkey,
        jti,
        iat: now,
        exp,
        scope,
    };

    let token = sign_token(&state.keypair, &payload);
    Ok(Json(TokenResponse { token }))
}

// ---------------------------------------------------------------------------
// POST /auth/renew
// ---------------------------------------------------------------------------

pub async fn renew(
    State(state): State<Arc<FarmState>>,
    headers: HeaderMap,
) -> Result<Json<TokenResponse>, (StatusCode, String)> {
    // Extract and verify the existing farm token from the Authorization header.
    let token_str = extract_bearer(&headers)?;
    let farm_pubkey = state.public_key_hex();
    let old_payload = verify_token(&farm_pubkey, token_str)
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("Invalid farm token: {e}")))?;
    // Renewing a revoked session would undo the revocation.
    if !crate::routes::revoke::session_is_live(&state.db, &old_payload.jti).await {
        return Err((StatusCode::UNAUTHORIZED, "Session revoked".to_string()));
    }

    // The new session belongs to the device that opened the old one (the
    // row's public_key), not to `sub`, which for a paired device is its
    // master and has no farm_users row of its own.
    let device: String = sqlx::query_scalar("SELECT public_key FROM farm_sessions WHERE jti = $1")
        .bind(&old_payload.jti)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if let Some(master) = old_payload.master.as_deref() {
        if crate::routes::revoke::device_revoked(&state.db, master, &device).await {
            return Err((StatusCode::UNAUTHORIZED, "Key has been revoked".to_string()));
        }
    }

    // Issue a fresh session with a new jti and a new 30-day window.
    let now = unix_now();
    let new_jti = {
        let mut bytes = vec![0u8; 16];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    let new_exp = now + SESSION_TTL;

    sqlx::query(
        "INSERT INTO farm_sessions (jti, public_key, issued_at, expires_at, scope)
         VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&new_jti)
    .bind(&device)
    .bind(now)
    .bind(new_exp)
    .bind(&old_payload.scope)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let new_payload = FarmTokenPayload {
        v: 1,
        iss: state.farm_url.clone(),
        iss_pk: farm_pubkey,
        sub: old_payload.sub,
        master: old_payload.master,
        jti: new_jti,
        iat: now,
        exp: new_exp,
        scope: old_payload.scope,
    };

    let token = sign_token(&state.keypair, &new_payload);
    Ok(Json(TokenResponse { token }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn normalise_scope(s: Option<&str>) -> String {
    match s {
        Some("lobby") => "lobby".to_string(),
        _ => "member".to_string(),
    }
}

fn extract_bearer(headers: &HeaderMap) -> Result<&str, (StatusCode, String)> {
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|s| s.strip_prefix("Bearer "))
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "Missing or invalid Authorization header".to_string(),
        ))
}
