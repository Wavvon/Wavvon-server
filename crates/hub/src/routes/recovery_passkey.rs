//! The passkey guardian (`docs/docs/identity-recovery-guardians.md` §2). A
//! WebAuthn credential belongs to one relying party, so it is registered on
//! every home hub and checked on a page the hub serves (`/recovery/passkey`).
//! The desktop app never speaks WebAuthn: it opens the system browser on that
//! page and reads the result from the hub.
//!
//! Registration trusts the public key the browser reports
//! (`getPublicKey()`), and checks the user holds the private key by asking for
//! one assertion over the same challenge before the credential is stored.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::header::{CONTENT_SECURITY_POLICY, CONTENT_TYPE};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wavvon_identity::{
    verify_webauthn_assertion, FactorKind, PasskeyCredential, WebAuthnAssertion, COSE_EDDSA,
    COSE_ES256, COSE_RS256,
};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::AuthUser;
use crate::identity_recovery::{self as recovery, ApiErr};
use crate::routes::recovery_guardians::{passkeys_here, require_master, PasskeyHere};
use crate::state::AppState;

/// Passkey credentials one identity may register at one hub.
const MAX_CREDENTIALS: i64 = 10;
const REGISTRATION_TTL_SECS: i64 = 600;

const PAGE_HTML: &str = include_str!("recovery_passkey.html");
const PAGE_JS: &str = include_str!("recovery_passkey.js");
const PAGE_CSP: &str = "default-src 'none'; script-src 'self'; connect-src 'self'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'";

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

fn bad(msg: impl Into<String>) -> ApiErr {
    (StatusCode::BAD_REQUEST, msg.into())
}

/// The relying party id: the host of the hub's public address, else of the
/// `Host` header of this request.
async fn rp_id(state: &AppState, headers: &HeaderMap) -> Result<String, ApiErr> {
    let url = state.public_url().await;
    let authority = if url.is_empty() {
        headers
            .get("host")
            .and_then(|h| h.to_str().ok())
            .unwrap_or_default()
            .to_string()
    } else {
        url.split_once("://")
            .map_or(url.as_str(), |(_, rest)| rest)
            .split('/')
            .next()
            .unwrap_or_default()
            .to_string()
    };
    let host = authority
        .rsplit_once(':')
        .map_or(authority.as_str(), |(h, p)| {
            if p.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                authority.as_str()
            }
        });
    if host.is_empty() {
        return Err((
            StatusCode::CONFLICT,
            "This hub knows no public address to bind a passkey to".to_string(),
        ));
    }
    Ok(host.to_string())
}

fn page(body: &'static str, content_type: &'static str) -> Response {
    (
        [
            (CONTENT_TYPE, content_type),
            (CONTENT_SECURITY_POLICY, PAGE_CSP),
        ],
        body,
    )
        .into_response()
}

/// `GET /recovery/passkey`: the page that runs the WebAuthn ceremony, to
/// register a passkey (`?registration=<id>`) or to prove one for a request
/// (`?identity=<id>&request=<id>`).
pub async fn get_page() -> Response {
    page(PAGE_HTML, "text/html; charset=utf-8")
}

/// `GET /recovery/passkey.js`.
pub async fn get_script() -> Response {
    page(PAGE_JS, "text/javascript; charset=utf-8")
}

#[derive(Serialize)]
pub struct RegistrationStart {
    pub registration_id: String,
    /// The page to open in a browser to run the ceremony.
    pub page_url: String,
    pub rp_id: String,
    pub expires_at: i64,
}

/// `POST /identity/{id}/recovery/passkeys/registrations`: the master asks to
/// register a passkey at this hub.
pub async fn post_start(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
) -> Result<Json<RegistrationStart>, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    let rp = rp_id(&state, &headers).await?;
    let held: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM recovery_passkeys WHERE identity_id = $1")
            .bind(&identity_id)
            .fetch_one(&state.db)
            .await
            .map_err(db_err)?;
    if held >= MAX_CREDENTIALS {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many passkeys registered here".to_string(),
        ));
    }
    let now = unix_timestamp();
    sqlx::query("DELETE FROM recovery_passkey_registrations WHERE expires_at < $1")
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    let mut token = [0u8; 16];
    let mut challenge = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token);
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    let token = hex::encode(token);
    let expires_at = now + REGISTRATION_TTL_SECS;
    sqlx::query(
        "INSERT INTO recovery_passkey_registrations
            (token, identity_id, challenge_hex, rp_id, expires_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&token)
    .bind(&identity_id)
    .bind(hex::encode(challenge))
    .bind(&rp)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    let base = state.public_url().await;
    Ok(Json(RegistrationStart {
        page_url: format!("{base}/recovery/passkey?registration={token}"),
        registration_id: token,
        rp_id: rp,
        expires_at,
    }))
}

#[derive(Serialize)]
pub struct RegistrationOptions {
    pub identity_id: String,
    pub rp_id: String,
    pub rp_name: String,
    /// base64url, what `create()` and `get()` take as `challenge`.
    pub challenge: String,
    /// base64url of the identity id's bytes, the credential's user handle.
    pub user_handle: String,
}

struct Registration {
    identity_id: String,
    challenge: Vec<u8>,
    rp_id: String,
}

async fn load_registration(state: &AppState, token: &str) -> Result<Registration, ApiErr> {
    let row: Option<(String, String, String)> = sqlx::query_as(
        "SELECT identity_id, challenge_hex, rp_id FROM recovery_passkey_registrations
          WHERE token = $1 AND expires_at >= $2",
    )
    .bind(token)
    .bind(unix_timestamp())
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let (identity_id, challenge_hex, rp_id) = row.ok_or((
        StatusCode::NOT_FOUND,
        "No such registration, or it expired".to_string(),
    ))?;
    Ok(Registration {
        identity_id,
        challenge: hex::decode(challenge_hex).map_err(|e| db_err(e.to_string()))?,
        rp_id,
    })
}

/// `GET /recovery/passkey/registrations/{token}`: what the page needs to call
/// `navigator.credentials.create()`. The token is the credential: it is only
/// known to the master's device and the page it opened.
pub async fn get_registration(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Json<RegistrationOptions>, ApiErr> {
    let reg = load_registration(&state, &token).await?;
    Ok(Json(RegistrationOptions {
        user_handle: URL_SAFE_NO_PAD.encode(reg.identity_id.as_bytes()),
        identity_id: reg.identity_id,
        rp_name: state.hub_name.clone(),
        rp_id: reg.rp_id,
        challenge: URL_SAFE_NO_PAD.encode(&reg.challenge),
    }))
}

#[derive(Deserialize)]
pub struct RegistrationFinish {
    pub credential_id_hex: String,
    /// SubjectPublicKeyInfo DER, hex (`getPublicKey()`).
    pub public_key_spki_hex: String,
    /// COSE algorithm (`getPublicKeyAlgorithm()`).
    pub alg: i32,
    /// `clientDataJSON` of the `create()` call.
    pub create_client_data_json: String,
    /// An assertion over the same challenge, proving the key is held.
    pub assertion: WebAuthnAssertion,
}

#[derive(Deserialize)]
struct CreateClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

fn origin_is(origin: &str, rp_id: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    (scheme == "https" || (scheme == "http" && host == "localhost"))
        && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

#[derive(Serialize)]
pub struct Registered {
    pub credential: PasskeyCredential,
    /// What goes in the policy's `public_data`.
    pub datum: String,
}

/// `POST /recovery/passkey/registrations/{token}`: the page reports the new
/// credential. One use only.
pub async fn post_registration(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(body): Json<RegistrationFinish>,
) -> Result<Json<Registered>, ApiErr> {
    let reg = load_registration(&state, &token).await?;
    if !matches!(body.alg, COSE_ES256 | COSE_EDDSA | COSE_RS256) {
        return Err(bad("unsupported algorithm"));
    }
    if body.credential_id_hex.is_empty()
        || body.credential_id_hex.len() > 1024
        || hex::decode(&body.credential_id_hex).is_err()
    {
        return Err(bad("bad credential id"));
    }
    let client: CreateClientData = serde_json::from_str(&body.create_client_data_json)
        .map_err(|_| bad("create clientDataJSON is not valid JSON"))?;
    let challenge = URL_SAFE_NO_PAD
        .decode(client.challenge.trim_end_matches('='))
        .map_err(|_| bad("challenge is not base64url"))?;
    if client.kind != "webauthn.create"
        || challenge != reg.challenge
        || !origin_is(&client.origin, &reg.rp_id)
    {
        return Err(bad("The ceremony was not run for this registration"));
    }
    let credential = PasskeyCredential {
        hub_pubkey: state.hub_identity.public_key_hex(),
        rp_id: reg.rp_id.clone(),
        credential_id_hex: body.credential_id_hex,
        alg: body.alg,
        public_key_hex: body.public_key_spki_hex,
    };
    let expected: [u8; 32] = reg
        .challenge
        .as_slice()
        .try_into()
        .map_err(|_| db_err("stored challenge is not 32 bytes"))?;
    verify_webauthn_assertion(&credential, &expected, &body.assertion)
        .map_err(|e| bad(format!("The passkey did not prove itself: {e}")))?;

    sqlx::query("DELETE FROM recovery_passkey_registrations WHERE token = $1")
        .bind(&token)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    sqlx::query(
        "INSERT INTO recovery_passkeys
            (identity_id, credential_id_hex, rp_id, alg, public_key_hex, created_at)
         VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
    )
    .bind(&reg.identity_id)
    .bind(&credential.credential_id_hex)
    .bind(&credential.rp_id)
    .bind(credential.alg)
    .bind(&credential.public_key_hex)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(Registered {
        datum: credential.to_datum(),
        credential,
    }))
}

/// `GET /identity/{id}/recovery/passkeys`: the credentials registered here,
/// for the master's device to read after the browser ceremony.
pub async fn list_passkeys(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<PasskeyHere>>, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    Ok(Json(passkeys_here(&state, &identity_id).await?))
}

#[derive(Serialize)]
pub struct AllowedCredential {
    pub factor_id: String,
    pub credential_id_hex: String,
}

#[derive(Serialize)]
pub struct ProveOptions {
    pub rp_id: String,
    pub hub_pubkey: String,
    /// base64url of the request's WebAuthn challenge.
    pub challenge: String,
    pub allow_credentials: Vec<AllowedCredential>,
}

/// `GET /identity/{id}/recovery/requests/{request_id}/passkey-options`: what
/// the page needs to call `navigator.credentials.get()` for a request: the
/// credentials the policy registers at this hub. The assertion goes to the
/// ordinary proofs route.
pub async fn get_prove_options(
    State(state): State<Arc<AppState>>,
    Path((identity_id, request_id)): Path<(String, String)>,
) -> Result<Json<ProveOptions>, ApiErr> {
    let stored = recovery::load_request(&state.db, &identity_id, &request_id)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No such request".to_string()))?;
    let policy = crate::recovery_way_back::policy_of(&state.db, &stored.request)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No recovery policy".to_string()))?;
    let own = state.hub_identity.public_key_hex();
    let mut allow = Vec::new();
    let mut rp = String::new();
    for f in policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Passkey)
    {
        for datum in &f.public_data {
            if let Ok(c) = PasskeyCredential::from_datum(datum) {
                if c.hub_pubkey == own {
                    rp = c.rp_id.clone();
                    allow.push(AllowedCredential {
                        factor_id: f.factor_id.clone(),
                        credential_id_hex: c.credential_id_hex,
                    });
                }
            }
        }
    }
    if allow.is_empty() {
        return Err((
            StatusCode::NOT_FOUND,
            "No passkey of this identity is registered at this hub".to_string(),
        ));
    }
    Ok(Json(ProveOptions {
        rp_id: rp,
        hub_pubkey: own,
        challenge: URL_SAFE_NO_PAD.encode(Sha256::digest(stored.request.to_signing_bytes())),
        allow_credentials: allow,
    }))
}

// ---- finding an identity by its passkey (the recover screen) ----

#[derive(Serialize)]
pub struct LookupStart {
    pub lookup_id: String,
    /// The page to open in a browser to run the ceremony.
    pub page_url: String,
    pub rp_id: String,
    pub expires_at: i64,
}

/// `POST /recovery/passkey/lookups`: a device that wants to recover an
/// identity asks to find it by a passkey. No session: whoever recovers has
/// none. The page then runs a discoverable-credential ceremony.
pub async fn post_lookup_start(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
) -> Result<Json<LookupStart>, ApiErr> {
    let rp = rp_id(&state, &headers).await?;
    let now = unix_timestamp();
    sqlx::query("DELETE FROM recovery_passkey_lookups WHERE expires_at < $1")
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    let mut token = [0u8; 16];
    let mut challenge = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut token);
    rand::rngs::OsRng.fill_bytes(&mut challenge);
    let token = hex::encode(token);
    let expires_at = now + REGISTRATION_TTL_SECS;
    sqlx::query(
        "INSERT INTO recovery_passkey_lookups (token, challenge_hex, rp_id, expires_at)
         VALUES ($1, $2, $3, $4)",
    )
    .bind(&token)
    .bind(hex::encode(challenge))
    .bind(&rp)
    .bind(expires_at)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    let base = state.public_url().await;
    Ok(Json(LookupStart {
        page_url: format!("{base}/recovery/passkey?lookup={token}"),
        lookup_id: token,
        rp_id: rp,
        expires_at,
    }))
}

#[derive(Serialize)]
pub struct Lookup {
    pub rp_id: String,
    /// base64url, what `get()` takes as `challenge`.
    pub challenge: String,
    pub expires_at: i64,
    /// Null until the page has reported; then the identity ids whose passkey
    /// guardian at this hub is the credential used (usually one, possibly none).
    pub identity_ids: Option<Vec<String>>,
}

struct LookupRow {
    challenge: Vec<u8>,
    rp_id: String,
    expires_at: i64,
    found: Option<Vec<String>>,
}

async fn load_lookup(state: &AppState, token: &str) -> Result<LookupRow, ApiErr> {
    let row: Option<(String, String, i64, Option<String>)> = sqlx::query_as(
        "SELECT challenge_hex, rp_id, expires_at, found_json FROM recovery_passkey_lookups
          WHERE token = $1 AND expires_at >= $2",
    )
    .bind(token)
    .bind(unix_timestamp())
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let (challenge_hex, rp_id, expires_at, found) = row.ok_or((
        StatusCode::NOT_FOUND,
        "No such lookup, or it expired".to_string(),
    ))?;
    Ok(LookupRow {
        challenge: hex::decode(challenge_hex).map_err(|e| db_err(e.to_string()))?,
        rp_id,
        expires_at,
        found: found.and_then(|f| serde_json::from_str(&f).ok()),
    })
}

/// `GET /recovery/passkey/lookups/{token}`: what the page needs for
/// `navigator.credentials.get()`, and, once it has reported, what it found.
/// The token is the credential, known only to the device that started it.
pub async fn get_lookup(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
) -> Result<Json<Lookup>, ApiErr> {
    let l = load_lookup(&state, &token).await?;
    Ok(Json(Lookup {
        rp_id: l.rp_id,
        challenge: URL_SAFE_NO_PAD.encode(&l.challenge),
        expires_at: l.expires_at,
        identity_ids: l.found,
    }))
}

#[derive(Deserialize)]
pub struct LookupFinish {
    pub assertion: WebAuthnAssertion,
}

/// `POST /recovery/passkey/lookups/{token}`: the page reports the assertion.
/// Every identity that registered this credential here is a candidate; one
/// counts only when the assertion verifies under the public key it
/// registered, so a page cannot name an identity without its passkey. A
/// result is kept once: an assertion that names nobody (the browser offered
/// the wrong passkey first) leaves the lookup open for another try.
pub async fn post_lookup(
    State(state): State<Arc<AppState>>,
    Path(token): Path<String>,
    Json(body): Json<LookupFinish>,
) -> Result<Json<Lookup>, ApiErr> {
    let l = load_lookup(&state, &token).await?;
    if l.found.is_some() {
        return Err((StatusCode::CONFLICT, "This lookup already ran".to_string()));
    }
    let expected: [u8; 32] = l
        .challenge
        .as_slice()
        .try_into()
        .map_err(|_| db_err("stored challenge is not 32 bytes"))?;
    let rows: Vec<(String, String, i32, String)> = sqlx::query_as(
        "SELECT identity_id, rp_id, alg, public_key_hex FROM recovery_passkeys
          WHERE credential_id_hex = $1",
    )
    .bind(&body.assertion.credential_id_hex)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let own = state.hub_identity.public_key_hex();
    let mut found = Vec::new();
    for (identity_id, rp_id, alg, public_key_hex) in rows {
        if rp_id != l.rp_id {
            continue;
        }
        let credential = PasskeyCredential {
            hub_pubkey: own.clone(),
            rp_id,
            credential_id_hex: body.assertion.credential_id_hex.clone(),
            alg,
            public_key_hex,
        };
        if verify_webauthn_assertion(&credential, &expected, &body.assertion).is_ok() {
            found.push(identity_id);
        }
    }
    if found.is_empty() {
        return Ok(Json(Lookup {
            rp_id: l.rp_id,
            challenge: URL_SAFE_NO_PAD.encode(&l.challenge),
            expires_at: l.expires_at,
            identity_ids: Some(found),
        }));
    }
    let json = serde_json::to_string(&found).map_err(|e| db_err(e.to_string()))?;
    sqlx::query("UPDATE recovery_passkey_lookups SET found_json = $2 WHERE token = $1")
        .bind(&token)
        .bind(json)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    Ok(Json(Lookup {
        rp_id: l.rp_id,
        challenge: URL_SAFE_NO_PAD.encode(&l.challenge),
        expires_at: l.expires_at,
        identity_ids: Some(found),
    }))
}
