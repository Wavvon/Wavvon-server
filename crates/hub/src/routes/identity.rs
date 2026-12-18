use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use wavvon_identity::{HomeHubList, RevocationEntry, SignedPrefsBlob, SubkeyCert};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::AuthUser;
use crate::state::AppState;

pub(crate) fn bad(msg: impl Into<String>) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.into())
}

pub(crate) fn db_err(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

// --- Designation (HomeHubList) ---

pub async fn get_designation(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
) -> Result<Json<HomeHubList>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT master_pubkey, hubs_json, issued_at, sequence, signature
         FROM home_hub_designations WHERE master_pubkey = $1",
    )
    .bind(&master)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let row = row.ok_or((StatusCode::NOT_FOUND, "No designation".to_string()))?;
    let hubs_json: String = row.get("hubs_json");
    let hubs: Vec<String> =
        serde_json::from_str(&hubs_json).map_err(|e| db_err(format!("hubs_json: {e}")))?;

    Ok(Json(HomeHubList {
        master_pubkey: row.get("master_pubkey"),
        hubs,
        issued_at: row.get::<i64, _>("issued_at") as u64,
        sequence: row.get::<i64, _>("sequence") as u64,
        signature: row.get("signature"),
    }))
}

/// Has this hub met the identity behind `master`?
///
/// The bound on all three unauthenticated personal-axis writes — the home-hub
/// designation, a device revocation, and the encrypted prefs blob. Each is
/// unauthenticated on purpose, because a client publishes them to every hub in
/// its home-hub list while holding a session with at most one; the signature
/// makes them unspoofable and this makes them finite.
///
/// The inverse of `dms::messages::master_of`, which is the only thing that
/// ever reads a designation: it resolves a *member's* roster pubkey to a
/// master and looks the row up by that. So the two must agree about what a
/// link is, and both halves of it are here — stricter in one place, see below:
///
/// - a `users` row carrying that master, which auth writes when a device
///   presents its cert; or
/// - a device cert for that master whose subkey is itself a member here. The
///   join onto `users` is where this is stricter than `master_of`, which can
///   afford the looser form because it is only ever asked about somebody who
///   is already a member.
///
/// That join used to be described here as load-bearing against a stranger
/// seeding the row that vouches for them, on the reasoning that the cert
/// registration is unauthenticated. It never did that job: the attacker names
/// *somebody else's* member key as their subkey, and the join is satisfied by
/// the victim's own `users` row. `post_device` now requires a session as the
/// subkey, which is what actually closes it (Wavvon-server#75).
///
/// The first write a fresh web client makes lands through the second branch:
/// it authenticates without a cert (it has none yet), registers one, and
/// publishes the designation before any auth has carried that cert, so
/// `users.master_pubkey` is still NULL at that moment.
pub(crate) async fn master_is_known_here(
    db: &sqlx::PgPool,
    master: &str,
) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM users WHERE master_pubkey = $1
            UNION ALL
            SELECT 1 FROM subkey_certs c
              JOIN users u ON u.public_key = c.subkey_pubkey
             WHERE c.master_pubkey = $1
         )",
    )
    .bind(master)
    .fetch_one(db)
    .await
    .map_err(db_err)
}

/// Store a master-signed `HomeHubList`.
///
/// Deliberately **unauthenticated**, which is why the gate below exists
/// instead. The desktop client publishes one designation to *every* hub in the
/// list it just signed (`home_hub.rs::publish_designation`), and it holds a
/// session with at most the hub it is currently on — requiring `AuthUser` here
/// would silently reduce "my home hubs" to "the hub I happen to be signed in
/// to". The signature already makes this unspoofable: you can only write your
/// own designation, one row per master, and only forward.
///
/// What it did not bound was *volume*. One keypair is free to mint, so any hub
/// on the internet would store a designation for a master it had never seen,
/// belonging to a person who is not a member, and nothing prunes it. That row
/// can never be read — the lookup starts from a member — so it was dead weight
/// at best (Wavvon-server#59).
pub async fn put_designation(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
    Json(body): Json<HomeHubList>,
) -> Result<StatusCode, (StatusCode, String)> {
    if body.master_pubkey != master {
        return Err(bad("master_pubkey mismatch between URL and body"));
    }
    body.verify()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;

    if !master_is_known_here(&state.db, &master).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that master key".to_string(),
        ));
    }

    let current: Option<i64> =
        sqlx::query_scalar("SELECT sequence FROM home_hub_designations WHERE master_pubkey = $1")
            .bind(&master)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;

    if let Some(seq) = current {
        if (body.sequence as i64) <= seq {
            return Err((
                StatusCode::CONFLICT,
                format!("sequence must exceed current ({seq})"),
            ));
        }
    }

    let hubs_json =
        serde_json::to_string(&body.hubs).map_err(|e| db_err(format!("serialize hubs: {e}")))?;

    sqlx::query(
        "INSERT INTO home_hub_designations
            (master_pubkey, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT(master_pubkey) DO UPDATE SET
            hubs_json = excluded.hubs_json,
            issued_at = excluded.issued_at,
            sequence  = excluded.sequence,
            signature = excluded.signature,
            updated_at = excluded.updated_at",
    )
    .bind(&master)
    .bind(&hubs_json)
    .bind(body.issued_at as i64)
    .bind(body.sequence as i64)
    .bind(&body.signature)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    Ok(StatusCode::OK)
}

// --- Device registry (subkey certs) ---

pub async fn list_devices(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
) -> Result<Json<Vec<SubkeyCert>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT master_pubkey, subkey_pubkey, device_label, issued_at,
                not_after, fallback_hubs_json, signature
         FROM subkey_certs WHERE master_pubkey = $1
         ORDER BY issued_at",
    )
    .bind(&master)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let mut out = Vec::with_capacity(rows.len());
    for row in rows {
        let fallback_json: String = row.get("fallback_hubs_json");
        let fallback_hubs: Vec<String> = serde_json::from_str(&fallback_json)
            .map_err(|e| db_err(format!("fallback_hubs_json: {e}")))?;
        let not_after: Option<i64> = row.get("not_after");
        out.push(SubkeyCert {
            master_pubkey: row.get("master_pubkey"),
            subkey_pubkey: row.get("subkey_pubkey"),
            device_label: row.get("device_label"),
            issued_at: row.get::<i64, _>("issued_at") as u64,
            not_after: not_after.map(|t| t as u64),
            fallback_hubs,
            signature: row.get("signature"),
        });
    }
    Ok(Json(out))
}

/// Register a device cert, **as the device it names**.
///
/// `SubkeyCert::verify` checks exactly one signature — the master's, over
/// bytes in which `subkey_pubkey` is an opaque string. So the cert alone says
/// "some master claims this subkey", and a master keypair is free to mint. It
/// proves nothing about who is holding the subkey, or whether the subkey is a
/// key at all.
///
/// That is why the session has to be the subkey's. Without it, a stranger
/// could name an existing member's roster pubkey as their device and the hub
/// would record the link — and `dms::messages::master_of` reads exactly that
/// link, falling back to this table whenever `users.master_pubkey` is NULL,
/// which is the normal state for anyone who authenticated without a cert. The
/// attacker would therefore choose which home hub another member's direct
/// messages were delivered to: ciphertext and correspondence metadata for a
/// recipient with a published DH key, cleartext for one without.
///
/// Requiring the session costs the real clients nothing, because both places
/// that POST here already hold one as that very key: `ensureSelfDeviceCert`
/// runs immediately after a hub auth, and renaming a device in Settings
/// re-issues its cert from the device being renamed. A *paired* device never
/// POSTs at all — its cert arrives at auth, which calls `upsert_subkey_cert`
/// directly and has already proved possession by then.
pub async fn post_device(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(master): Path<String>,
    Json(cert): Json<SubkeyCert>,
) -> Result<StatusCode, (StatusCode, String)> {
    if cert.master_pubkey != master {
        return Err(bad("master_pubkey mismatch between URL and body"));
    }
    if cert.subkey_pubkey != user.public_key {
        return Err((
            StatusCode::FORBIDDEN,
            "Can only register a device cert for your own key".to_string(),
        ));
    }
    cert.verify()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;

    // A device belongs to one identity. The session above already stops a
    // stranger claiming somebody else's key, but a key that was claimed before
    // this gate existed would still be sitting in the table, and the holder
    // re-registering under their real master must not end up with the subkey
    // named by two masters at once — `master_of` picks a row, not an identity.
    let other_master: Option<String> = sqlx::query_scalar(
        "SELECT master_pubkey FROM subkey_certs
          WHERE subkey_pubkey = $1 AND master_pubkey <> $2",
    )
    .bind(&cert.subkey_pubkey)
    .bind(&cert.master_pubkey)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    if other_master.is_some() {
        return Err((
            StatusCode::CONFLICT,
            "That key is already registered as a device of another identity".to_string(),
        ));
    }

    upsert_subkey_cert(&state.db, &cert)
        .await
        .map_err(|e| db_err(e.to_string()))?;

    Ok(StatusCode::OK)
}

/// Record a device cert in the registry, replacing whatever was there for the
/// same (master, subkey) — renaming a device re-issues its cert rather than
/// editing the row.
///
/// The caller must have verified the signature: this writes what it is handed.
/// Auth calls it too, so a device that presents a cert shows up in its owner's
/// device list without a second round trip. Nothing else made that true — auth
/// recorded only the master on the user row, so a device that never POSTed
/// here was linked and still invisible on the Devices screen.
pub async fn upsert_subkey_cert(db: &sqlx::PgPool, cert: &SubkeyCert) -> Result<(), sqlx::Error> {
    let fallback_json = serde_json::to_string(&cert.fallback_hubs).unwrap_or_else(|_| "[]".into());
    let home_hub_url = cert.fallback_hubs.first().cloned().unwrap_or_default();

    sqlx::query(
        "INSERT INTO subkey_certs
            (master_pubkey, subkey_pubkey, device_label, issued_at,
             not_after, fallback_hubs_json, home_hub_url, signature, registered_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT(master_pubkey, subkey_pubkey) DO UPDATE SET
            device_label = excluded.device_label,
            issued_at = excluded.issued_at,
            not_after = excluded.not_after,
            fallback_hubs_json = excluded.fallback_hubs_json,
            home_hub_url = excluded.home_hub_url,
            signature = excluded.signature",
    )
    .bind(&cert.master_pubkey)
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
    Path(master): Path<String>,
    Query(params): Query<RevocationsQuery>,
) -> Result<Json<Vec<RevocationEntry>>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT master_pubkey, subkey_pubkey, revoked_at, signature
         FROM subkey_revocations WHERE master_pubkey = $1 AND revoked_at >= $2
         ORDER BY revoked_at",
    )
    .bind(&master)
    .bind(params.since.unwrap_or(0))
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let out = rows
        .into_iter()
        .map(|row| RevocationEntry {
            master_pubkey: row.get("master_pubkey"),
            subkey_pubkey: row.get("subkey_pubkey"),
            revoked_at: row.get::<i64, _>("revoked_at") as u64,
            signature: row.get("signature"),
        })
        .collect();
    Ok(Json(out))
}

/// Record that a master has revoked one of its devices.
///
/// Unauthenticated for the same reason `put_designation` is: a client
/// publishes a revocation to *every* hub in its home-hub list and holds a
/// session with at most one of them, so requiring `AuthUser` would quietly
/// reduce "revoked everywhere" to "revoked where I am signed in" — which is
/// the opposite of what revoking a device is for.
///
/// Bounded the same way instead. The signature already makes this unspoofable;
/// what it did not bound is volume, and one keypair is free to mint
/// (Wavvon-server#64).
pub async fn post_revocation(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
    Json(entry): Json<RevocationEntry>,
) -> Result<StatusCode, (StatusCode, String)> {
    if entry.master_pubkey != master {
        return Err(bad("master_pubkey mismatch between URL and body"));
    }
    entry
        .verify()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;

    if !master_is_known_here(&state.db, &master).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that master key".to_string(),
        ));
    }

    sqlx::query(
        "INSERT INTO subkey_revocations
            (master_pubkey, subkey_pubkey, revoked_at, signature, registered_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT(master_pubkey, subkey_pubkey) DO NOTHING",
    )
    .bind(&entry.master_pubkey)
    .bind(&entry.subkey_pubkey)
    .bind(entry.revoked_at as i64)
    .bind(&entry.signature)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    state
        .close_sessions_of_revoked(&entry.master_pubkey, &entry.subkey_pubkey)
        .await;
    state.forward_revocation_to_farm(&entry);

    Ok(StatusCode::OK)
}

// --- Prefs blob ---

pub async fn get_prefs(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
) -> Result<Json<SignedPrefsBlob>, (StatusCode, String)> {
    let row = sqlx::query(
        "SELECT master_pubkey, blob_version, ciphertext_hex, signature
         FROM prefs_blobs WHERE master_pubkey = $1",
    )
    .bind(&master)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let row = row.ok_or((StatusCode::NOT_FOUND, "No prefs blob".to_string()))?;
    Ok(Json(SignedPrefsBlob {
        master_pubkey: row.get("master_pubkey"),
        blob_version: row.get::<i64, _>("blob_version") as u64,
        ciphertext_hex: row.get("ciphertext_hex"),
        signature: row.get("signature"),
    }))
}

/// Store the master's encrypted prefs blob. The hub holds ciphertext only.
///
/// Unauthenticated for the same reason as the designation and the revocation —
/// personal-axis state is published to every home hub, not just the one with a
/// live session.
///
/// The one that most needed bounding, because it stores an opaque blob rather
/// than a few columns: the bytes a free keypair could park here were whatever
/// the sender felt like sending (Wavvon-server#64).
pub async fn put_prefs(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
    Json(blob): Json<SignedPrefsBlob>,
) -> Result<StatusCode, (StatusCode, String)> {
    if blob.master_pubkey != master {
        return Err(bad("master_pubkey mismatch between URL and body"));
    }
    blob.verify()
        .map_err(|e| bad(format!("Bad signature: {e}")))?;

    if !master_is_known_here(&state.db, &master).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that master key".to_string(),
        ));
    }

    let current: Option<i64> =
        sqlx::query_scalar("SELECT blob_version FROM prefs_blobs WHERE master_pubkey = $1")
            .bind(&master)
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

    sqlx::query(
        "INSERT INTO prefs_blobs
            (master_pubkey, blob_version, ciphertext_hex, signature, updated_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT(master_pubkey) DO UPDATE SET
            blob_version = excluded.blob_version,
            ciphertext_hex = excluded.ciphertext_hex,
            signature = excluded.signature,
            updated_at = excluded.updated_at",
    )
    .bind(&blob.master_pubkey)
    .bind(blob.blob_version as i64)
    .bind(&blob.ciphertext_hex)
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
