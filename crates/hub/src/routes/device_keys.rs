//! Device DM keys (docs/docs/multi-device-dms.md §3, multi-device-dms-plan.md
//! §2): each install publishes its own X25519 key, signed through the
//! `SubkeyCert` chain, to every hub in its home-hub list.
//!
//! The writes are unauthenticated for the reason `put_designation` is: a client
//! publishes to *every* home hub and holds a session with at most one, so the
//! signature chain is the proof and `identity_is_known_here` bounds the volume.
//! The hub is trusted only to be available: a client verifies every record
//! chain itself, and a hub cannot add a device because it holds no master
//! signature. It can hide one, which is why a client reads every home hub it
//! can reach and takes the union of the retirements.

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use wavvon_identity::{
    preferred_chain, ControlChain, ControlRecord, DeviceIdlePolicy, DeviceKeyRecord,
    DeviceKeyRetirement,
};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::routes::identity::{bad, db_err, identity_is_known_here};
use crate::state::{AppState, DmEvent};

/// How long a record set fetched from a remote master's home hubs is reused.
pub const REMOTE_CACHE_TTL: Duration = Duration::from_secs(600);

/// Longest idle threshold a policy may carry (100 years): the bound only keeps
/// `days * 86400` far from overflow, "never" is 0.
const MAX_IDLE_DAYS: u32 = 36_500;

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DeviceEntry {
    pub record: DeviceKeyRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_policy: Option<DeviceIdlePolicy>,
    /// Only in the answer to the owner's own session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_seen_at: Option<u64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DetachedEntry {
    pub record: DeviceKeyRecord,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_policy: Option<DeviceIdlePolicy>,
    pub detached_at: u64,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct DeviceKeysResponse {
    /// Live records: not retired, not detached, signer not revoked and still
    /// admitted by the control chain.
    pub devices: Vec<DeviceEntry>,
    pub retirements: Vec<DeviceKeyRetirement>,
    pub detached: Vec<DetachedEntry>,
    /// The control chain every record above verifies under, as this hub holds
    /// it. A reader that reaches several home hubs takes the longest.
    #[serde(default)]
    pub control: Vec<ControlRecord>,
}

#[derive(Deserialize)]
pub struct PublishDeviceKeyRequest {
    pub record: DeviceKeyRecord,
    /// Published beside the record when the device is linked, carrying the
    /// default; the hub stores it when its sequence is the highest seen.
    #[serde(default)]
    pub idle_policy: Option<DeviceIdlePolicy>,
}

#[derive(Deserialize, Default)]
pub struct ListQuery {
    /// Where to find a master this hub is not a home hub of: a hub this one
    /// already knows (a conversation member's hub, or a peer). The hub asks it
    /// for the master's designation and then every designated home hub.
    pub hub: Option<String>,
}

fn conflict(msg: &str) -> (StatusCode, String) {
    (StatusCode::CONFLICT, msg.to_string())
}

/// Checks and stores one record (and its idle policy, when it comes with one).
/// Returns whether the set of live devices changed. Shared by the PUT route and
/// the replication worker so both apply exactly the same rules.
pub async fn accept_record(
    state: &AppState,
    record: &DeviceKeyRecord,
    policy: Option<&DeviceIdlePolicy>,
) -> Result<bool, (StatusCode, String)> {
    let master = &record.identity_id;
    let chain = crate::identity_chain::require_chain(&state.db, master).await?;
    record
        .verify(&chain)
        .map_err(|e| bad(format!("Bad device key record: {e}")))?;
    let now = unix_timestamp();
    if record
        .signer_cert
        .not_after
        .is_some_and(|exp| now as u64 >= exp)
    {
        return Err(bad("The signer's cert has expired"));
    }

    let revoked: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subkey_revocations
          WHERE identity_id = $1 AND subkey_pubkey = $2)",
    )
    .bind(master)
    .bind(&record.signer_pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if revoked {
        return Err((
            StatusCode::FORBIDDEN,
            "The signing device has been revoked".to_string(),
        ));
    }

    if !identity_is_known_here(&state.db, master).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that master key".to_string(),
        ));
    }

    let retired: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_retirements
          WHERE identity_id = $1 AND device_id = $2)",
    )
    .bind(master)
    .bind(&record.device_id)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if retired {
        return Err(conflict("device_retired"));
    }

    let record_json =
        serde_json::to_string(record).map_err(|e| db_err(format!("serialize record: {e}")))?;
    let existing = sqlx::query(
        "SELECT dh_pubkey_hex, signer_pubkey, issued_at, detached_at
           FROM device_keys WHERE identity_id = $1 AND device_id = $2",
    )
    .bind(master)
    .bind(&record.device_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let changed = match existing {
        None => {
            sqlx::query(
                "INSERT INTO device_keys
                    (identity_id, device_id, signer_pubkey, dh_pubkey_hex, record_json,
                     issued_at, published_at, last_seen_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $7)
                 ON CONFLICT (identity_id, device_id) DO NOTHING",
            )
            .bind(master)
            .bind(&record.device_id)
            .bind(&record.signer_pubkey)
            .bind(&record.dh_pubkey_hex)
            .bind(&record_json)
            .bind(record.issued_at as i64)
            .bind(now)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
            true
        }
        Some(row) => {
            // A key never changes: a new key is a new device_id.
            let dh: String = row.get("dh_pubkey_hex");
            if dh != record.dh_pubkey_hex {
                return Err(conflict("device_key_changed"));
            }
            let signer: String = row.get("signer_pubkey");
            if signer != record.signer_pubkey {
                return Err(conflict("device_signer_changed"));
            }
            if row.get::<Option<i64>, _>("detached_at").is_some() {
                return Err(conflict("device_detached"));
            }
            // Same device, same key: a renamed device re-signs its record.
            sqlx::query(
                "UPDATE device_keys SET record_json = $3, issued_at = $4
                  WHERE identity_id = $1 AND device_id = $2 AND issued_at < $4",
            )
            .bind(master)
            .bind(&record.device_id)
            .bind(&record_json)
            .bind(record.issued_at as i64)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
            false
        }
    };

    if let Some(policy) = policy {
        // Beside a record an equal or older sequence is not an error: the
        // client re-sends the pair on every connect.
        match accept_policy(state, policy).await {
            Ok(_) | Err((StatusCode::CONFLICT, _)) => {}
            Err(e) => return Err(e),
        }
    }

    if changed {
        announce_devices_changed(state, master).await;
    }
    Ok(changed)
}

/// The check a voice join makes of the record it carries
/// (multi-device-dms-plan.md section 3): the signatures chain to the master, the
/// session is that master (or the very device that signed the record), and
/// nothing this hub knows says the device is gone. Unlike publishing, it does
/// not need the master to be a member here: an alliance visitor's record is
/// checked the same way, which is why it travels inline.
pub async fn verify_voice_record(
    state: &AppState,
    record: &DeviceKeyRecord,
    session_pubkey: &str,
    presented: Option<&[ControlRecord]>,
) -> Result<(), String> {
    let master = &record.identity_id;
    let stored = crate::identity_chain::load_chain(&state.db, master)
        .await
        .map_err(|(_, m)| m)?;
    let submitted = match presented {
        Some(r) if !r.is_empty() => Some(
            wavvon_identity::verify_control_chain(master, r)
                .map_err(|e| format!("Bad control chain: {e}"))?,
        ),
        _ => None,
    };
    let chain = stored
        .into_iter()
        .chain(submitted)
        .reduce(preferred_chain)
        .ok_or_else(|| "This hub holds no control chain for that identity".to_string())?;
    record
        .verify(&chain)
        .map_err(|e| format!("Bad device key record: {e}"))?;
    let now = unix_timestamp();
    if record
        .signer_cert
        .not_after
        .is_some_and(|exp| now as u64 >= exp)
    {
        return Err("The signer's cert has expired".to_string());
    }
    let is_session = session_pubkey == master
        || session_pubkey == record.signer_pubkey
        || super::dms::master_of(state, session_pubkey)
            .await
            .as_deref()
            == Some(master.as_str());
    if !is_session {
        return Err("The device record does not belong to this session".to_string());
    }
    let gone: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subkey_revocations
                         WHERE identity_id = $1 AND subkey_pubkey = $2)
             OR EXISTS (SELECT 1 FROM device_retirements
                         WHERE identity_id = $1 AND device_id = $3)
             OR EXISTS (SELECT 1 FROM device_keys
                         WHERE identity_id = $1 AND device_id = $3
                           AND (detached_at IS NOT NULL OR dh_pubkey_hex <> $4))",
    )
    .bind(master)
    .bind(&record.signer_pubkey)
    .bind(&record.device_id)
    .bind(&record.dh_pubkey_hex)
    .fetch_one(&state.db)
    .await
    .map_err(|e| format!("DB error: {e}"))?;
    if gone {
        return Err("This device was revoked, retired or detached".to_string());
    }
    Ok(())
}

/// Forgets stored idle policies the head no longer keeps alive (signed in an
/// older era and not carried by the transfer; a recovery carries none). The
/// device falls back to "no limit" until the new controller signs a fresh
/// policy, and that policy is not held back by the dead one's sequence.
pub async fn purge_dead_policies(db: &sqlx::PgPool, identity_id: &str) -> Result<(), String> {
    let chain = match crate::identity_chain::load_chain(db, identity_id)
        .await
        .map_err(|(_, m)| m)?
    {
        Some(c) => c,
        None => return Ok(()),
    };
    let rows = sqlx::query(
        "SELECT device_id, idle_policy_json FROM device_keys
          WHERE identity_id = $1 AND idle_policy_json IS NOT NULL",
    )
    .bind(identity_id)
    .fetch_all(db)
    .await
    .map_err(|e| e.to_string())?;
    for row in rows {
        let json: String = row.get("idle_policy_json");
        let alive = serde_json::from_str::<DeviceIdlePolicy>(&json)
            .ok()
            .is_some_and(|p| p.verify(&chain).is_ok());
        if !alive {
            sqlx::query(
                "UPDATE device_keys
                    SET max_idle_days = 0, idle_sequence = 0, idle_policy_json = NULL
                  WHERE identity_id = $1 AND device_id = $2",
            )
            .bind(identity_id)
            .bind(row.get::<String, _>("device_id"))
            .execute(db)
            .await
            .map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

/// Stores an idle policy when its sequence beats the stored one. Only the
/// controller sets one (identity-control.md: only the master sets idle limits).
pub async fn accept_policy(
    state: &AppState,
    policy: &DeviceIdlePolicy,
) -> Result<bool, (StatusCode, String)> {
    if policy.max_idle_days > MAX_IDLE_DAYS {
        return Err(bad("max_idle_days is out of range"));
    }
    let chain = crate::identity_chain::require_chain(&state.db, &policy.identity_id).await?;
    policy
        .verify(&chain)
        .map_err(|e| bad(format!("Bad idle policy: {e}")))?;
    purge_dead_policies(&state.db, &policy.identity_id)
        .await
        .map_err(db_err)?;

    let json =
        serde_json::to_string(policy).map_err(|e| db_err(format!("serialize policy: {e}")))?;
    let updated = sqlx::query(
        "UPDATE device_keys
            SET max_idle_days = $3, idle_sequence = $4, idle_policy_json = $5
          WHERE identity_id = $1 AND device_id = $2 AND idle_sequence < $4",
    )
    .bind(&policy.identity_id)
    .bind(&policy.device_id)
    .bind(policy.max_idle_days as i32)
    .bind(policy.sequence as i64)
    .bind(&json)
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected();
    if updated == 0 {
        return Err(conflict("sequence must exceed the stored one"));
    }
    Ok(true)
}

async fn load_record(
    state: &AppState,
    master: &str,
    device_id: &str,
) -> Result<Option<DeviceKeyRecord>, (StatusCode, String)> {
    let json: Option<String> = sqlx::query_scalar(
        "SELECT record_json FROM device_keys WHERE identity_id = $1 AND device_id = $2",
    )
    .bind(master)
    .bind(device_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    json.map(|j| serde_json::from_str(&j).map_err(|e| db_err(format!("record_json: {e}"))))
        .transpose()
}

/// Stores a retirement. A master-signed one is kept even for a device this hub
/// has not met yet, so a record that replicates in later is refused instead of
/// resurrecting it.
pub async fn accept_retirement(
    state: &AppState,
    ret: &DeviceKeyRetirement,
) -> Result<bool, (StatusCode, String)> {
    let record = load_record(state, &ret.identity_id, &ret.device_id).await?;
    let chain = crate::identity_chain::require_chain(&state.db, &ret.identity_id).await?;
    ret.verify(&chain, record.as_ref())
        .map_err(|e| bad(format!("Bad retirement: {e}")))?;
    if !identity_is_known_here(&state.db, &ret.identity_id).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub has no member linked to that master key".to_string(),
        ));
    }
    let json =
        serde_json::to_string(ret).map_err(|e| db_err(format!("serialize retirement: {e}")))?;
    let inserted = sqlx::query(
        "INSERT INTO device_retirements
            (identity_id, device_id, retired_at, retirement_json, registered_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (identity_id, device_id) DO NOTHING",
    )
    .bind(&ret.identity_id)
    .bind(&ret.device_id)
    .bind(ret.retired_at as i64)
    .bind(&json)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected()
        > 0;
    if inserted {
        announce_devices_changed(state, &ret.identity_id).await;
    }
    Ok(inserted)
}

/// Tells local sessions that share a conversation with `master` (and the
/// master's own devices) that its device set changed, so senders re-fetch
/// instead of waiting out the 10 minute cache.
pub async fn announce_devices_changed(state: &AppState, master: &str) {
    let audience: Result<Vec<String>, _> = sqlx::query_scalar(
        "WITH owners AS (
            SELECT public_key FROM users WHERE identity_id = $1 OR public_key = $1
            UNION
            SELECT subkey_pubkey FROM subkey_certs WHERE identity_id = $1
         )
         SELECT public_key FROM owners
         UNION
         SELECT peer.public_key
           FROM conversation_members me
           JOIN conversation_members peer
             ON peer.conversation_id = me.conversation_id
          WHERE me.public_key IN (SELECT public_key FROM owners)",
    )
    .bind(master)
    .fetch_all(&state.db)
    .await;
    match audience {
        Ok(audience) => {
            let _ = state.dm_tx.send(DmEvent::DevicesChanged {
                master: master.to_string(),
                audience,
            });
        }
        Err(e) => tracing::warn!("dm_devices_changed audience lookup failed: {e}"),
    }
}

pub async fn put_device_key(
    State(state): State<Arc<AppState>>,
    Path(master): Path<String>,
    Json(body): Json<PublishDeviceKeyRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    if body.record.identity_id != master {
        return Err(bad("identity_id mismatch between URL and body"));
    }
    accept_record(&state, &body.record, body.idle_policy.as_ref()).await?;
    Ok(StatusCode::OK)
}

pub async fn post_retire(
    State(state): State<Arc<AppState>>,
    Path((master, device_id)): Path<(String, String)>,
    Json(ret): Json<DeviceKeyRetirement>,
) -> Result<StatusCode, (StatusCode, String)> {
    if ret.identity_id != master || ret.device_id != device_id {
        return Err(bad(
            "identity_id or device_id mismatch between URL and body",
        ));
    }
    accept_retirement(&state, &ret).await?;
    Ok(StatusCode::OK)
}

pub async fn put_idle_policy(
    State(state): State<Arc<AppState>>,
    Path((master, device_id)): Path<(String, String)>,
    Json(policy): Json<DeviceIdlePolicy>,
) -> Result<StatusCode, (StatusCode, String)> {
    if policy.identity_id != master || policy.device_id != device_id {
        return Err(bad(
            "identity_id or device_id mismatch between URL and body",
        ));
    }
    if load_record(&state, &master, &device_id).await?.is_none() {
        return Err((StatusCode::NOT_FOUND, "Unknown device".to_string()));
    }
    accept_policy(&state, &policy).await?;
    Ok(StatusCode::OK)
}

/// A device reports that it is in use. The session must be the one the
/// record's signer opened: installs restored from one phrase share subkey 0,
/// which is why the `device_id` is in the path and not inferred.
pub async fn post_seen(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((master, device_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    let session_key: Option<String> =
        sqlx::query_scalar("SELECT device_pubkey FROM sessions WHERE token = $1")
            .bind(token)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .flatten();
    let session_key = session_key.unwrap_or_else(|| user.public_key.clone());

    let row = sqlx::query(
        "SELECT signer_pubkey, detached_at FROM device_keys
          WHERE identity_id = $1 AND device_id = $2",
    )
    .bind(&master)
    .bind(&device_id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or((StatusCode::NOT_FOUND, "Unknown device".to_string()))?;
    if row.get::<String, _>("signer_pubkey") != session_key {
        return Err((
            StatusCode::FORBIDDEN,
            "The session is not the device's signing key".to_string(),
        ));
    }
    if row.get::<Option<i64>, _>("detached_at").is_some() {
        return Err(conflict("device_detached"));
    }
    sqlx::query(
        "UPDATE device_keys SET last_seen_at = GREATEST(last_seen_at, $3)
          WHERE identity_id = $1 AND device_id = $2",
    )
    .bind(&master)
    .bind(&device_id)
    .bind(unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(StatusCode::OK)
}

/// Whether the bearer token on the request is a session of `master` itself:
/// the identity, or any device that identity linked.
async fn is_owner_session(state: &AppState, headers: &HeaderMap, master: &str) -> bool {
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (
            SELECT 1 FROM sessions s
              JOIN users u ON u.public_key = s.public_key
             WHERE s.token = $1 AND (s.expires_at IS NULL OR s.expires_at > $3)
               AND (u.identity_id = $2 OR u.public_key = $2
                    OR u.public_key IN
                       (SELECT subkey_pubkey FROM subkey_certs WHERE identity_id = $2)))",
    )
    .bind(token)
    .bind(master)
    .bind(unix_timestamp())
    .fetch_one(&state.db)
    .await
    .unwrap_or(false)
}

pub async fn local_list(
    state: &AppState,
    master: &str,
    with_last_seen: bool,
) -> Result<DeviceKeysResponse, (StatusCode, String)> {
    purge_dead_policies(&state.db, master)
        .await
        .map_err(db_err)?;
    let rows = sqlx::query(
        "SELECT d.record_json, d.idle_policy_json, d.last_seen_at, d.detached_at,
                (r.device_id IS NOT NULL) AS retired,
                EXISTS (SELECT 1 FROM subkey_revocations v
                         WHERE v.identity_id = d.identity_id
                           AND v.subkey_pubkey = d.signer_pubkey) AS revoked
           FROM device_keys d
           LEFT JOIN device_retirements r
             ON r.identity_id = d.identity_id AND r.device_id = d.device_id
          WHERE d.identity_id = $1
          ORDER BY d.issued_at, d.device_id",
    )
    .bind(master)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let control = crate::identity_chain::load_records(&state.db, master).await?;
    let chain = wavvon_identity::verify_control_chain(master, &control).ok();
    let now = unix_timestamp() as u64;
    let mut out = DeviceKeysResponse {
        control,
        ..Default::default()
    };
    for row in rows {
        if row.get::<bool, _>("retired") || row.get::<bool, _>("revoked") {
            continue;
        }
        let record: DeviceKeyRecord = serde_json::from_str(&row.get::<String, _>("record_json"))
            .map_err(|e| db_err(format!("record_json: {e}")))?;
        // A recovery cuts off devices without revoking them one by one, and a
        // cert can run out after it was stored. Every client leaves both out,
        // so counting one here would refuse each of its sends (#756).
        let cert = &record.signer_cert;
        if chain.as_ref().is_some_and(|c| c.verify_cert(cert).is_err())
            || cert.not_after.is_some_and(|exp| now >= exp)
        {
            continue;
        }
        let idle_policy: Option<DeviceIdlePolicy> = row
            .get::<Option<String>, _>("idle_policy_json")
            .and_then(|j| serde_json::from_str(&j).ok());
        match row.get::<Option<i64>, _>("detached_at") {
            Some(at) => out.detached.push(DetachedEntry {
                record,
                idle_policy,
                detached_at: at as u64,
            }),
            None => out.devices.push(DeviceEntry {
                record,
                idle_policy,
                last_seen_at: with_last_seen.then(|| row.get::<i64, _>("last_seen_at") as u64),
            }),
        }
    }

    let rets = sqlx::query_scalar::<_, String>(
        "SELECT retirement_json FROM device_retirements WHERE identity_id = $1
          ORDER BY retired_at",
    )
    .bind(master)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    for json in rets {
        out.retirements.push(
            serde_json::from_str(&json).map_err(|e| db_err(format!("retirement_json: {e}")))?,
        );
    }
    Ok(out)
}

pub async fn get_device_keys(
    State(state): State<Arc<AppState>>,
    headers: HeaderMap,
    Path(key): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<DeviceKeysResponse>, (StatusCode, String)> {
    // A conversation names a peer by its roster pubkey, which for an account
    // made from a phrase is never its master: the client asks with that key
    // and the hub answers for the master behind it (multi-device-dms.md §3).
    let master = if identity_is_known_here(&state.db, &key).await? {
        Some(key.clone())
    } else {
        crate::routes::dms::master_of(&state, &key).await
    };
    let forwarded = headers.contains_key(FORWARDED_LOOKUP);
    // Every hub a person is on is told their home hub list: one that is not in
    // it asks those that are, and answers from what it holds when none does.
    if let (Some(master), false) = (&master, forwarded) {
        if let Some(hubs) = home_hubs_elsewhere(&state, master).await? {
            let own = local_list(&state, master, false).await?;
            if !is_owner_session(&state, &headers, master).await {
                let vouched = has_session(&state, &headers).await;
                // All at once: one that is down must not hold up the others.
                let asked = hubs
                    .iter()
                    .map(|hub| Box::pin(remote_list(&state, master, hub, vouched)));
                return match futures_util::future::select_ok(asked).await {
                    Ok((list, _)) => Ok(Json(list)),
                    Err(_) if !own.devices.is_empty() => Ok(Json(own)),
                    Err(e) => last_known(&state, master).await.map(Json).ok_or(e),
                };
            }
        }
    }
    // A remote peer this hub has only talked to has a stub `users` row too:
    // that is not where its devices are. The local list answers for an
    // identity this hub is a home hub of, or holds devices of (#704).
    if let Some(master) = &master {
        if holds_devices_of(&state.db, master).await? {
            let owner = is_owner_session(&state, &headers, master).await;
            return Ok(Json(local_list(&state, master, owner).await?));
        }
    }
    // Anyone else is looked up where they live: the caller's hint, else the
    // hub a conversation recorded for them. A lookup another hub makes on its
    // caller's behalf is answered from here only, so two hubs that each point
    // at the other cannot send a request round in circles.
    let hint = match (&q.hub, forwarded) {
        (Some(h), _) => Some(h.clone()),
        (None, false) => member_hub_of(&state.db, &key, master.as_deref()).await?,
        (None, true) => None,
    };
    let Some(hub) = hint else {
        // A member of this hub with no device anywhere it knows: its own
        // (empty) list, as before.
        if let Some(master) = &master {
            if identity_is_known_here(&state.db, master).await? {
                return Ok(Json(local_list(&state, master, false).await?));
            }
        }
        return Err((
            StatusCode::NOT_FOUND,
            "This hub is not a home hub of that master; pass ?hub=".to_string(),
        ));
    };
    // A signed-in member may name any hub: creating a conversation with that
    // member hub already makes it one this hub knows.
    let vouched = has_session(&state, &headers).await;
    let key = master.as_deref().unwrap_or(&key);
    match remote_list(&state, key, hub.trim_end_matches('/'), vouched).await {
        Err(e) if e.0 == StatusCode::BAD_GATEWAY => {
            // The home hubs they had when that hub last answered.
            let known = crate::routes::dms::remembered_home_hubs(&state, key)
                .await
                .map_err(db_err)?;
            let asked: Vec<_> = known
                .iter()
                .map(|h| h.trim_end_matches('/'))
                .filter(|h| *h != hub.trim_end_matches('/'))
                .map(|h| Box::pin(remote_list(&state, key, h, vouched)))
                .collect();
            if !asked.is_empty() {
                if let Ok((list, _)) = futures_util::future::select_ok(asked).await {
                    return Ok(Json(list));
                }
            }
            last_known(&state, key).await.map(Json).ok_or(e)
        }
        answer => answer.map(Json),
    }
}

/// Marks a device-key lookup one hub makes for another (see `get_device_keys`).
const FORWARDED_LOOKUP: &str = "x-wavvon-forwarded-lookup";

/// The hub a conversation on this hub recorded for `key` (or its master).
async fn member_hub_of(
    db: &sqlx::PgPool,
    key: &str,
    master: Option<&str>,
) -> Result<Option<String>, (StatusCode, String)> {
    sqlx::query_scalar(
        "SELECT hub_url FROM conversation_members
          WHERE public_key IN ($1, $2) AND hub_url IS NOT NULL AND hub_url <> ''
          ORDER BY joined_at DESC LIMIT 1",
    )
    .bind(key)
    .bind(master.unwrap_or(key))
    .fetch_optional(db)
    .await
    .map_err(db_err)
}

async fn has_session(state: &AppState, headers: &HeaderMap) -> bool {
    let Some(token) = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
    else {
        return false;
    };
    sqlx::query_scalar::<_, bool>(
        "SELECT EXISTS (SELECT 1 FROM sessions
                         WHERE token = $1 AND (expires_at IS NULL OR expires_at > $2))",
    )
    .bind(token)
    .bind(unix_timestamp())
    .fetch_one(&state.db)
    .await
    .unwrap_or(false)
}

/// The home hubs of `master` when this hub knows them and is not one of them.
/// `None` too when it does not know its own address, so it cannot tell.
async fn home_hubs_elsewhere(
    state: &AppState,
    master: &str,
) -> Result<Option<Vec<String>>, (StatusCode, String)> {
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(master)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    let hubs: Vec<String> = hubs_json
        .and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
        .unwrap_or_default()
        .iter()
        .map(|h| h.trim_end_matches('/').to_string())
        .collect();
    let own = state.public_url().await;
    let elsewhere = !own.is_empty() && !hubs.is_empty() && !hubs.contains(&own);
    Ok(elsewhere.then_some(hubs))
}

/// Whether this hub is a home hub of `master` or holds a device record of it.
async fn holds_devices_of(db: &sqlx::PgPool, master: &str) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM home_hub_designations WHERE identity_id = $1)
             OR EXISTS (SELECT 1 FROM device_keys WHERE identity_id = $1)",
    )
    .bind(master)
    .fetch_one(db)
    .await
    .map_err(db_err)
}

/// A hub the caller may point us at: one this hub already talks to, so the
/// hint cannot make it fetch from an address a stranger picked.
async fn is_known_hub(state: &AppState, url: &str) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM conversation_members WHERE hub_url = $1)
             OR EXISTS (SELECT 1 FROM peers WHERE url = $1)",
    )
    .bind(url)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)
}

/// What the home hubs of `key` last answered, however old: with it a message
/// can still be sealed and wait for them in the outbox while they are down.
async fn last_known(state: &AppState, key: &str) -> Option<DeviceKeysResponse> {
    let kept = state.remote_device_keys.read().await;
    kept.get(key).map(|(_, list)| list.clone())
}

async fn remote_list(
    state: &AppState,
    key: &str,
    hint: &str,
    vouched: bool,
) -> Result<DeviceKeysResponse, (StatusCode, String)> {
    if let Some((at, cached)) = state.remote_device_keys.read().await.get(key) {
        if at.elapsed() < REMOTE_CACHE_TTL {
            return Ok(cached.clone());
        }
    }
    // A hub this one federates with is trusted as an address. Any other one
    // (a member's hint, or a hub a designation names) must be a public
    // address, or a member could point this hub's requests at its own
    // network: the same rule as an outgoing webhook.
    if !is_known_hub(state, hint).await? {
        if !vouched {
            return Err(bad("hub is not a hub this one knows"));
        }
        crate::webhook_url::validate_webhook_url(hint, state.allow_private_webhooks).await?;
    }
    let master = key;
    // Together: a hint that is down costs one timeout, not two.
    let (hubs, first) = tokio::join!(
        crate::routes::dms::fetch_remote_designation(state, hint, master),
        fetch_device_keys(state, hint, master),
    );
    let mut others = Vec::new();
    let mut hint_is_home = hubs.is_none();
    for hub in hubs.iter().flatten().map(|h| h.trim_end_matches('/')) {
        if hub == hint {
            hint_is_home = true;
        } else if is_known_hub(state, hub).await?
            || crate::webhook_url::validate_webhook_url(hub, state.allow_private_webhooks)
                .await
                .is_ok()
        {
            others.push(fetch_device_keys(state, hub, master));
        }
    }
    let answers: Vec<_> = first
        .filter(|_| hint_is_home)
        .into_iter()
        .chain(
            futures_util::future::join_all(others)
                .await
                .into_iter()
                .flatten(),
        )
        .collect();
    if answers.is_empty() {
        return Err((
            StatusCode::BAD_GATEWAY,
            "No home hub of that master could be reached".to_string(),
        ));
    }
    // The furthest chain any hub shows, each verified here. A hub that hides a
    // newer head cannot make the others' devices look dead, only its own view.
    let chain = answers
        .iter()
        .filter_map(|a| wavvon_identity::verify_control_chain(master, &a.control).ok())
        .reduce(preferred_chain)
        .ok_or((
            StatusCode::BAD_GATEWAY,
            "No home hub showed a valid control chain".to_string(),
        ))?;
    let mut merged = DeviceKeysResponse {
        control: chain.records().to_vec(),
        ..Default::default()
    };
    for one in answers {
        merge_into(&mut merged, &chain, one);
    }
    // A home hub answers for one master; anything else it sent is not ours.
    merged.devices.retain(|d| d.record.identity_id == master);
    merged.detached.retain(|d| d.record.identity_id == master);
    merged.retirements.retain(|r| r.identity_id == master);
    // An empty list is about to change: someone who has just chosen a home hub
    // publishes the first device there. Kept, it would leave the answers of
    // that device unreadable here.
    if !merged.devices.is_empty() {
        state
            .remote_device_keys
            .write()
            .await
            .insert(key.to_string(), (Instant::now(), merged.clone()));
    }
    Ok(merged)
}

pub async fn fetch_device_keys(
    state: &AppState,
    hub_url: &str,
    master: &str,
) -> Option<DeviceKeysResponse> {
    state
        .http_client
        .get(format!("{hub_url}/identity/{master}/device-keys"))
        .header(FORWARDED_LOOKUP, "1")
        .timeout(Duration::from_secs(5))
        .send()
        .await
        .ok()?
        .error_for_status()
        .ok()?
        .json()
        .await
        .ok()
}

/// The union across home hubs. Retirements win: a device any reachable hub
/// shows retired is not live. Records are kept only when they verify, so a
/// hostile home hub cannot slip a forged one into the cache.
fn merge_into(into: &mut DeviceKeysResponse, chain: &ControlChain, from: DeviceKeysResponse) {
    for ret in from.retirements {
        let known_signer = from
            .devices
            .iter()
            .map(|d| &d.record)
            .chain(from.detached.iter().map(|d| &d.record))
            .find(|r| r.device_id == ret.device_id);
        if ret.verify(chain, known_signer).is_ok()
            && !into
                .retirements
                .iter()
                .any(|r| r.device_id == ret.device_id)
        {
            into.retirements.push(ret);
        }
    }
    for d in from.devices {
        if d.record.verify(chain).is_ok()
            && !into
                .devices
                .iter()
                .any(|x| x.record.device_id == d.record.device_id)
        {
            into.devices.push(DeviceEntry {
                last_seen_at: None,
                ..d
            });
        }
    }
    for d in from.detached {
        if d.record.verify(chain).is_ok()
            && !into
                .detached
                .iter()
                .any(|x| x.record.device_id == d.record.device_id)
        {
            into.detached.push(d);
        }
    }
    let retired: Vec<String> = into
        .retirements
        .iter()
        .map(|r| r.device_id.clone())
        .collect();
    into.devices
        .retain(|d| !retired.contains(&d.record.device_id));
    into.detached
        .retain(|d| !retired.contains(&d.record.device_id));
}

#[derive(Serialize, Deserialize)]
pub struct DeviceSeen {
    pub device_id: String,
    pub last_seen_at: u64,
}

/// Peer hubs only: the `last_seen_at` of every device this hub holds for a
/// master, so the master's other home hubs can keep the maximum and never
/// detach a device that talks to a different one. Not served to clients.
pub async fn get_device_seen(
    State(state): State<Arc<AppState>>,
    _peer: PeerHub,
    Path(master): Path<String>,
) -> Result<Json<Vec<DeviceSeen>>, (StatusCode, String)> {
    let rows =
        sqlx::query("SELECT device_id, last_seen_at FROM device_keys WHERE identity_id = $1")
            .bind(&master)
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    Ok(Json(
        rows.into_iter()
            .map(|r| DeviceSeen {
                device_id: r.get("device_id"),
                last_seen_at: r.get::<i64, _>("last_seen_at") as u64,
            })
            .collect(),
    ))
}
