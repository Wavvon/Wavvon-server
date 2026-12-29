//! Background worker for device DM keys (docs/docs/multi-device-dms-plan.md
//! §2): replicates records between a master's home hubs, merges `last_seen_at`
//! (keeping the maximum, so a device that talks to only one home hub is not
//! detached by another) and detaches devices unused for longer than their own
//! idle policy says.
//!
//! Detaching hides a device on the user's own signed instruction; it is never
//! the final word. The detached device signs its own retirement when it next
//! connects, and a device holding the phrase revokes a detached paired subkey.

use std::sync::Arc;
use std::time::Duration;

use sqlx::Row;

use crate::routes::device_keys::{
    accept_policy, accept_record, accept_retirement, announce_devices_changed, fetch_device_keys,
    DeviceSeen,
};
use crate::state::AppState;

const POLL_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const INITIAL_DELAY: Duration = Duration::from_secs(150);

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        tokio::time::sleep(INITIAL_DELAY).await;
        loop {
            tick(&state).await;
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    });
}

/// One pass: replicate, then detach. Public for tests.
pub async fn tick(state: &Arc<AppState>) {
    replicate(state).await;
    detach_idle(state).await;
}

async fn replicate(state: &Arc<AppState>) {
    let masters: Vec<(String, String)> =
        match sqlx::query_as("SELECT identity_id, hubs_json FROM home_hub_designations")
            .fetch_all(&state.db)
            .await
        {
            Ok(rows) => rows,
            Err(e) => {
                tracing::warn!("device_keys_worker: could not list designations: {e}");
                return;
            }
        };
    let own_url = state
        .canonical_url
        .read()
        .await
        .clone()
        .map(|u| u.trim_end_matches('/').to_string());

    for (master, hubs_json) in masters {
        let hubs: Vec<String> = serde_json::from_str(&hubs_json).unwrap_or_default();
        for hub in hubs {
            let hub = hub.trim_end_matches('/').to_string();
            if hub.is_empty() || Some(&hub) == own_url.as_ref() {
                continue;
            }
            pull_from(state, &master, &hub).await;
        }
    }
}

/// Pulls one master's devices from its other home hubs now: a hub that has
/// just been named one should not wait for the next pass (hours away) to
/// hold the keys senders will ask it for.
pub async fn replicate_one(state: &Arc<AppState>, master: &str) {
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(master)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let hubs: Vec<String> = hubs_json
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default();
    let own_url = state
        .canonical_url
        .read()
        .await
        .clone()
        .map(|u| u.trim_end_matches('/').to_string());
    for hub in hubs {
        let hub = hub.trim_end_matches('/').to_string();
        if hub.is_empty() || Some(&hub) == own_url.as_ref() {
            continue;
        }
        pull_from(state, master, &hub).await;
    }
}

async fn pull_from(state: &Arc<AppState>, master: &str, hub: &str) {
    if let Some(theirs) = fetch_device_keys(state, hub, master).await {
        if !theirs.control.is_empty() {
            if let Ok(chain) =
                crate::identity_chain::assemble(&state.db, master, theirs.control.clone()).await
            {
                let _ = crate::routes::identity::adopt_chain(state, &chain).await;
            }
        }
        for ret in &theirs.retirements {
            let _ = accept_retirement(state, ret).await;
        }
        for d in &theirs.devices {
            let _ = accept_record(state, &d.record, d.idle_policy.as_ref()).await;
        }
        // A newer policy for a device this hub already holds.
        for d in &theirs.devices {
            if let Some(p) = &d.idle_policy {
                let _ = accept_policy(state, p).await;
            }
        }
    }
    merge_last_seen(state, master, hub).await;
}

async fn merge_last_seen(state: &AppState, master: &str, hub: &str) {
    let Some(token) = crate::federation::peer_token(state, hub).await else {
        return;
    };
    let resp = match state
        .http_client
        .get(format!("{hub}/federation/device-seen/{master}"))
        .bearer_auth(&token)
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        Ok(r) => r,
        Err(_) => return,
    };
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        crate::federation::forget_peer_token(state, hub, &token).await;
        return;
    }
    let Ok(seen) = resp.json::<Vec<DeviceSeen>>().await else {
        return;
    };
    let now = crate::auth::handlers::unix_timestamp();
    for s in seen {
        // Never past now: a peer must not be able to hold a device off forever.
        let at = (s.last_seen_at as i64).min(now);
        let _ = sqlx::query(
            "UPDATE device_keys SET last_seen_at = GREATEST(last_seen_at, $3)
              WHERE identity_id = $1 AND device_id = $2",
        )
        .bind(master)
        .bind(&s.device_id)
        .bind(at)
        .execute(&state.db)
        .await;
    }
}

/// Marks every device whose last use is further back than its policy allows,
/// refuses a detached paired subkey's open sessions, and announces the change.
pub async fn detach_idle(state: &AppState) {
    let now = crate::auth::handlers::unix_timestamp();
    let timed: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT identity_id FROM device_keys
          WHERE detached_at IS NULL AND max_idle_days > 0",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for identity_id in timed {
        if let Err(e) =
            crate::routes::device_keys::purge_dead_policies(&state.db, &identity_id).await
        {
            tracing::warn!("device_keys_worker: policy purge failed: {e}");
        }
    }
    let due = match sqlx::query(
        "UPDATE device_keys d SET detached_at = $1
          WHERE d.detached_at IS NULL AND d.max_idle_days > 0
            AND d.last_seen_at < $1 - d.max_idle_days::BIGINT * 86400
            AND NOT EXISTS (SELECT 1 FROM device_retirements r
                             WHERE r.identity_id = d.identity_id
                               AND r.device_id = d.device_id)
        RETURNING d.identity_id, d.signer_pubkey",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("device_keys_worker: detach pass failed: {e}");
            return;
        }
    };

    let mut masters: Vec<String> = Vec::new();
    for row in due {
        let master: String = row.get("identity_id");
        let signer: String = row.get("signer_pubkey");
        if crate::auth::handlers::is_detached_paired_device(&state.db, &master, &signer).await {
            // Its open sessions go too; a new sign-in is refused at auth.
            let _ = sqlx::query("DELETE FROM sessions WHERE device_pubkey = $1")
                .bind(&signer)
                .execute(&state.db)
                .await;
        }
        if !masters.contains(&master) {
            masters.push(master);
        }
    }
    for master in masters {
        announce_devices_changed(state, &master).await;
    }
}
