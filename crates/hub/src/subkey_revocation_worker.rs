//! Background worker: polls each known master key's home hub for subkey
//! revocations and inserts them into the local subkey_revocations table.

use std::sync::Arc;
use std::time::Duration;

use wavvon_identity::RevocationEntry;

use crate::state::AppState;

const POLL_INTERVAL: Duration = Duration::from_secs(6 * 3600);
const INITIAL_DELAY: Duration = Duration::from_secs(120);

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        tokio::time::sleep(INITIAL_DELAY).await;
        loop {
            tick(&state).await;
            tokio::time::sleep(POLL_INTERVAL).await;
        }
    });
}

/// Single revocation-sync pass. Public for tests.
pub async fn tick(state: &AppState) {
    let targets: Vec<(String, String)> = match sqlx::query_as::<_, (String, String)>(
        "SELECT DISTINCT identity_id, home_hub_url FROM subkey_certs WHERE home_hub_url != ''",
    )
    .fetch_all(&state.db)
    .await
    {
        Ok(rows) => rows,
        Err(e) => {
            tracing::warn!("subkey_revocation_worker: failed to list targets: {e}");
            return;
        }
    };

    for (identity_id, home_hub_url) in &targets {
        sync_one(state, identity_id, home_hub_url).await;
    }
}

async fn sync_one(state: &AppState, identity_id: &str, home_hub_url: &str) {
    // The whole list, every time. A cursor on `revoked_at` -- a timestamp the
    // revoking client signs -- skipped any revocation signed before the last
    // poll and posted after it (an offline device is enough). A subkey once
    // revoked stays revoked, the inserts are idempotent and the list is a
    // master's revoked devices, so there is nothing to page.
    let url = format!(
        "{}/identity/{}/revocations",
        home_hub_url.trim_end_matches('/'),
        identity_id
    );

    let resp = match state
        .http_client
        .get(&url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            tracing::warn!("subkey_revocation_worker: could not reach {home_hub_url}: {e}");
            return;
        }
    };

    if !resp.status().is_success() {
        tracing::warn!(
            "subkey_revocation_worker: {home_hub_url} /identity/{}/revocations returned {}",
            &identity_id[..16.min(identity_id.len())],
            resp.status()
        );
        return;
    }

    let entries: Vec<RevocationEntry> = match resp.json().await {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!(
                "subkey_revocation_worker: failed to parse revocations from {home_hub_url}: {e}"
            );
            return;
        }
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;

    let mut applied = 0usize;
    let chain = match crate::identity_chain::load_chain(&state.db, identity_id).await {
        Ok(Some(c)) => c,
        _ => return,
    };

    for entry in &entries {
        // Verify the shape and the signature before trusting the data.
        let verdict = if entry.identity_id != identity_id {
            Err(anyhow::anyhow!("revocation is for another identity"))
        } else {
            chain.verify_revocation(entry)
        };
        if let Err(e) = verdict {
            tracing::warn!(
                "subkey_revocation_worker: bad revocation from {home_hub_url} ({e}), skipping"
            );
            continue;
        }
        if let Ok(r) = sqlx::query(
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
        .bind(now)
        .execute(&state.db)
        .await
        {
            if r.rows_affected() > 0 {
                applied += 1;
                state
                    .close_sessions_of_revoked(&entry.identity_id, &entry.subkey_pubkey)
                    .await;
            }
            // Every pass, not only on first insert: a farm that missed one
            // (down, or added later) catches up on the next sync.
            state.forward_revocation_to_farm(entry, chain.records());
        }
    }

    if applied > 0 {
        tracing::info!(
            "subkey_revocation_worker: applied {applied} revocation(s) for master {}…",
            &identity_id[..16.min(identity_id.len())]
        );
    }
}
