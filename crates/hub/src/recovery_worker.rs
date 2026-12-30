//! The recovery clock (`docs/docs/identity-recovery-flow.md` §1, steps 3 and 5):
//! announces the requests this hub runs, signs the vouch once K factors are
//! proven and the wait has elapsed, and expires what nobody completed.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use futures_util::StreamExt;
use std::time::Duration;

use wavvon_identity::{RecoveryVouch, REQUEST_EXPIRY_SECONDS};

use crate::auth::handlers::unix_timestamp;
use crate::identity_chain;
use crate::identity_recovery as recovery;
use crate::state::AppState;

const INTERVAL: Duration = Duration::from_secs(30);
const ANNOUNCE_PARALLEL: usize = 8;

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(INTERVAL).await;
            clock(&state, unix_timestamp()).await;
            // On its own task, like the outbox: announcements wait on the
            // other home hubs, and one that does not answer must not hold up
            // the next pass of vouches and expiries. A pass still running is
            // not doubled.
            if !ANNOUNCING.swap(true, Ordering::SeqCst) {
                let state = state.clone();
                tokio::spawn(async move {
                    // Cleared on drop, so a pass that panics does not stop
                    // every later one.
                    struct Done;
                    impl Drop for Done {
                        fn drop(&mut self) {
                            ANNOUNCING.store(false, Ordering::SeqCst);
                        }
                    }
                    let _done = Done;
                    announce_pending(&state).await;
                });
            }
        }
    });
}

static ANNOUNCING: AtomicBool = AtomicBool::new(false);

/// One whole pass at time `now` (unix seconds), announcements included.
/// Public for tests, which cannot wait out a day.
pub async fn tick(state: &Arc<AppState>, now: i64) {
    clock(state, now).await;
    announce_pending(state).await;
}

/// Expiries and vouches: what must happen on time.
async fn clock(state: &Arc<AppState>, now: i64) {
    let own = state.hub_identity.public_key_hex();

    // On its own task: a hub that does not answer must not hold up the
    // expiries and the vouches below. Rows are taken before they are sent, so
    // a pass still running from the last tick does not send them twice.
    let outbox = state.clone();
    tokio::spawn(async move { recovery::deliver_outbox(&outbox, now).await });

    if let Err(e) = sqlx::query(
        "UPDATE recovery_requests SET state = 'expired'
          WHERE state = 'open' AND clock_started_at IS NOT NULL
            AND GREATEST(clock_started_at, opened_at) + wait_seconds + $1 < $2",
    )
    .bind(REQUEST_EXPIRY_SECONDS as i64)
    .bind(now)
    .execute(&state.db)
    .await
    {
        tracing::warn!("recovery_worker: could not expire requests: {e}");
    }

    if let Err(e) = sqlx::query("DELETE FROM recovery_approval_requests WHERE received_at < $1")
        .bind(now - recovery::OUTBOX_MAX_AGE_SECS)
        .execute(&state.db)
        .await
    {
        tracing::warn!("recovery_worker: {e}");
    }

    if let Err((_, e)) = crate::recovery_way_back::purge(state, now).await {
        tracing::warn!("recovery_worker: {e}");
    }

    if let Err((_, e)) = crate::routes::recovery_totp::drop_unused(state, now).await {
        tracing::warn!("recovery_worker: {e}");
    }

    let due: Vec<String> = sqlx::query_scalar(
        "SELECT r.request_hash FROM recovery_requests r
          WHERE r.state = 'open' AND r.running_hub = $1 AND r.clock_started_at IS NOT NULL
            AND NOT EXISTS (SELECT 1 FROM recovery_vouches v WHERE v.request_hash = r.request_hash)",
    )
    .bind(&own)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for hash in due {
        if let Err((_, e)) = vouch_if_ready(state, &hash, now).await {
            tracing::warn!("recovery_worker: {e}");
        }
    }
}

/// Announces the requests whose clock has not started, side by side: one home
/// hub that does not answer must not hold up the other announcements.
async fn announce_pending(state: &Arc<AppState>) {
    let own = state.hub_identity.public_key_hex();
    let pending: Vec<String> = sqlx::query_scalar(
        "SELECT request_hash FROM recovery_requests
          WHERE state = 'open' AND running_hub = $1 AND clock_started_at IS NULL",
    )
    .bind(&own)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    futures_util::stream::iter(pending)
        .for_each_concurrent(ANNOUNCE_PARALLEL, |hash| async move {
            recovery::announce(state, &hash).await;
        })
        .await;
}

/// Signs the vouch of a request when K distinct factors are proven (all of them
/// for one that goes on through a way back), the wait has elapsed on this hub's
/// clock, no cancel has arrived and what the request was made against stands.
async fn vouch_if_ready(
    state: &Arc<AppState>,
    request_hash: &str,
    now: i64,
) -> Result<(), recovery::ApiErr> {
    let Some(stored) = recovery::load_request_by_hash(&state.db, request_hash).await? else {
        return Ok(());
    };
    let identity_id = stored.request.identity_id.clone();
    let Some(chain) = identity_chain::load_chain(&state.db, &identity_id).await? else {
        return Ok(());
    };
    let Some(basis) = recovery::basis_of(&state.db, &stored, &chain).await? else {
        return recovery::void_stale(&state.db, &identity_id, None).await;
    };
    if stored.wait_ends_at().is_none_or(|end| now < end) {
        return Ok(());
    }
    let proofs = recovery::load_proofs(&state.db, request_hash).await?;
    if proofs.len() < basis.needed() {
        return Ok(());
    }
    let mut factor_ids: Vec<String> = proofs.iter().map(|p| p.factor_id().to_string()).collect();
    factor_ids.sort();
    factor_ids.dedup();

    let own = state.hub_identity.public_key_hex();
    let opened_at = stored.request.opened_at;
    let vouched_at = now as u64;
    let signature = hex::encode(
        state
            .hub_identity
            .sign(&RecoveryVouch::signing_bytes(
                &own,
                request_hash,
                &factor_ids,
                opened_at,
                vouched_at,
            ))
            .to_bytes(),
    );
    let vouch = RecoveryVouch {
        hub_pubkey: own,
        request_hash: request_hash.to_string(),
        factor_ids,
        opened_at,
        vouched_at,
        signature,
    };
    let json = serde_json::to_string(&vouch)
        .map_err(|e| (axum::http::StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;
    sqlx::query(
        "INSERT INTO recovery_vouches (request_hash, vouch_json, vouched_at)
         VALUES ($1, $2, $3) ON CONFLICT DO NOTHING",
    )
    .bind(request_hash)
    .bind(&json)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| {
        (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("DB error: {e}"),
        )
    })?;
    Ok(())
}
