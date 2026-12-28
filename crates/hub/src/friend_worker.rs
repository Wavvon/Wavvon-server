//! Delivers queued friend operations (`friend_outbox`) to the home hubs of
//! the two people involved, the way `dm_worker` delivers DMs
//! (Wavvon-server#733). A row is written before the first attempt, so a
//! restart or a hub that is down loses nothing; it is retried with backoff
//! and dropped once it is older than `GIVE_UP_AFTER_SECS`.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::routes::friends::FederatedFriendOp;
use crate::state::AppState;

const BACKOFF_SECS: &[i64] = &[10, 60, 300, 1800, 3600, 21600, 86400];
const GIVE_UP_AFTER_SECS: i64 = 30 * 86400;
const POLL_INTERVAL: Duration = Duration::from_secs(10);

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Err(e) = tick(&state).await {
                tracing::warn!("friend outbox tick failed: {e}");
            }
        }
    });
}

const PROBE_EVERY_SECS: i64 = 60;
static LAST_PROBE: AtomicI64 = AtomicI64::new(0);

/// A hub waiting out a long backoff is due again as soon as it answers, as
/// the DM outbox does (#703): a home hub that comes back gets its requests in
/// seconds, not hours.
async fn wake_hubs_that_are_back(state: &AppState, now: i64) -> Result<(), sqlx::Error> {
    let last = LAST_PROBE.load(Ordering::Relaxed);
    if now - last < PROBE_EVERY_SECS
        || LAST_PROBE
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return Ok(());
    }
    let waiting: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT recipient_hub_url FROM friend_outbox WHERE next_attempt_at > $1 LIMIT 50",
    )
    .bind(now + POLL_INTERVAL.as_secs() as i64)
    .fetch_all(&state.db)
    .await?;
    let probes = waiting.into_iter().map(|hub| async move {
        let up = state
            .http_client
            .get(format!("{hub}/info"))
            .timeout(Duration::from_secs(3))
            .send()
            .await
            .is_ok_and(|r| r.status().is_success());
        up.then_some(hub)
    });
    for hub in futures_util::future::join_all(probes)
        .await
        .into_iter()
        .flatten()
    {
        sqlx::query(
            "UPDATE friend_outbox SET next_attempt_at = $1
              WHERE recipient_hub_url = $2 AND next_attempt_at > $1",
        )
        .bind(now)
        .bind(&hub)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

/// One pass over the due rows. Public so tests can drive delivery.
pub async fn tick(state: &AppState) -> Result<(), sqlx::Error> {
    let now = crate::auth::handlers::unix_timestamp();
    wake_hubs_that_are_back(state, now).await?;
    sqlx::query("DELETE FROM friend_outbox WHERE created_at < $1")
        .bind(now - GIVE_UP_AFTER_SECS)
        .execute(&state.db)
        .await?;
    let due: Vec<(String, String, String, i32)> = sqlx::query_as(
        "SELECT id, recipient_hub_url, payload, attempts FROM friend_outbox
         WHERE next_attempt_at <= $1 ORDER BY created_at LIMIT 100",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;
    for (id, url, payload, attempts) in due {
        let Ok(op) = serde_json::from_str::<FederatedFriendOp>(&payload) else {
            sqlx::query("DELETE FROM friend_outbox WHERE id = $1")
                .bind(&id)
                .execute(&state.db)
                .await?;
            continue;
        };
        attempt(state, &id, &url, &op, attempts).await?;
    }
    Ok(())
}

/// Delivers one row now: deleted on success, rescheduled on failure.
pub(crate) async fn attempt(
    state: &AppState,
    id: &str,
    url: &str,
    op: &FederatedFriendOp,
    attempts: i32,
) -> Result<(), sqlx::Error> {
    match deliver(state, url, op).await {
        Ok(()) => {
            sqlx::query("DELETE FROM friend_outbox WHERE id = $1")
                .bind(id)
                .execute(&state.db)
                .await?;
        }
        Err(e) => {
            let now = crate::auth::handlers::unix_timestamp();
            let wait = BACKOFF_SECS[(attempts.max(0) as usize).min(BACKOFF_SECS.len() - 1)];
            sqlx::query(
                "UPDATE friend_outbox SET attempts = $1, next_attempt_at = $2, last_error = $3
                 WHERE id = $4",
            )
            .bind(attempts + 1)
            .bind(now + wait)
            .bind(&e)
            .bind(id)
            .execute(&state.db)
            .await?;
        }
    }
    Ok(())
}

async fn deliver(state: &AppState, hub_url: &str, op: &FederatedFriendOp) -> Result<(), String> {
    let token = crate::federation::peer_token(state, hub_url)
        .await
        .ok_or_else(|| "authenticate: failed".to_string())?;
    let resp = state
        .federation_client
        .post_friend_op(hub_url, &token, op)
        .await
        .map_err(|e| format!("deliver: {e}"))?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        crate::federation::forget_peer_token(state, hub_url, &token).await;
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("remote hub returned {status}: {body}"));
    }
    Ok(())
}
