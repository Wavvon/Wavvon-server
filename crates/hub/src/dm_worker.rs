//! Background worker that retries pending DM deliveries in `dm_outbox`.
//!
//! A row lands in the outbox when `send_dm` can't reach the recipient's hub
//! synchronously. The worker wakes on a fixed interval, reconstructs the
//! envelope from `dm_messages` + `conversation_members`, and re-attempts
//! delivery with exponential backoff. After the final attempt we mark the
//! row bounced instead of deleting it, so the UI can surface failures later.

use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use crate::routes::dm_models::FederatedDmRequest;
use crate::state::{AppState, DmEvent};

/// Seconds until the next attempt, by attempts already made. After the last
/// entry the row bounces. A delivery gives up after about 35 minutes, so the
/// sender is told while it still matters.
const DELIVERY_BACKOFF_SECS: &[i64] = &[10, 60, 300, 1800];

/// A copy for a home hub that is down keeps trying for more than a day: the
/// message has arrived, and the hub only has to catch up.
const MIRROR_BACKOFF_SECS: &[i64] = &[10, 60, 300, 1800, 3600, 21600, 86400];

/// How often the worker wakes to look for due deliveries.
const POLL_INTERVAL: Duration = Duration::from_secs(10);

/// A home hub took the message. If it was the delivery, and not a copy, the
/// recipient has it: what is left for their other hubs becomes a copy, also a
/// row that had given up.
pub async fn delivered(
    state: &AppState,
    message_id: &str,
    hub_url: &str,
) -> Result<(), sqlx::Error> {
    let mirror: Option<bool> = sqlx::query_scalar(
        "DELETE FROM dm_outbox WHERE message_id = $1 AND recipient_hub_url = $2
         RETURNING COALESCE(mirror, FALSE)",
    )
    .bind(message_id)
    .bind(hub_url)
    .fetch_optional(&state.db)
    .await?;
    if mirror == Some(false) {
        sqlx::query(
            "UPDATE dm_outbox SET mirror = TRUE, bounced_at = NULL
              WHERE message_id = $1 AND NOT COALESCE(mirror, FALSE)",
        )
        .bind(message_id)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

/// Gives up on one hub, and tells the sender when it was the last that could
/// have taken the message.
async fn bounce(
    state: &AppState,
    row: &OutboxRow,
    attempts: i64,
    why: &str,
    now: i64,
) -> Result<(), sqlx::Error> {
    sqlx::query(
        "UPDATE dm_outbox SET attempts = $1, last_error = $2, bounced_at = $3
         WHERE message_id = $4 AND recipient_hub_url = $5",
    )
    .bind(attempts)
    .bind(why)
    .bind(now)
    .bind(&row.message_id)
    .bind(&row.recipient_hub_url)
    .execute(&state.db)
    .await?;
    let failed: Option<(String, String)> = sqlx::query_as(
        "SELECT m.conversation_id, m.sender FROM dm_messages m
          WHERE m.id = $1 AND EXISTS (
                SELECT 1 FROM dm_outbox o
                 WHERE o.message_id = m.id AND NOT COALESCE(o.mirror, FALSE)
                HAVING bool_and(o.bounced_at IS NOT NULL))",
    )
    .bind(&row.message_id)
    .fetch_optional(&state.db)
    .await?;
    if let Some((conversation_id, sender)) = failed.filter(|_| !row.mirror) {
        let _ = state.dm_tx.send(DmEvent::DeliveryFailed {
            conversation_id,
            message_id: row.message_id.clone(),
            sender,
        });
    }
    Ok(())
}

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(POLL_INTERVAL).await;
            if let Err(e) = tick(&state).await {
                tracing::warn!("DM outbox tick failed: {e}");
            }
        }
    });
}

/// How often hubs that are waiting out a backoff are checked for being back.
const PROBE_EVERY_SECS: i64 = 60;
static LAST_PROBE: AtomicI64 = AtomicI64::new(0);

/// A hub that was down may wait hours for its next attempt under the backoff;
/// once it answers again, everything queued for it is due now, so a home hub
/// that comes back catches up in seconds (#703).
async fn wake_hubs_that_are_back(state: &AppState, now: i64) -> Result<(), sqlx::Error> {
    let last = LAST_PROBE.load(Ordering::Relaxed);
    if now - last < PROBE_EVERY_SECS
        || LAST_PROBE
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_err()
    {
        return Ok(());
    }
    wake_waiting_hubs(state, now).await
}

/// The probe itself, unthrottled. Public for tests.
pub async fn wake_waiting_hubs(state: &AppState, now: i64) -> Result<(), sqlx::Error> {
    let waiting: Vec<String> = sqlx::query_scalar(
        "SELECT DISTINCT recipient_hub_url FROM dm_outbox
          WHERE bounced_at IS NULL AND next_attempt_at > $1
          LIMIT 50",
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
            "UPDATE dm_outbox SET next_attempt_at = $1
              WHERE recipient_hub_url = $2 AND bounced_at IS NULL AND next_attempt_at > $1",
        )
        .bind(now)
        .bind(&hub)
        .execute(&state.db)
        .await?;
    }
    Ok(())
}

/// Run a single pass over the outbox. Public so tests can drive it directly.
pub async fn tick(state: &AppState) -> Result<(), sqlx::Error> {
    let now = crate::auth::handlers::unix_timestamp();
    wake_hubs_that_are_back(state, now).await?;

    let due: Vec<OutboxRow> = sqlx::query_as::<_, OutboxRow>(
        "SELECT message_id, recipient_hub_url, attempts, COALESCE(mirror, FALSE) AS mirror
         FROM dm_outbox
         WHERE bounced_at IS NULL AND next_attempt_at <= $1
         LIMIT 100",
    )
    .bind(now)
    .fetch_all(&state.db)
    .await?;

    for row in due {
        let loaded = match load_envelope(state, &row.message_id).await {
            Ok(v) => v,
            // One unreadable row must not take the queue with it: propagating
            // here aborts the whole batch and the next tick starts on the same
            // row, so every other queued DM waits behind it forever. Bounce it
            // with the reason recorded, exactly like a delivery that kept
            // failing, and carry on.
            Err(LoadEnvelopeError::Unreadable(why)) => {
                bounce(state, &row, row.attempts, &why, now).await?;
                tracing::error!(
                    "DM {} bounced unsent: {why}",
                    row.message_id.get(..8).unwrap_or(&row.message_id)
                );
                continue;
            }
            Err(LoadEnvelopeError::Db(e)) => return Err(e),
        };
        let Some(mut envelope) = loaded else {
            // Message was deleted from dm_messages — drop the orphan.
            sqlx::query("DELETE FROM dm_outbox WHERE message_id = $1 AND recipient_hub_url = $2")
                .bind(&row.message_id)
                .bind(&row.recipient_hub_url)
                .execute(&state.db)
                .await?;
            continue;
        };

        // A copy stays a copy across retries — see the `mirror` column.
        envelope.mirror = row.mirror;
        // A copy of someone else's message says where *they* are reached, or
        // the hub that gets it can neither find their keys nor answer (#738).
        if row.mirror {
            let sender_hub: Option<String> = sqlx::query_scalar(
                "SELECT cm.hub_url FROM conversation_members cm
                 WHERE cm.conversation_id = $1 AND cm.public_key = $2
                   AND NOT EXISTS (SELECT 1 FROM users u
                                   WHERE u.public_key = cm.public_key AND u.is_member)",
            )
            .bind(&envelope.conversation_id)
            .bind(&envelope.sender)
            .fetch_optional(&state.db)
            .await?
            .flatten();
            if sender_hub.is_some() {
                envelope.sender_hub_url = sender_hub;
            }
        }

        match super::routes::dms::deliver_federated_dm_public(
            state,
            &row.recipient_hub_url,
            &envelope,
        )
        .await
        {
            Ok(()) => {
                delivered(state, &row.message_id, &row.recipient_hub_url).await?;
                tracing::info!(
                    "DM {} delivered to {} after {} retries",
                    row.message_id.get(..8).unwrap_or(&row.message_id),
                    row.recipient_hub_url,
                    row.attempts
                );
            }
            Err(err) => {
                let next_attempts = row.attempts + 1;
                let backoff_idx = row.attempts as usize;
                let backoff = if row.mirror {
                    MIRROR_BACKOFF_SECS
                } else {
                    DELIVERY_BACKOFF_SECS
                };
                if backoff_idx >= backoff.len() {
                    bounce(state, &row, next_attempts, &err, now).await?;
                    tracing::warn!(
                        "DM {} bounced after {} attempts: {err}",
                        row.message_id.get(..8).unwrap_or(&row.message_id),
                        next_attempts
                    );
                } else {
                    let next_at = now + backoff[backoff_idx];
                    sqlx::query(
                        "UPDATE dm_outbox SET attempts = $1, next_attempt_at = $2, last_error = $3
                         WHERE message_id = $4 AND recipient_hub_url = $5",
                    )
                    .bind(next_attempts)
                    .bind(next_at)
                    .bind(&err)
                    .bind(&row.message_id)
                    .bind(&row.recipient_hub_url)
                    .execute(&state.db)
                    .await?;
                }
            }
        }
    }
    Ok(())
}

/// A row that cannot be rebuilt is not the same failure as a database that
/// cannot be read: one is about this message, the other about every message.
enum LoadEnvelopeError {
    Db(sqlx::Error),
    Unreadable(String),
}

impl From<sqlx::Error> for LoadEnvelopeError {
    fn from(e: sqlx::Error) -> Self {
        LoadEnvelopeError::Db(e)
    }
}

async fn load_envelope(
    state: &AppState,
    message_id: &str,
) -> Result<Option<FederatedDmRequest>, LoadEnvelopeError> {
    use wavvon_identity::DmEnvelopeV3;

    #[allow(clippy::type_complexity)]
    let Some(msg): Option<(
        String,
        String,
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        i64,
        bool,
        Option<String>,
    )> = sqlx::query_as(
        "SELECT id, conversation_id, sender, content, attachments, signature, created_at,
                COALESCE(is_encrypted, FALSE), ciphertext_json
         FROM dm_messages WHERE id = $1",
    )
    .bind(message_id)
    .fetch_optional(&state.db)
    .await?
    else {
        return Ok(None);
    };

    let conv_type: String = sqlx::query_scalar("SELECT conv_type FROM conversations WHERE id = $1")
        .bind(&msg.1)
        .fetch_one(&state.db)
        .await?;

    let (members, mut names) = crate::routes::dms::members_and_names(&state.db, &msg.1).await?;
    let sender_name = names.remove(&msg.2);

    let attachments = msg
        .4
        .as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default();

    let is_encrypted = msg.7;

    // A row that says "encrypted" whose stored envelope will not parse used to
    // be delivered anyway — an encrypted DM carrying nothing, which at the far
    // end is what a tampered message looks like, recorded here as a success.
    // Nothing has been seen to produce it (this code wrote the JSON on send),
    // but this is the crate that changes envelope formats without migrating
    // what is already queued, which is exactly that shape. It now refuses,
    // and the caller bounces the row with the reason on it.
    let envelope_json = |flag: bool, kind: &str| -> Result<Option<&str>, LoadEnvelopeError> {
        if !flag {
            return Ok(None);
        }
        msg.8.as_deref().map(Some).ok_or_else(|| {
            LoadEnvelopeError::Unreadable(format!("{kind} is set but ciphertext_json is NULL"))
        })
    };

    let encrypted_envelope =
        match envelope_json(is_encrypted, "is_encrypted")? {
            Some(s) => Some(serde_json::from_str::<DmEnvelopeV3>(s).map_err(|e| {
                LoadEnvelopeError::Unreadable(format!("unparsable DmEnvelopeV3: {e}"))
            })?),
            None => None,
        };

    // Re-derive the top-level signer_cert from the stored envelope so a
    // retried delivery carries the same cert-chained attribution proof the
    // original send did (see dm_models.rs::FederatedDmRequest::signer_cert).
    let signer_cert = encrypted_envelope
        .as_ref()
        .and_then(|e| e.signer_cert.clone());

    let own_url = state.public_url().await;
    Ok(Some(FederatedDmRequest {
        message_id: msg.0,
        conversation_id: msg.1,
        conv_type,
        sender: msg.2,
        sender_name,
        members,
        content: msg.3,
        attachments,
        signature: msg.5,
        created_at: msg.6,
        encrypted_envelope,
        sender_hub_url: Some(own_url).filter(|u| !u.is_empty()),
        signer_cert,
        // Set per row by the caller: the message is neither an original nor a
        // copy, the *delivery* is.
        mirror: false,
    }))
}

#[derive(sqlx::FromRow)]
struct OutboxRow {
    message_id: String,
    recipient_hub_url: String,
    attempts: i64,
    mirror: bool,
}
