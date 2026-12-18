//! Hub event fan-out: writes audit log rows and pushes `hub_event` envelopes
//! to subscribed app WS sessions.
//!
//! Call `publish_hub_event` from any server-side broadcast point (ws.rs,
//! messages.rs, channels.rs, moderation.rs) after the underlying action
//! has been committed to the DB.

use std::sync::Arc;

use uuid::Uuid;

use crate::routes::app_models::HubEvent;
use crate::state::AppState;

/// How far back `Resume` can replay. The audit log is the source, and this is
/// the window a client may be away for and still catch up rather than being
/// told to resync from scratch.
const REPLAY_WINDOW_SECS: i64 = 72 * 3600;

/// Rows pushed before yielding to the runtime. A long replay is a tight loop
/// otherwise, and it starves everything else on this thread.
const REPLAY_BATCH_SIZE: usize = 100;

/// Event types that record what administrators and moderators did, as opposed
/// to what members do (`message.created`, `voice.joined`, `member.joined`).
/// `GET /admin/audit-log?staff_only=true` returns only these. An event a new
/// staff action publishes belongs here, or that page never shows it.
pub const STAFF_EVENT_TYPES: &[&str] = &[
    "channel.created",
    "channel.deleted",
    "channel.permission_overwrite.cleared",
    "channel.permission_overwrite.set",
    "forum.post_deleted_by_visitor",
    "forum.reply_deleted_by_visitor",
    "hub.lockdown",
    "hub.updated",
    "invite.created",
    "member.banned",
    "member.kicked",
    "member.unbanned",
    "message.deleted_by_moderator",
    "message.deleted_by_visitor",
    "role.appearance_updated",
    "role.assigned",
    "role.unassigned",
    "role_category.created",
    "role_category.deleted",
    "role_category.updated",
    "voice.kicked",
];

/// Event types a hub publishes that are not staff actions. With
/// [`STAFF_EVENT_TYPES`] this is every type a webhook can usefully subscribe to.
const MEMBER_EVENT_TYPES: &[&str] = &[
    "member.joined",
    "member.left",
    "message.created",
    "message.mention",
    "raid.suspected",
    "soundboard.clip_deleted",
    "soundboard.clip_updated",
    "soundboard.clip_uploaded",
    "voice.joined",
    "voice.left",
];

pub fn is_known_event_type(event: &str) -> bool {
    STAFF_EVENT_TYPES.contains(&event) || MEMBER_EVENT_TYPES.contains(&event)
}

/// The hub-wide permission a subscriber needs to be handed `event_type`, for
/// events whose payload is itself something only that permission may read.
/// An invite code admits whoever holds it, so it goes to programs and webhooks
/// only on the terms `GET /invites` serves it.
fn required_permission(event_type: &str) -> Option<&'static str> {
    match event_type {
        "invite.created" => Some(crate::permissions::INVITES_MANAGE),
        _ => None,
    }
}

/// Whether `subscriber` (an app, or the person who made a webhook) may be
/// handed this event: read access to the channel it happened in, and the
/// permission its payload needs. The one gate for live push, replay and
/// outgoing webhooks.
pub async fn may_receive(
    db: &sqlx::PgPool,
    subscriber: &str,
    event_type: &str,
    channel_id: Option<&str>,
) -> bool {
    if let Some(ch_id) = channel_id {
        let allowed = crate::permissions::channel_permissions(db, subscriber, ch_id)
            .await
            .is_ok_and(|perms| perms.has(crate::permissions::MESSAGES_READ));
        if !allowed {
            return false;
        }
    }
    match required_permission(event_type) {
        Some(perm) => crate::permissions::user_permissions(db, subscriber)
            .await
            .is_ok_and(|perms| perms.has(perm)),
        None => true,
    }
}

/// Publish a hub event.
///
/// - Writes a row to `hub_audit_log`.
/// - Queries `app_subscriptions` for every app interested in `event_type` (and
///   optionally `channel_id`).
/// - For each subscribed app with an active WS session, checks that it can
///   read the channel the event happened in.
/// - Pushes a `hub_event` JSON envelope over the app's WS sender.
///
/// Errors are logged and swallowed — event delivery is best-effort.
pub async fn publish_hub_event(
    state: &Arc<AppState>,
    event_type: &str,
    actor_pubkey: Option<&str>,
    target_pubkey: Option<&str>,
    channel_id: Option<&str>,
    payload: serde_json::Value,
) {
    publish_hub_event_from(
        state,
        event_type,
        actor_pubkey,
        target_pubkey,
        channel_id,
        None,
        payload,
    )
    .await;
}

/// As [`publish_hub_event`], for an act by a visitor from an allied hub: the
/// audit row also records that hub, since the visitor has no account here to
/// say where they came from.
pub async fn publish_hub_event_from(
    state: &Arc<AppState>,
    event_type: &str,
    actor_pubkey: Option<&str>,
    target_pubkey: Option<&str>,
    channel_id: Option<&str>,
    origin_hub_pubkey: Option<&str>,
    payload: serde_json::Value,
) {
    let seq = match next_seq(state).await {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!("publish_hub_event: failed to get seq: {e}");
            return;
        }
    };

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();
    let payload_json = payload.to_string();

    if let Err(e) = sqlx::query(
        "INSERT INTO hub_audit_log(id, seq, event_type, at, actor_pubkey, target_pubkey, channel_id, payload_json, origin_hub_pubkey)
         VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9)",
    )
    .bind(&id)
    .bind(seq)
    .bind(event_type)
    .bind(now)
    .bind(actor_pubkey)
    .bind(target_pubkey)
    .bind(channel_id)
    .bind(&payload_json)
    .bind(origin_hub_pubkey)
    .execute(&state.db)
    .await
    {
        tracing::warn!("publish_hub_event: failed to write audit log: {e}");
        return;
    }

    // Fan out to outgoing webhooks. This codebase has no broadcast channel
    // for hub events (see module doc above), so we call directly rather than
    // subscribing to one. Delivery tasks are spawned internally and never
    // block this function.
    let hub_url = crate::apps::dispatch::hub_url_public(state).await;
    let mut envelope = HubEvent::new(seq, event_type, hub_url.as_str(), now, payload);
    envelope.actor_pubkey = actor_pubkey.map(str::to_string);
    envelope.target_pubkey = target_pubkey.map(str::to_string);
    envelope.channel_id = channel_id.map(str::to_string);

    crate::outgoing_webhooks::worker::dispatch_event(state, &envelope).await;

    // Query every app subscribed to this event_type, hub-wide or for this channel.
    // A subscription row with channel_id = '' means hub-wide (no channel filter).
    #[derive(sqlx::FromRow)]
    struct SubRow {
        app_pubkey: String,
    }

    let subs: Vec<SubRow> = sqlx::query_as::<_, SubRow>(
        "SELECT DISTINCT app_pubkey FROM app_subscriptions
         WHERE event_type = $1
           AND (channel_id = '' OR channel_id = $2)",
    )
    .bind(event_type)
    .bind(channel_id.unwrap_or(""))
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    if subs.is_empty() {
        return;
    }

    let sessions = state.app_sessions.read().await;

    for sub in &subs {
        // One pubkey may hold several concurrent WS sessions; skip if none
        // are active.
        let Some(per_app) = sessions.get(&sub.app_pubkey) else {
            continue;
        };
        if per_app.is_empty() {
            continue;
        }

        // Containment is the subscriber's own read access to the channel
        // the event happened in — the same answer `GET /messages` gives
        // them. The two mechanisms this replaces (a per-pubkey channel scope
        // list, and a capability that delivered message events with the
        // content stripped) were both the permission model rewritten by
        // hand for one kind of caller.
        if !may_receive(&state.db, &sub.app_pubkey, event_type, channel_id).await {
            continue;
        }

        let json = serde_json::to_string(&envelope).unwrap_or_default();
        // Deliver to every active session for this pubkey. Non-blocking
        // send; a full channel drops the event for that session only.
        for tx in per_app.values() {
            let _ = tx.try_send(json.clone());
        }
    }
}

/// Replay audit log rows for an app starting from `since_seq + 1`, filtered
/// to the app's subscriptions.
///
/// Returns `(rows_sent, earliest_seq_in_window, earliest_at_in_window)`.
/// If `since_seq` is outside the 72-hour window, returns the earliest
/// available row information so the caller can send `replay_unavailable`.
pub async fn replay_events_for_app(
    state: &Arc<AppState>,
    app_pubkey: &str,
    since_seq: i64,
    tx: &tokio::sync::mpsc::Sender<String>,
) -> ReplayResult {
    let events = match events_for_app(state, app_pubkey, Some(since_seq), usize::MAX).await {
        Ok(events) => events,
        Err(unavailable) => return unavailable,
    };

    let mut replayed = 0usize;
    for (i, envelope) in events.iter().enumerate() {
        if tx
            .send(serde_json::to_string(envelope).unwrap_or_default())
            .await
            .is_err()
        {
            // App disconnected mid-replay.
            break;
        }
        replayed += 1;

        // Yield every batch so a long replay does not starve the runtime.
        if (i + 1) % REPLAY_BATCH_SIZE == 0 {
            tokio::task::yield_now().await;
        }
    }

    ReplayResult::Complete { replayed }
}

/// The audit-log rows after `since_seq` that an app subscribed to and may
/// read, as `hub_event` envelopes, at most `limit` of them. With no
/// `since_seq` it starts at the beginning of the 72-hour window. The one
/// source for both Resume and `GET /me/events`.
pub async fn events_for_app(
    state: &Arc<AppState>,
    app_pubkey: &str,
    since_seq: Option<i64>,
    limit: usize,
) -> Result<Vec<HubEvent>, ReplayResult> {
    let now = crate::auth::handlers::unix_timestamp();
    let window_start = now - REPLAY_WINDOW_SECS;

    // Find the earliest seq still in the window.
    let earliest: Option<(i64, i64)> =
        sqlx::query_as("SELECT seq, at FROM hub_audit_log WHERE at >= $1 ORDER BY seq ASC LIMIT 1")
            .bind(window_start)
            .fetch_optional(&state.db)
            .await
            .unwrap_or(None);

    let (earliest_seq, earliest_at) = match earliest {
        Some((s, a)) => (s, a),
        None => {
            // Nothing in the window at all — nothing to replay.
            return Ok(Vec::new());
        }
    };

    let since_seq = since_seq.unwrap_or(earliest_seq - 1);
    // If since_seq is before the window, signal unavailable.
    if since_seq < earliest_seq - 1 {
        return Err(ReplayResult::Unavailable {
            earliest_seq,
            earliest_at,
        });
    }

    // Collect the app's subscribed event types.
    let sub_events: Vec<String> = sqlx::query_scalar::<_, String>(
        "SELECT DISTINCT event_type FROM app_subscriptions WHERE app_pubkey = $1",
    )
    .bind(app_pubkey)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    if sub_events.is_empty() {
        return Ok(Vec::new());
    }

    // Fetch rows in order from since_seq+1.
    #[derive(sqlx::FromRow)]
    struct AuditRow {
        seq: i64,
        event_type: String,
        at: i64,
        actor_pubkey: Option<String>,
        target_pubkey: Option<String>,
        channel_id: Option<String>,
        payload_json: String,
    }

    // We batch rows in memory — for large gaps this could be large but the
    // 72h window is a hard limit so total rows is bounded.
    let rows: Vec<AuditRow> = sqlx::query_as::<_, AuditRow>(
        "SELECT seq, event_type, at, actor_pubkey, target_pubkey, channel_id, payload_json
         FROM hub_audit_log
         WHERE seq > $1 AND at >= $2
         ORDER BY seq ASC",
    )
    .bind(since_seq)
    .bind(window_start)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    let hub_url = crate::apps::dispatch::hub_url_public(state).await;
    let mut events = Vec::new();

    for row in rows {
        if events.len() >= limit {
            break;
        }
        // Filter by subscription.
        if !sub_events.iter().any(|e| e == &row.event_type) {
            continue;
        }

        // Same read check as the live path: a replay must not hand back
        // what the live stream would have withheld.
        if !may_receive(
            &state.db,
            app_pubkey,
            &row.event_type,
            row.channel_id.as_deref(),
        )
        .await
        {
            continue;
        }

        let envelope_payload: serde_json::Value =
            serde_json::from_str(&row.payload_json).unwrap_or(serde_json::Value::Null);

        let mut envelope = HubEvent::new(
            row.seq,
            row.event_type.as_str(),
            hub_url.as_str(),
            row.at,
            envelope_payload,
        );
        envelope.actor_pubkey = row.actor_pubkey;
        envelope.target_pubkey = row.target_pubkey;
        envelope.channel_id = row.channel_id;
        envelope.replayed = true;
        events.push(envelope);
    }

    Ok(events)
}

pub enum ReplayResult {
    Complete { replayed: usize },
    Unavailable { earliest_seq: i64, earliest_at: i64 },
}

/// Return the current live seq (from hub_audit_seq).
pub async fn current_seq(state: &AppState) -> i64 {
    sqlx::query_scalar::<_, i64>("SELECT seq FROM hub_audit_seq WHERE id = 1")
        .fetch_one(&state.db)
        .await
        .unwrap_or(0)
}

/// Atomically increment the sequence counter and return the new value.
async fn next_seq(state: &AppState) -> Result<i64, sqlx::Error> {
    sqlx::query("UPDATE hub_audit_seq SET seq = seq + 1 WHERE id = 1")
        .execute(&state.db)
        .await?;
    sqlx::query_scalar::<_, i64>("SELECT seq FROM hub_audit_seq WHERE id = 1")
        .fetch_one(&state.db)
        .await
}
