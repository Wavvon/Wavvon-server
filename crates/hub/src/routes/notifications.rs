//! The member's notifications on this hub: mentions of them and replies to
//! their messages, kept so a client that was closed can still learn of them
//! (decisions.md, "Notifications are kept by the community hub"). A row is
//! read once the member's read marker for its channel has passed it, so there
//! is no second read state to keep in step across devices.

use std::sync::Arc;

use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::state::AppState;

/// Rows older than this go in the retention sweep.
pub const NOTIFICATION_TTL_MS: i64 = 30 * 24 * 60 * 60 * 1000;

/// Characters of the message shown with a notification.
const EXCERPT_CHARS: usize = 200;

/// Records that `recipient` was mentioned or replied to by a message. A
/// repeat for the same message keeps the first kind.
pub async fn record(
    db: &sqlx::PgPool,
    recipient: &str,
    kind: &str,
    channel_id: &str,
    message_id: &str,
    sender: &str,
    created_at: i64,
) {
    let res = sqlx::query(
        "INSERT INTO notifications (recipient, kind, channel_id, message_id, sender, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)
         ON CONFLICT (recipient, message_id) DO NOTHING",
    )
    .bind(recipient)
    .bind(kind)
    .bind(channel_id)
    .bind(message_id)
    .bind(sender)
    .bind(created_at)
    .execute(db)
    .await;
    if let Err(e) = res {
        tracing::warn!("notifications: could not record a {kind} for a member: {e}");
    }
}

/// `limit` and `cursor` are spelled out rather than flattened from
/// `PageQuery`: `serde_urlencoded` cannot parse a flattened integer.
#[derive(Deserialize, Default)]
pub struct NotificationsQuery {
    pub limit: Option<i64>,
    pub cursor: Option<String>,
    /// Only those the member's read marker has not passed.
    #[serde(default)]
    pub unread: bool,
}

#[derive(Serialize, Debug)]
pub struct Notification {
    /// Also the paging cursor: pass the last one back as `cursor`.
    pub id: String,
    /// `mention` or `reply`.
    pub kind: String,
    pub channel_id: String,
    pub channel_name: String,
    pub message_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    /// The start of the message, as plain text.
    pub excerpt: String,
    /// The start of the message it answers, when it is a reply whose parent
    /// still exists.
    pub reply_excerpt: Option<String>,
    /// For a `role` notification, the name of the member's role the message
    /// mentions, while they still hold it.
    pub role_name: Option<String>,
    /// Unix milliseconds, as messages carry.
    pub created_at: i64,
    pub read: bool,
}

type NotificationRow = (
    i64,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    Option<String>,
    i64,
    bool,
);

/// GET /notifications — newest first, only in channels the member can read
/// now (a role taken away takes its old mentions with it).
pub async fn list_notifications(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(q): Query<NotificationsQuery>,
) -> Result<Json<Vec<Notification>>, (StatusCode, String)> {
    let limit = q
        .limit
        .unwrap_or(crate::routes::paging::DEFAULT_LIMIT)
        .clamp(1, crate::routes::paging::MAX_LIMIT);
    let cursor: Option<i64> = match q.cursor.as_deref() {
        None | Some("") => None,
        Some(c) => Some(
            c.parse()
                .map_err(|_| (StatusCode::BAD_REQUEST, "invalid_cursor".to_string()))?,
        ),
    };
    let readable = readable_channels_with_notifications(&state, &user.public_key).await?;

    let rows: Vec<NotificationRow> = sqlx::query_as(
        "SELECT n.id, n.kind, n.channel_id, c.name, n.message_id, n.sender, u.display_name,
                m.content, p.content, n.created_at,
                n.created_at <= COALESCE(r.last_read_at, 0) AS read
         FROM notifications n
         JOIN channels c ON c.id = n.channel_id
         JOIN messages m ON m.id = n.message_id
         LEFT JOIN messages p ON p.id = m.reply_to
         LEFT JOIN users u ON u.public_key = n.sender
         LEFT JOIN channel_last_read r
           ON r.user_pubkey = n.recipient AND r.channel_id = n.channel_id
         WHERE n.recipient = $1
           AND n.channel_id = ANY($2)
           AND ($3::BIGINT IS NULL OR n.id < $3)
           AND (NOT $4 OR n.created_at > COALESCE(r.last_read_at, 0))
         ORDER BY n.id DESC
         LIMIT $5",
    )
    .bind(&user.public_key)
    .bind(&readable)
    .bind(cursor)
    .bind(q.unread)
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Which of the member's roles a `role` row named is read off the message
    // again rather than stored: the roles they hold now are the ones it can be.
    let held: Vec<(String, String)> = if rows.iter().any(|r| r.1 == "role") {
        sqlx::query_as(
            "SELECT r.id, r.name FROM roles r
             JOIN member_roles mr ON mr.role_id = r.id
             WHERE mr.user_public_key = $1 AND r.id <> 'builtin-everyone'",
        )
        .bind(&user.public_key)
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    } else {
        Vec::new()
    };
    let role_name = |kind: &str, content: &str| -> Option<String> {
        if kind != "role" {
            return None;
        }
        let id = crate::push::mentioned_names(content, &held)
            .into_iter()
            .next()?;
        held.iter().find(|(r, _)| *r == id).map(|(_, n)| n.clone())
    };

    let mut out: Vec<Notification> = rows
        .into_iter()
        .map(
            |(
                id,
                kind,
                channel_id,
                channel_name,
                message_id,
                sender,
                sender_name,
                content,
                parent,
                created_at,
                read,
            )| {
                Notification {
                    role_name: role_name(&kind, &content),
                    id: id.to_string(),
                    kind,
                    channel_id,
                    channel_name,
                    message_id,
                    sender,
                    sender_name,
                    excerpt: content.chars().take(EXCERPT_CHARS).collect(),
                    reply_excerpt: parent.map(|p| p.chars().take(EXCERPT_CHARS).collect()),
                    created_at,
                    read,
                }
            },
        )
        .collect();
    out.extend(from_allies(&state, &user.public_key, cursor, q.unread, limit).await?);
    out.sort_by_key(|n| std::cmp::Reverse(n.id.parse::<i64>().unwrap_or(0)));
    out.truncate(limit as usize);
    Ok(Json(out))
}

type AlliedRow = (i64, String, String, String, String, i64, bool);

/// Those about messages in allies' channels. Only the reference is kept here,
/// so each message is read from its hub; one that cannot be is left out.
async fn from_allies(
    state: &AppState,
    recipient: &str,
    cursor: Option<i64>,
    unread: bool,
    limit: i64,
) -> Result<Vec<Notification>, (StatusCode, String)> {
    let readable: Vec<String> = crate::allied::readable(state, recipient)
        .await
        .into_iter()
        .collect();
    let waiting: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM allied_notifications n
         LEFT JOIN channel_last_read r
           ON r.user_pubkey = n.recipient AND r.channel_id = n.channel_id
         WHERE n.recipient = $1 AND n.channel_id = ANY($2)
           AND n.created_at > COALESCE(r.last_read_at, 0))",
    )
    .bind(recipient)
    .bind(&readable)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if waiting {
        // Read since, on the ally's hub, by a member of both.
        crate::allied::unread(state, recipient).await?;
    }
    let rows: Vec<AlliedRow> = sqlx::query_as(
        "SELECT n.id, n.kind, n.channel_id, n.message_id, n.sender, n.created_at,
                n.created_at <= COALESCE(r.last_read_at, 0)
         FROM allied_notifications n
         LEFT JOIN channel_last_read r
           ON r.user_pubkey = n.recipient AND r.channel_id = n.channel_id
         WHERE n.recipient = $1
           AND n.channel_id = ANY($2)
           AND ($3::BIGINT IS NULL OR n.id < $3)
           AND (NOT $4 OR n.created_at > COALESCE(r.last_read_at, 0))
         ORDER BY n.id DESC
         LIMIT $5",
    )
    .bind(recipient)
    .bind(&readable)
    .bind(cursor)
    .bind(unread)
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let read = |row: AlliedRow| async move {
        let (id, kind, channel_id, message_id, sender, created_at, read) = row;
        let access = crate::allied::access(state, recipient, &channel_id)
            .await
            .ok()??;
        let path = format!("/channels/{channel_id}/messages/{message_id}");
        let message = crate::allied::forward::read(state, &access, recipient, &path).await?;
        let start = |v: &serde_json::Value| {
            v.as_str()
                .map(|s| s.chars().take(EXCERPT_CHARS).collect::<String>())
        };
        Some(Notification {
            role_name: None,
            id: id.to_string(),
            kind,
            channel_name: access.remote.channel.info.channel_name.clone(),
            channel_id,
            message_id,
            sender,
            sender_name: message["sender_name"].as_str().map(str::to_string),
            excerpt: start(&message["content"]).unwrap_or_default(),
            reply_excerpt: start(&message["reply_to"]["content_preview"]),
            created_at,
            read,
        })
    };
    use futures_util::StreamExt;
    let fetched = futures_util::stream::iter(rows.into_iter().map(read))
        .buffered(8)
        .filter_map(std::future::ready)
        .collect();
    Ok(
        tokio::time::timeout(std::time::Duration::from_secs(5), fetched)
            .await
            .unwrap_or_default(),
    )
}

/// The channels holding a notification for this member that they may still
/// read. Checked per channel, so only channels with something to show cost a
/// permission lookup.
async fn readable_channels_with_notifications(
    state: &AppState,
    recipient: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let channels: Vec<String> =
        sqlx::query_scalar("SELECT DISTINCT channel_id FROM notifications WHERE recipient = $1")
            .bind(recipient)
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let mut readable = Vec::with_capacity(channels.len());
    for channel_id in channels {
        if crate::permissions::channel_permissions(&state.db, recipient, &channel_id)
            .await?
            .has(crate::permissions::MESSAGES_READ)
        {
            readable.push(channel_id);
        }
    }
    Ok(readable)
}

/// Unread notifications per channel for this member, for `/channels/unread`.
pub async fn unread_counts(
    db: &sqlx::PgPool,
    recipient: &str,
) -> Result<std::collections::HashMap<String, i64>, sqlx::Error> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT n.channel_id, COUNT(*)
         FROM (SELECT recipient, channel_id, created_at FROM notifications
               UNION ALL
               SELECT recipient, channel_id, created_at FROM allied_notifications) n
         LEFT JOIN channel_last_read r
           ON r.user_pubkey = n.recipient AND r.channel_id = n.channel_id
         WHERE n.recipient = $1 AND n.created_at > COALESCE(r.last_read_at, 0)
         GROUP BY n.channel_id",
    )
    .bind(recipient)
    .fetch_all(db)
    .await?;
    Ok(rows.into_iter().collect())
}
