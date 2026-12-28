use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::Deserialize;

use crate::auth::channel_caller::ChannelCaller;
use crate::auth::middleware::AuthUser;
use crate::permissions::{self, MODERATION_REPORTS_READ, MODERATION_REPORTS_REVIEW};
use crate::state::AppState;

#[derive(Deserialize)]
pub struct ReportRequest {
    pub reason: Option<String>,
}

#[derive(Deserialize)]
pub struct ReportAction {
    pub action: String,
    pub note: Option<String>,
}
// action: "dismiss" | "delete_message" | "ban_user"

#[derive(Deserialize)]
pub struct ReportsQuery {
    pub status: Option<String>,
    /// Page size, clamped to `1..=200`.
    pub limit: Option<i64>,
    /// Keyset cursor: the `id` of the last row of the previous page. Rows come
    /// back newest-first, so this resumes strictly older than that report.
    pub cursor: Option<String>,
}

pub async fn report_message(
    State(state): State<Arc<AppState>>,
    user: ChannelCaller,
    Path(message_id): Path<String>,
    Json(req): Json<ReportRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let id = uuid::Uuid::new_v4().to_string();
    let result = sqlx::query(
        "INSERT INTO message_reports(id, message_id, reporter_pubkey, reason, reported_at, status)
         VALUES($1,$2,$3,$4,$5,'pending') ON CONFLICT (message_id, reporter_pubkey) DO NOTHING",
    )
    .bind(&id)
    .bind(&message_id)
    .bind(&user.public_key)
    .bind(req.reason.unwrap_or_default())
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if crate::routes::input::is_fk_violation(&e) {
            (StatusCode::NOT_FOUND, "Message not found".to_string())
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, e.to_string())
        }
    })?;

    if result.rows_affected() == 0 {
        return Err((StatusCode::TOO_MANY_REQUESTS, "Already reported".into()));
    }
    Ok(StatusCode::OK)
}

pub async fn list_reports(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(q): Query<ReportsQuery>,
) -> Result<Json<Vec<serde_json::Value>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_REPORTS_READ)?;

    let status = q.status.unwrap_or_else(|| "pending".into());
    let limit = q.limit.unwrap_or(50).clamp(1, 200);
    let rows = sqlx::query(
        "SELECT r.id, r.message_id, m.content as message_content, m.channel_id, m.sender,
                r.reporter_pubkey, r.reason, r.reported_at, r.status
         FROM message_reports r
         JOIN messages m ON m.id = r.message_id
         WHERE r.status = $1
           AND ($2::text IS NULL OR (r.reported_at, r.id) <
                ((SELECT reported_at FROM message_reports WHERE id = $2), $2))
         ORDER BY r.reported_at DESC, r.id DESC
         LIMIT $3",
    )
    .bind(&status)
    .bind(q.cursor.as_deref())
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    use sqlx::Row;
    let results: Vec<serde_json::Value> = rows
        .iter()
        .map(|r| {
            serde_json::json!({
                "id": r.get::<String, _>("id"),
                "message_id": r.get::<String, _>("message_id"),
                "message_content": r.get::<Option<String>, _>("message_content"),
                "channel_id": r.get::<String, _>("channel_id"),
                "message_author_pubkey": r.get::<String, _>("sender"),
                "reporter_pubkey": r.get::<String, _>("reporter_pubkey"),
                "reason": r.get::<String, _>("reason"),
                "reported_at": r.get::<i64, _>("reported_at"),
                "status": r.get::<String, _>("status"),
            })
        })
        .collect();

    Ok(Json(results))
}

pub async fn review_report(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(report_id): Path<String>,
    Json(req): Json<ReportAction>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_REPORTS_REVIEW)?;

    let row = sqlx::query("SELECT message_id, reporter_pubkey FROM message_reports WHERE id = $1")
        .bind(&report_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?
        .ok_or((StatusCode::NOT_FOUND, "Report not found".into()))?;

    use sqlx::Row;
    let message_id: String = row.get("message_id");
    let message: Option<(String, String)> =
        sqlx::query_as("SELECT sender, channel_id FROM messages WHERE id = $1")
            .bind(&message_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    match req.action.as_str() {
        "delete_message" => {
            sqlx::query("UPDATE messages SET content = '[deleted]' WHERE id = $1")
                .bind(&message_id)
                .execute(&state.db)
                .await
                .ok();
            crate::routes::messages::reindex_message(&state, &message_id).await;
            if let Some((sender, channel_id)) = &message {
                crate::apps::events::publish_hub_event(
                    &state,
                    "message.deleted_by_moderator",
                    Some(&user.public_key),
                    Some(sender),
                    Some(channel_id),
                    serde_json::json!({ "message_id": message_id, "report_id": report_id }),
                )
                .await;
            }
        }
        "ban_user" => {
            if let Some((sender, _)) = &message {
                crate::routes::moderation::ban_from_report(
                    &state,
                    &user.public_key,
                    sender,
                    &report_id,
                )
                .await?;
            }
        }
        _ => {} // "dismiss" — just update the status below
    }

    sqlx::query(
        "UPDATE message_reports SET status='reviewed', reviewed_by=$1, review_note=$2 WHERE id=$3",
    )
    .bind(&user.public_key)
    .bind(req.note.as_deref())
    .bind(&report_id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))?;

    Ok(StatusCode::OK)
}
