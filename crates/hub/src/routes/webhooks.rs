use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::routes::chat_models::{ChatEvent, MessageResponse, WsServerMessage};
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

pub(crate) fn sha256_hex(data: impl AsRef<[u8]>) -> String {
    hex::encode(Sha256::digest(data))
}

/// Constant-time byte comparison to avoid timing attacks on token comparison.
fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    a.iter()
        .zip(b.iter())
        .fold(0u8, |acc, (x, y)| acc | (x ^ y))
        == 0
}

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct CreateWebhookRequest {
    pub channel_id: String,
    pub display_name: String,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub rate_limit: Option<i64>,
}

#[derive(Serialize)]
pub struct CreateWebhookResponse {
    pub id: String,
    pub webhook_url: String,
    pub display_name: String,
}

#[derive(Serialize)]
pub struct WebhookInfoResponse {
    pub id: String,
    pub display_name: String,
    pub channel_id: String,
    pub channel_name: Option<String>,
    /// Base URL only — the secret token is not recoverable (stored hashed).
    /// Use regenerate to obtain a fresh, working URL.
    pub webhook_url: String,
    pub created_by: String,
    pub created_at: i64,
}

fn new_secret_token() -> String {
    let mut bytes = vec![0u8; 32];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(Deserialize)]
pub struct WebhookPostRequest {
    /// A UUID made by the caller: the same post sent again is stored once.
    #[serde(default)]
    pub id: Option<String>,
    pub content: String,
    #[serde(default)]
    pub username: Option<String>,
    #[serde(default)]
    pub avatar_url: Option<String>,
    #[serde(default)]
    pub embeds: Option<serde_json::Value>,
}

#[derive(Serialize)]
pub struct WebhookPostResponse {
    pub id: String,
}

// ---------------------------------------------------------------------------
// Admin handlers
// ---------------------------------------------------------------------------

/// POST /admin/webhooks — admin creates a webhook for a channel.
pub async fn create_webhook(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateWebhookRequest>,
) -> Result<(StatusCode, Json<CreateWebhookResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::WEBHOOKS_INCOMING_MANAGE)?;

    // Verify channel exists.
    let ch_exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(&req.channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if ch_exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }
    // The webhook posts as its creator's delegate: into a channel they can
    // send to, never one they cannot.
    let ch_perms =
        permissions::channel_permissions(&state.db, &user.public_key, &req.channel_id).await?;
    ch_perms.require(permissions::MESSAGES_READ)?;
    ch_perms.require(permissions::MESSAGES_SEND)?;

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();
    let rate_limit = req.rate_limit.unwrap_or(5);

    // Generate a 32-byte secret token. Only returned here; we store the hash.
    let secret_token = {
        let mut bytes = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    let token_hash = sha256_hex(&secret_token);

    sqlx::query(
        "INSERT INTO webhooks(id, channel_id, secret_token_hash, display_name, avatar_url, created_by_pubkey, rate_limit, active, created_at)
         VALUES($1,$2,$3,$4,$5,$6,$7,TRUE,$8)",
    )
    .bind(&id)
    .bind(&req.channel_id)
    .bind(&token_hash)
    .bind(&req.display_name)
    .bind(&req.avatar_url)
    .bind(&user.public_key)
    .bind(rate_limit)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Create a users row for the webhook identity so message FKs work.
    // Using the webhook id as "public_key" — a known hack but avoids a
    // parallel auth path (documented in apps.md).
    sqlx::query(
        "INSERT INTO users(public_key, display_name, first_seen_at, last_seen_at, approval_status, is_webhook)
         VALUES($1,$2,$3,$4,'approved',TRUE) ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(&id)
    .bind(&req.display_name)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let hub_base = state.public_url().await;

    let webhook_url = format!("{hub_base}/webhooks/{id}/{secret_token}");

    Ok((
        StatusCode::CREATED,
        Json(CreateWebhookResponse {
            id,
            webhook_url,
            display_name: req.display_name,
        }),
    ))
}

/// GET /admin/webhooks — list active webhooks for the hub. The returned
/// `webhook_url` is the base URL without the secret token (which is stored
/// hashed and not recoverable); use regenerate to get a working URL.
pub async fn list_webhooks(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<WebhookInfoResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::WEBHOOKS_INCOMING_MANAGE)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        display_name: String,
        channel_id: String,
        channel_name: Option<String>,
        created_by_pubkey: String,
        created_at: i64,
    }

    let rows = sqlx::query_as::<_, Row>(
        "SELECT w.id, w.display_name, w.channel_id, c.name AS channel_name,
                w.created_by_pubkey, w.created_at
         FROM webhooks w
         LEFT JOIN channels c ON c.id = w.channel_id
         WHERE w.active = TRUE
         ORDER BY w.created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let hub_base = state.public_url().await;
    Ok(Json(
        rows.into_iter()
            .map(|r| WebhookInfoResponse {
                webhook_url: format!("{hub_base}/webhooks/{}", r.id),
                id: r.id,
                display_name: r.display_name,
                channel_id: r.channel_id,
                channel_name: r.channel_name,
                created_by: r.created_by_pubkey,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

/// PATCH /admin/webhooks/:id — rotate the secret token, returning a fresh
/// working URL. Reactivates the webhook if it was deactivated.
pub async fn regenerate_webhook(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(webhook_id): Path<String>,
) -> Result<Json<CreateWebhookResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::WEBHOOKS_INCOMING_MANAGE)?;

    let secret_token = new_secret_token();
    let token_hash = sha256_hex(&secret_token);

    let display_name: Option<String> = sqlx::query_scalar(
        "UPDATE webhooks SET secret_token_hash = $1, active = TRUE
         WHERE id = $2 RETURNING display_name",
    )
    .bind(&token_hash)
    .bind(&webhook_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let display_name =
        display_name.ok_or((StatusCode::NOT_FOUND, "Webhook not found".to_string()))?;

    let hub_base = state.public_url().await;
    let webhook_url = format!("{hub_base}/webhooks/{webhook_id}/{secret_token}");

    Ok(Json(CreateWebhookResponse {
        id: webhook_id,
        webhook_url,
        display_name,
    }))
}

/// DELETE /admin/webhooks/:id — admin deactivates a webhook.
pub async fn delete_webhook(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(webhook_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::WEBHOOKS_INCOMING_MANAGE)?;

    let rows = sqlx::query("UPDATE webhooks SET active = FALSE WHERE id = $1")
        .bind(&webhook_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .rows_affected();

    if rows == 0 {
        return Err((StatusCode::NOT_FOUND, "Webhook not found".to_string()));
    }

    Ok(StatusCode::NO_CONTENT)
}

// ---------------------------------------------------------------------------
// Public inbound webhook handler
// ---------------------------------------------------------------------------

/// POST /webhooks/:id/:token — external service posts a message to a channel.
/// No auth header — the token in the URL is the credential.
pub async fn post_webhook_message(
    State(state): State<Arc<AppState>>,
    Path((webhook_id, token)): Path<(String, String)>,
    Json(req): Json<WebhookPostRequest>,
) -> Result<Json<WebhookPostResponse>, (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = store_webhook_message(state.clone(), webhook_id, token, req, id.clone());
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_webhook_message(
    state: Arc<AppState>,
    webhook_id: String,
    token: String,
    req: WebhookPostRequest,
    msg_id: String,
) -> Result<Json<WebhookPostResponse>, (StatusCode, String)> {
    // Look up webhook.
    #[derive(sqlx::FromRow)]
    struct WebhookRow {
        channel_id: String,
        secret_token_hash: String,
        display_name: String,
        created_by_pubkey: String,
    }

    let webhook = sqlx::query_as::<_, WebhookRow>(
        "SELECT channel_id, secret_token_hash, display_name, created_by_pubkey
         FROM webhooks WHERE id = $1 AND active = TRUE",
    )
    .bind(&webhook_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((
        StatusCode::NOT_FOUND,
        "Webhook not found or inactive".to_string(),
    ))?;

    // Constant-time hash comparison.
    let presented_hash = sha256_hex(token);
    if !constant_time_eq(
        presented_hash.as_bytes(),
        webhook.secret_token_hash.as_bytes(),
    ) {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Invalid webhook token".to_string(),
        ));
    }

    // The URL token is the whole credential. There is no body signature to
    // check: the hub keeps only the token's hash, so it holds no key a sender's
    // HMAC could be verified against, and a header it cannot verify must not
    // look accepted.

    // Checked on every post, not only at creation: a creator who has since
    // lost send in this channel takes their webhook's voice with them.
    let may_send = permissions::channel_permissions(
        &state.db,
        &webhook.created_by_pubkey,
        &webhook.channel_id,
    )
    .await
    .is_ok_and(|p| p.has(permissions::MESSAGES_SEND));
    if !may_send {
        return Err((
            StatusCode::FORBIDDEN,
            "The webhook's creator can no longer post in this channel".to_string(),
        ));
    }

    let stored = sqlx::query_as("SELECT sender, channel_id FROM messages WHERE id = $1")
        .bind(&msg_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, &webhook_id, &webhook.channel_id)? {
        return Ok(Json(WebhookPostResponse { id: msg_id }));
    }

    let content = req.content.trim();
    if content.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "content is required".to_string()));
    }

    let now = crate::auth::handlers::unix_timestamp_ms();

    // The sender identity is the webhook id (which has a users row). A
    // username or avatar_url in the request is a masquerade, stored with the
    // message: it used to reach only the live broadcast, so history showed
    // the webhook's own name, and the avatar was dropped altogether.
    let masquerade = if req.username.is_some() || req.avatar_url.is_some() {
        Some(
            crate::routes::chat_models::Masquerade {
                name: req
                    .username
                    .clone()
                    .unwrap_or_else(|| webhook.display_name.clone()),
                avatar_url: req.avatar_url.clone(),
            }
            .validated()?
            .with_hosted_avatar()
            .await,
        )
    } else {
        None
    };
    let masquerade_json = masquerade
        .as_ref()
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Encode: {e}")))?;

    sqlx::query(
        "INSERT INTO messages(id, channel_id, sender, content, created_at, masquerade)
         VALUES($1,$2,$3,$4,$5,$6)",
    )
    .bind(&msg_id)
    .bind(&webhook.channel_id)
    .bind(&webhook_id)
    .bind(content)
    .bind(now)
    .bind(&masquerade_json)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let message = MessageResponse {
        id: msg_id.clone(),
        channel_id: webhook.channel_id.clone(),
        sender: webhook_id.clone(),
        sender_name: Some(webhook.display_name.clone()),
        content: content.to_string(),
        created_at: now,
        edited_at: None,
        attachments: Vec::new(),
        reactions: Vec::new(),
        reply_to: None,
        visible_to_pubkey: None,
        reply_count: 0,
        // NOTE: WebhookPostRequest.embeds (freeform serde_json::Value) is a
        // separate, deeper gap than the bot-reply embeds fix elsewhere in
        // this change -- it isn't persisted to `messages.embeds` at all
        // (no INSERT column, no type mapping to app_models::Embed). Left
        // untouched here; a real fix needs a decision on schema and format.
        embeds: None,
        game: None,
        components: None,
        masquerade,
        sticker: None,
        poll_id: None,
    };

    {
        let ws_msg = WsServerMessage::ChatMessage {
            channel_id: webhook.channel_id.clone(),
            message: message.clone(),
        };
        let json: Arc<str> = Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
        let _ = state.chat_tx.send((
            ChatEvent::New {
                channel_id: webhook.channel_id,
                message,
            },
            json,
        ));
    }

    Ok(Json(WebhookPostResponse { id: msg_id }))
}
