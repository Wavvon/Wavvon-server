use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::routes::chat_models::{ChatEvent, MessageResponse, WsServerMessage};
use crate::routes::paging::PageQuery;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Request / response types
// ---------------------------------------------------------------------------

#[derive(Deserialize, Serialize)]
pub struct PollOption {
    pub id: String,
    pub text: String,
}

#[derive(Deserialize, Serialize)]
pub struct CreatePollRequest {
    /// The id the client made for this one, a UUID the hub adopts: the same
    /// request sent again answers with what is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub question: String,
    pub options: Vec<PollOption>,
    #[serde(default)]
    pub ends_at: Option<i64>,
    #[serde(default)]
    pub max_choices: Option<i64>,
}

#[derive(Deserialize, Serialize)]
pub struct VoteRequest {
    pub option_ids: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct PollResponse {
    pub id: String,
    pub channel_id: String,
    pub creator_pubkey: String,
    pub question: String,
    /// JSON-encoded Vec<PollOption> as stored. On the wire it is an array
    /// (Wavvon-server#718); a hub before 0.13 sent the string, which is still
    /// read here because a peer hub relays this type.
    #[serde(
        serialize_with = "options_as_array",
        deserialize_with = "options_from_either"
    )]
    pub options: String,
    pub ends_at: Option<i64>,
    pub max_choices: i64,
    pub created_at: i64,
}

fn options_as_array<S: serde::Serializer>(stored: &str, s: S) -> Result<S::Ok, S::Error> {
    let options: Vec<PollOption> = serde_json::from_str(stored).unwrap_or_default();
    options.serialize(s)
}

fn options_from_either<'de, D: serde::Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    match serde_json::Value::deserialize(d)? {
        serde_json::Value::String(stored) => Ok(stored),
        list @ serde_json::Value::Array(_) => {
            let options: Vec<PollOption> =
                serde_json::from_value(list).map_err(serde::de::Error::custom)?;
            serde_json::to_string(&options).map_err(serde::de::Error::custom)
        }
        _ => Err(serde::de::Error::custom(
            "poll options: neither a list nor a string",
        )),
    }
}

#[derive(Serialize)]
pub struct PollWithTotals {
    #[serde(flatten)]
    pub poll: PollResponse,
    /// option_id → vote count
    pub totals: HashMap<String, i64>,
    /// The calling user's current vote (option_ids), if any.
    pub your_vote: Option<Vec<String>>,
}

/// Poll option shape used by the channel poll listing, matching the web
/// client's `Poll`/`PollOption` types (`clients/apps/web/src/types.ts`)
/// byte-for-byte so `getPolls()` can cast the response directly.
#[derive(Serialize, Deserialize)]
pub struct PollOptionOut {
    pub id: String,
    pub text: String,
    pub vote_count: i64,
    pub voted: bool,
}

/// Poll shape returned by `GET /channels/:channel_id/polls`. Unlike
/// `PollWithTotals` (used by `GET /polls/:poll_id`), this flattens vote
/// totals and the caller's own vote directly into each option, matching
/// the client's `Poll` interface exactly.
#[derive(Serialize, Deserialize)]
pub struct PollListItem {
    pub id: String,
    pub channel_id: String,
    pub question: String,
    pub options: Vec<PollOptionOut>,
    pub total_votes: i64,
    pub created_by: String,
    pub created_at: i64,
    pub ends_at: Option<i64>,
    pub is_deleted: bool,
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Aggregate vote counts across all voters for a poll.
async fn load_poll_totals(
    db: &sqlx::PgPool,
    poll_id: &str,
) -> Result<HashMap<String, i64>, (StatusCode, String)> {
    let rows: Vec<String> =
        sqlx::query_scalar("SELECT option_ids FROM poll_votes WHERE poll_id = $1")
            .bind(poll_id)
            .fetch_all(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut totals: HashMap<String, i64> = HashMap::new();
    for row in rows {
        let ids: Vec<String> = serde_json::from_str(&row).unwrap_or_default();
        for id in ids {
            *totals.entry(id).or_insert(0) += 1;
        }
    }
    Ok(totals)
}

/// Insert a card message for the poll into the channel and broadcast via WS.
/// `sender` has a users row here (a member, or the relaying peer hub). `now` is
/// the poll's own time, in milliseconds: clients pair the card with it.
async fn post_poll_card(
    state: &AppState,
    channel_id: &str,
    sender: &str,
    label: Option<&str>,
    poll: &PollResponse,
    now: i64,
) -> Result<(), (StatusCode, String)> {
    let content = format!("{}**Poll:** {}", label.unwrap_or(""), poll.question);
    let msg_id = Uuid::new_v4().to_string();

    sqlx::query(
        "INSERT INTO messages (id, channel_id, sender, content, created_at, poll_id) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&msg_id)
    .bind(channel_id)
    .bind(sender)
    .bind(&content)
    .bind(now)
    .bind(&poll.id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let message = MessageResponse {
        id: msg_id,
        channel_id: channel_id.to_string(),
        sender: sender.to_string(),
        sender_name: None,
        content,
        created_at: now,
        edited_at: None,
        attachments: Vec::new(),
        reactions: Vec::new(),
        reply_to: None,
        visible_to_pubkey: None,
        reply_count: 0,
        embeds: None,
        game: None,
        masquerade: None,
        sticker: None,
        components: None,
        poll_id: Some(poll.id.clone()),
    };

    let ws_msg = WsServerMessage::ChatMessage {
        channel_id: channel_id.to_string(),
        message: message.clone(),
    };
    let json: Arc<str> = Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state.chat_tx.send((
        ChatEvent::New {
            channel_id: channel_id.to_string(),
            message,
        },
        json,
    ));

    Ok(())
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// POST /channels/:channel_id/polls
pub async fn create_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<CreatePollRequest>,
) -> Result<(StatusCode, Json<PollResponse>), (StatusCode, String)> {
    // A poll posts a card into the channel: the channel's own send
    // permission applies, so a read-only channel stays read-only.
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::MESSAGES_SEND)?;
    let poll = insert_poll(
        &state,
        &channel_id,
        &user.public_key,
        &user.public_key,
        None,
        req,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(poll)))
}

/// Stores a poll by `creator` (whose permission the caller checked) and posts
/// its card into the channel as `card_sender`. Shared by a member's own
/// request and one an allied hub relays for its member: that member has no
/// users row here, so the card goes out under the relaying hub, headed by the
/// member's name as that hub gave it (`card_label`), as an alliance message is.
pub(crate) async fn insert_poll(
    state: &Arc<AppState>,
    channel_id: &str,
    creator: &str,
    card_sender: &str,
    card_label: Option<&str>,
    req: CreatePollRequest,
) -> Result<PollResponse, (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = {
        let (state, id) = (state.clone(), id.clone());
        let (channel_id, creator) = (channel_id.to_string(), creator.to_string());
        let card_sender = card_sender.to_string();
        let card_label = card_label.map(str::to_string);
        async move {
            let label = card_label.as_deref();
            store_poll(&state, id, &channel_id, &creator, &card_sender, label, req).await
        }
    };
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_poll(
    state: &AppState,
    id: String,
    channel_id: &str,
    creator: &str,
    card_sender: &str,
    card_label: Option<&str>,
    req: CreatePollRequest,
) -> Result<PollResponse, (StatusCode, String)> {
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    let stored: Option<PollResponse> = sqlx::query_as(
        "SELECT id, channel_id, creator_pubkey, question, options, ends_at, max_choices, created_at
         FROM polls WHERE id = $1",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if let Some(poll) = stored {
        let row = Some((poll.creator_pubkey.clone(), poll.channel_id.clone()));
        crate::idempotent::is_repeat(row, creator, channel_id)?;
        return Ok(poll);
    }

    if req.question.trim().is_empty() {
        return Err((StatusCode::BAD_REQUEST, "question is required".to_string()));
    }
    if req.options.len() < 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "at least 2 options required".to_string(),
        ));
    }

    let now_ms = crate::auth::handlers::unix_timestamp_ms();
    let now = now_ms / 1000;
    let max_choices = req.max_choices.unwrap_or(1).max(1);
    let options_json = serde_json::to_string(
        &req.options
            .iter()
            .map(|o| serde_json::json!({ "id": o.id, "text": o.text }))
            .collect::<Vec<_>>(),
    )
    .map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Encode error: {e}"),
        )
    })?;

    sqlx::query(
        "INSERT INTO polls (id, channel_id, creator_pubkey, question, options, ends_at, max_choices, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(channel_id)
    .bind(creator)
    .bind(&req.question)
    .bind(&options_json)
    .bind(req.ends_at)
    .bind(max_choices)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let poll = PollResponse {
        id,
        channel_id: channel_id.to_string(),
        creator_pubkey: creator.to_string(),
        question: req.question,
        options: options_json,
        ends_at: req.ends_at,
        max_choices,
        created_at: now,
    };

    post_poll_card(state, channel_id, card_sender, card_label, &poll, now_ms).await?;
    Ok(poll)
}

/// GET /channels/:channel_id/polls
///
/// Returns every poll on the channel, newest first, in the flattened shape
/// the web client's `getPolls()` expects (vote totals and the caller's own
/// vote already merged into each option). Gated behind the same effective
/// MESSAGES_READ permission as message history and pinned messages (§3.5).
pub async fn list_polls(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<PollListItem>>, (StatusCode, String)> {
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::MESSAGES_READ)?;
    polls_page(&state, &channel_id, &user.public_key, &page)
        .await
        .map(Json)
}

/// A page of the channel's polls as `viewer` sees them (their own vote
/// marked). The caller checked that `viewer` may read the channel.
pub(crate) async fn polls_page(
    state: &AppState,
    channel_id: &str,
    viewer: &str,
    page: &PageQuery,
) -> Result<Vec<PollListItem>, (StatusCode, String)> {
    let polls: Vec<PollResponse> = sqlx::query_as(
        "SELECT id, channel_id, creator_pubkey, question, options, ends_at, max_choices, created_at
         FROM polls WHERE channel_id = $1
           AND ($2::text IS NULL OR (created_at, id) <
                ((SELECT created_at FROM polls WHERE id = $2), $2))
         ORDER BY created_at DESC, id DESC
         LIMIT $3",
    )
    .bind(channel_id)
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut out = Vec::with_capacity(polls.len());
    for poll in polls {
        let totals = load_poll_totals(&state.db, &poll.id).await?;

        let your_vote_raw: Option<String> = sqlx::query_scalar(
            "SELECT option_ids FROM poll_votes WHERE poll_id = $1 AND user_pubkey = $2",
        )
        .bind(&poll.id)
        .bind(viewer)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        let your_vote: Vec<String> = your_vote_raw
            .and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok())
            .unwrap_or_default();

        let options: Vec<PollOption> = serde_json::from_str(&poll.options).unwrap_or_default();
        let total_votes: i64 = totals.values().sum();
        let options_out = options
            .into_iter()
            .map(|o| PollOptionOut {
                vote_count: totals.get(&o.id).copied().unwrap_or(0),
                voted: your_vote.contains(&o.id),
                id: o.id,
                text: o.text,
            })
            .collect();

        out.push(PollListItem {
            id: poll.id,
            channel_id: poll.channel_id,
            question: poll.question,
            options: options_out,
            total_votes,
            created_by: poll.creator_pubkey,
            created_at: poll.created_at,
            ends_at: poll.ends_at,
            is_deleted: false,
        });
    }

    Ok(out)
}

/// GET /polls/:poll_id
pub async fn get_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(poll_id): Path<String>,
) -> Result<Json<PollWithTotals>, (StatusCode, String)> {
    let poll: Option<PollResponse> = sqlx::query_as(
        "SELECT id, channel_id, creator_pubkey, question, options, ends_at, max_choices, created_at
         FROM polls WHERE id = $1",
    )
    .bind(&poll_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let poll = poll.ok_or((StatusCode::NOT_FOUND, "Poll not found".to_string()))?;
    require_poll_readable(&state, &user.public_key, &poll.channel_id).await?;

    let totals = load_poll_totals(&state.db, &poll_id).await?;

    let your_vote_raw: Option<String> = sqlx::query_scalar(
        "SELECT option_ids FROM poll_votes WHERE poll_id = $1 AND user_pubkey = $2",
    )
    .bind(&poll_id)
    .bind(&user.public_key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let your_vote = your_vote_raw.and_then(|s| serde_json::from_str::<Vec<String>>(&s).ok());

    Ok(Json(PollWithTotals {
        poll,
        totals,
        your_vote,
    }))
}

/// A poll in a channel the caller cannot read answers like one that does not
/// exist: the id alone must not confirm it, nor carry a vote into it.
async fn require_poll_readable(
    state: &AppState,
    public_key: &str,
    channel_id: &str,
) -> Result<(), (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, public_key, channel_id).await?;
    if perms.has(permissions::MESSAGES_READ) {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "Poll not found".to_string()))
    }
}

/// POST /polls/:poll_id/vote
pub async fn vote_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(poll_id): Path<String>,
    Json(req): Json<VoteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let poll: Option<(String, i64, Option<i64>)> =
        sqlx::query_as("SELECT channel_id, max_choices, ends_at FROM polls WHERE id = $1")
            .bind(&poll_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (channel_id, _, _) = poll.ok_or((StatusCode::NOT_FOUND, "Poll not found".to_string()))?;
    require_poll_readable(&state, &user.public_key, &channel_id).await?;
    record_vote(&state, &poll_id, &user.public_key, req).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// The channel a poll is in, or 404.
pub(crate) async fn poll_channel(
    state: &AppState,
    poll_id: &str,
) -> Result<String, (StatusCode, String)> {
    sqlx::query_scalar("SELECT channel_id FROM polls WHERE id = $1")
        .bind(poll_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .ok_or((StatusCode::NOT_FOUND, "Poll not found".to_string()))
}

/// Records `voter`'s choice (replacing an earlier one) and broadcasts the new
/// totals. The caller checked that `voter` may read the poll's channel.
pub(crate) async fn record_vote(
    state: &AppState,
    poll_id: &str,
    voter: &str,
    req: VoteRequest,
) -> Result<(), (StatusCode, String)> {
    let poll: Option<(String, i64, Option<i64>)> =
        sqlx::query_as("SELECT channel_id, max_choices, ends_at FROM polls WHERE id = $1")
            .bind(poll_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let (channel_id, max_choices, ends_at) =
        poll.ok_or((StatusCode::NOT_FOUND, "Poll not found".to_string()))?;

    // Closed poll check.
    if let Some(end) = ends_at {
        if crate::auth::handlers::unix_timestamp() > end {
            return Err((StatusCode::GONE, "Poll has ended".to_string()));
        }
    }

    if req.option_ids.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "option_ids must not be empty".to_string(),
        ));
    }
    if req.option_ids.len() as i64 > max_choices {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("too many choices; max is {max_choices}"),
        ));
    }

    let option_ids_json = serde_json::to_string(&req.option_ids).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("Encode error: {e}"),
        )
    })?;

    sqlx::query(
        "INSERT INTO poll_votes (poll_id, user_pubkey, option_ids)
         VALUES ($1, $2, $3)
         ON CONFLICT(poll_id, user_pubkey) DO UPDATE SET option_ids = excluded.option_ids",
    )
    .bind(poll_id)
    .bind(voter)
    .bind(&option_ids_json)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Broadcast updated totals over WS.
    let totals = load_poll_totals(&state.db, poll_id).await?;
    {
        let ws_msg = WsServerMessage::PollVoteUpdated {
            channel_id: channel_id.clone(),
            poll_id: poll_id.to_string(),
            totals: totals.clone(),
        };
        let json: Arc<str> = Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
        let _ = state.chat_tx.send((ChatEvent::Poll { channel_id }, json));
    }

    Ok(())
}

/// DELETE /polls/:poll_id
pub async fn delete_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(poll_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let row: Option<(String, String)> =
        sqlx::query_as("SELECT creator_pubkey, channel_id FROM polls WHERE id = $1")
            .bind(&poll_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (creator, channel_id) = row.ok_or((StatusCode::NOT_FOUND, "Poll not found".to_string()))?;

    if creator != user.public_key {
        let perms =
            permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
        perms.require(permissions::MESSAGES_MANAGE)?;
    }

    sqlx::query("DELETE FROM polls WHERE id = $1")
        .bind(&poll_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let ws_msg = WsServerMessage::PollDeleted {
        channel_id: channel_id.clone(),
        poll_id,
    };
    let json: Arc<str> = Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state.chat_tx.send((ChatEvent::Poll { channel_id }, json));

    Ok(StatusCode::NO_CONTENT)
}

#[cfg(test)]
mod options_wire_tests {
    use super::PollResponse;

    fn poll(options: serde_json::Value) -> serde_json::Value {
        serde_json::json!({
            "id": "p", "channel_id": "c", "creator_pubkey": "k", "question": "q",
            "options": options, "ends_at": null, "max_choices": 1, "created_at": 1,
        })
    }

    #[test]
    fn an_older_hubs_string_and_a_newer_hubs_list_read_the_same() {
        let list = serde_json::json!([{ "id": "a", "text": "A" }]);
        let old: PollResponse = serde_json::from_value(poll(list.to_string().into())).unwrap();
        let new: PollResponse = serde_json::from_value(poll(list.clone())).unwrap();
        assert_eq!(old.options, new.options);
        assert_eq!(serde_json::to_value(&new).unwrap()["options"], list);
    }
}
