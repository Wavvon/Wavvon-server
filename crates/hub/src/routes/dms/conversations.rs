use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;

use crate::auth::middleware::AuthUser;
use crate::routes::dm_models::*;
use crate::routes::paging::PageQuery;
use crate::state::AppState;

use super::models::{
    dm_conversation_id, ensure_user_stub, find_existing_dm, members_and_names, ConvRow,
};

pub async fn create_conversation(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateConversationRequest>,
) -> Result<(StatusCode, Json<ConversationResponse>), (StatusCode, String)> {
    // Direct messages are 1:1 only (decisions.md, "Direct messages are 1:1
    // only").
    if req.members.len() != 1 {
        return Err((
            StatusCode::BAD_REQUEST,
            "A conversation has exactly one other member".to_string(),
        ));
    }
    let conv_type = "dm";

    if let Some(conv) = find_existing_dm(&state, &user.public_key, &req.members[0]).await? {
        // A conversation made without an address for them gets it now. One it
        // has stays: their own hub writes it with each delivery.
        if let Some(hub_url) = req.member_hubs.get(&req.members[0]) {
            sqlx::query(
                "UPDATE conversation_members SET hub_url = $1
                 WHERE conversation_id = $2 AND public_key = $3 AND hub_url IS NULL",
            )
            .bind(hub_url)
            .bind(&conv.id)
            .bind(&req.members[0])
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
        return Ok((StatusCode::OK, Json(conv)));
    }

    let id = dm_conversation_id(&user.public_key, &req.members[0]);
    let now = crate::auth::handlers::unix_timestamp();

    // The id is derived, so a copy may already be here from the other
    // member's hub: creating it again is a no-op.
    sqlx::query(
        "INSERT INTO conversations (id, conv_type, created_at) VALUES ($1, $2, $3)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(&id)
    .bind(conv_type)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Add the creator (always local)
    sqlx::query("INSERT INTO conversation_members (conversation_id, public_key, joined_at, hub_url) VALUES ($1, $2, $3, NULL) ON CONFLICT (conversation_id, public_key) DO NOTHING")
        .bind(&id)
        .bind(&user.public_key)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Add other members with their (optional) delivery hub URL.
    // Remote members may not yet exist in our users table — insert a stub so
    // the FK holds. We only track public_key for these; they never sign in here.
    for member_key in &req.members {
        let hub_url = req.member_hubs.get(member_key).cloned();
        ensure_user_stub(&state.db, member_key, now).await?;
        sqlx::query("INSERT INTO conversation_members (conversation_id, public_key, joined_at, hub_url) VALUES ($1, $2, $3, $4) ON CONFLICT (conversation_id, public_key) DO NOTHING")
            .bind(&id)
            .bind(member_key)
            .bind(now)
            .bind(&hub_url)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let mut all_members = req.members.clone();
    all_members.push(user.public_key.clone());

    // Announce the new conversation so already-connected members' WS
    // connections learn the membership (their `my_conversations` set is a
    // connect-time snapshot otherwise) and clients can show it live.
    let _ = state.dm_tx.send(crate::state::DmEvent::MemberChanged {
        conversation_id: id.clone(),
        actor: user.public_key,
        added: all_members.clone(),
        removed: vec![],
    });

    let (_, member_names) = members_and_names(&state.db, &id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(ConversationResponse {
            id,
            conv_type: conv_type.to_string(),
            members: all_members,
            member_names,
            created_at: now,
            last_activity_at: now,
        }),
    ))
}

// Paged because the loop below runs two queries per conversation — members and
// last activity. Unbounded, that is 2N round-trips for someone with years of
// DM partners; the page size is what bounds it.
pub async fn list_conversations(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<ConversationResponse>>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, ConvRow>(
        "SELECT c.id, c.conv_type, c.created_at
         FROM conversations c
         INNER JOIN conversation_members cm ON c.id = cm.conversation_id
         WHERE cm.public_key = $1
           AND ($2::text IS NULL OR (c.created_at, c.id) <
                ((SELECT created_at FROM conversations WHERE id = $2), $2))
         ORDER BY c.created_at DESC, c.id DESC
         LIMIT $3",
    )
    .bind(&user.public_key)
    .bind(page.cursor())
    .bind(page.limit())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut result = Vec::new();
    for row in rows {
        let (members, member_names) = members_and_names(&state.db, &row.id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        // Last activity = most recent dm_message in this conversation, or
        // the conversation creation time if there are no messages yet.
        let last_msg: Option<i64> = sqlx::query_scalar(
            "SELECT MAX(created_at) FROM dm_messages WHERE conversation_id = $1",
        )
        .bind(&row.id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

        result.push(ConversationResponse {
            id: row.id,
            conv_type: row.conv_type,
            members,
            member_names,
            created_at: row.created_at,
            last_activity_at: last_msg.unwrap_or(row.created_at),
        });
    }

    Ok(Json(result))
}

// GET /conversations/:id — a single conversation the requester is a member
// of. Membership is enforced by the JOIN, so a non-member gets the same 404
// as a nonexistent id (no existence leak). The web client depends on this
// route in its DM send path (member lookup for E2E) and its
// dm_members_changed WS handler.
pub async fn get_conversation(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(conversation_id): Path<String>,
) -> Result<Json<ConversationResponse>, (StatusCode, String)> {
    let row = sqlx::query_as::<_, ConvRow>(
        "SELECT c.id, c.conv_type, c.created_at
         FROM conversations c
         INNER JOIN conversation_members cm ON c.id = cm.conversation_id
         WHERE c.id = $1 AND cm.public_key = $2",
    )
    .bind(&conversation_id)
    .bind(&user.public_key)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Conversation not found".to_string()))?;

    let (members, member_names) = members_and_names(&state.db, &row.id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let last_msg: Option<i64> =
        sqlx::query_scalar("SELECT MAX(created_at) FROM dm_messages WHERE conversation_id = $1")
            .bind(&row.id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();

    Ok(Json(ConversationResponse {
        id: row.id,
        conv_type: row.conv_type,
        members,
        member_names,
        created_at: row.created_at,
        last_activity_at: last_msg.unwrap_or(row.created_at),
    }))
}
