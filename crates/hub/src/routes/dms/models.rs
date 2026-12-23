use std::collections::HashMap;

use axum::http::StatusCode;

use crate::routes::chat_models::Attachment;
use crate::state::AppState;

/// Namespace of the 1:1 conversation ids, "wavvon/dm/v1" padded.
const DM_ID_NAMESPACE: uuid::Uuid =
    uuid::Uuid::from_u128(0x7761_7676_6f6e_2f64_6d2f_7631_0000_0000);

/// The id of the 1:1 conversation between two identities: a UUID v5 of the
/// two keys in sorted order. Every hub derives the same id, so a home hub
/// that never saw the conversation created carries it under the id its
/// members already hold, and a second conversation with the same person
/// cannot be made (Wavvon-server#695).
pub fn dm_conversation_id(a: &str, b: &str) -> String {
    let (lo, hi) = if a <= b { (a, b) } else { (b, a) };
    uuid::Uuid::new_v5(&DM_ID_NAMESPACE, format!("{lo}\n{hi}").as_bytes()).to_string()
}

/// Whether `id` is a derived 1:1 id (v5) that does not belong to `members`.
/// Older hubs made random (v4) ids, which stay accepted; a v5 id names its
/// two members, so a hub cannot plant a conversation under another pair's id.
pub fn dm_id_mismatch(id: &str, members: &[String]) -> bool {
    let Ok(parsed) = uuid::Uuid::parse_str(id) else {
        return false;
    };
    if parsed.get_version_num() != 5 {
        return false;
    }
    !(members.len() == 2 && dm_conversation_id(&members[0], &members[1]) == id)
}

// ---------------------------------------------------------------------------
// DB row types
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
pub(super) struct ConvRow {
    pub id: String,
    pub conv_type: String,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
pub(super) struct DmMessageRow {
    pub id: String,
    pub conversation_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    pub content: Option<String>,
    pub attachments: Option<String>,
    pub created_at: i64,
    pub is_encrypted: bool,
    pub ciphertext_json: Option<String>,
    /// PostgreSQL EXISTS returns a native bool.
    pub delivery_failed: bool,
}

pub(super) struct ConvMember {
    pub public_key: String,
    pub hub_url: Option<String>,
}

// ---------------------------------------------------------------------------
// Shared helpers
// ---------------------------------------------------------------------------

pub fn parse_dm_attachments(json: Option<String>) -> Vec<Attachment> {
    json.as_deref()
        .filter(|s| !s.is_empty())
        .and_then(|s| serde_json::from_str(s).ok())
        .unwrap_or_default()
}

/// Ensure a user row exists for `public_key` so FKs into the users table hold.
/// For remote users we only know their key; the stub is created with no display name.
pub async fn ensure_user_stub(
    db: &sqlx::PgPool,
    public_key: &str,
    now: i64,
) -> Result<(), (StatusCode, String)> {
    sqlx::query(
        "INSERT INTO users (public_key, display_name, first_seen_at, last_seen_at)
         VALUES ($1, NULL, $2, $3) ON CONFLICT (public_key) DO NOTHING",
    )
    .bind(public_key)
    .bind(now)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(())
}

/// Every member of a conversation, and the name of each one that has one: their
/// name on this hub, else the one their own hub delivered with a message.
pub async fn members_and_names(
    db: &sqlx::PgPool,
    conversation_id: &str,
) -> Result<(Vec<String>, HashMap<String, String>), sqlx::Error> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT cm.public_key, COALESCE(NULLIF(u.display_name, ''), cm.display_name)
         FROM conversation_members cm
         LEFT JOIN users u ON u.public_key = cm.public_key
         WHERE cm.conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_all(db)
    .await?;
    let names = rows
        .iter()
        .filter_map(|(key, name)| Some((key.clone(), name.clone()?)))
        .collect();
    Ok((rows.into_iter().map(|(key, _)| key).collect(), names))
}

pub async fn load_members(
    state: &AppState,
    conversation_id: &str,
) -> Result<Vec<ConvMember>, (StatusCode, String)> {
    let rows: Vec<(String, Option<String>)> = sqlx::query_as(
        "SELECT public_key, hub_url FROM conversation_members WHERE conversation_id = $1",
    )
    .bind(conversation_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(rows
        .into_iter()
        .map(|(pk, url)| ConvMember {
            public_key: pk,
            hub_url: url,
        })
        .collect())
}

use crate::routes::dm_models::ConversationResponse;

pub async fn find_existing_dm(
    state: &AppState,
    user_a: &str,
    user_b: &str,
) -> Result<Option<ConversationResponse>, (StatusCode, String)> {
    let convs: Vec<String> = sqlx::query_scalar(
        "SELECT cm1.conversation_id FROM conversation_members cm1
         INNER JOIN conversation_members cm2 ON cm1.conversation_id = cm2.conversation_id
         INNER JOIN conversations c ON c.id = cm1.conversation_id
         WHERE cm1.public_key = $1 AND cm2.public_key = $2 AND c.conv_type = 'dm'",
    )
    .bind(user_a)
    .bind(user_b)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for conv_id in convs {
        let member_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM conversation_members WHERE conversation_id = $1",
        )
        .bind(&conv_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if member_count == 2 {
            let conv = sqlx::query_as::<_, ConvRow>(
                "SELECT id, conv_type, created_at FROM conversations WHERE id = $1",
            )
            .bind(&conv_id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

            let (_, member_names) = members_and_names(&state.db, &conv.id)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            return Ok(Some(ConversationResponse {
                id: conv.id,
                conv_type: conv.conv_type,
                members: vec![user_a.to_string(), user_b.to_string()],
                member_names,
                created_at: conv.created_at,
                last_activity_at: conv.created_at,
            }));
        }
    }

    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_dm_id_is_the_same_from_either_side_and_names_its_pair() {
        let id = dm_conversation_id("aa", "bb");
        assert_eq!(id, dm_conversation_id("bb", "aa"));
        assert_ne!(id, dm_conversation_id("aa", "cc"));
        assert!(!dm_id_mismatch(&id, &["bb".into(), "aa".into()]));
        assert!(dm_id_mismatch(&id, &["aa".into(), "cc".into()]));
        // A random id from an older hub stays accepted.
        let legacy = uuid::Uuid::new_v4().to_string();
        assert!(!dm_id_mismatch(&legacy, &["aa".into(), "cc".into()]));
    }
}
