use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use uuid::Uuid;

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::permissions;
use crate::routes::chat_models::ChatEvent;
use crate::routes::post_models::{
    post_to_summary, reply_to_view, CreatePostRequest, CreateReplyRequest, CreateTagRequest,
    EditPostRequest, EditReplyRequest, EditTagRequest, FederatedCreatePostRequest,
    FederatedCreateReplyRequest, FederatedReactionRequest, FederatedRetractRequest, ForumTag,
    PostDetail, PostListParams, PostRow, PostSearchHit, PostSummary, ReactionCount,
    ReplyListParams, ReplyRow, ReplyView, SearchParams, TagRef,
};
use crate::state::AppState;

// ── Guard helper ─────────────────────────────────────────────────────────────

/// Load a channel row and verify it is a forum channel.
async fn require_forum_channel(
    db: &sqlx::PgPool,
    channel_id: &str,
) -> Result<(), (StatusCode, String)> {
    let row: Option<(bool, String)> =
        sqlx::query_as("SELECT is_category, channel_type FROM channels WHERE id = $1")
            .bind(channel_id)
            .fetch_optional(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    match row {
        None => Err((StatusCode::NOT_FOUND, "channel_not_found".to_string())),
        Some((true, _)) => Err((StatusCode::NOT_FOUND, "not_a_forum".to_string())),
        Some((_, t)) if t != "forum" => Err((StatusCode::CONFLICT, "not_a_forum".to_string())),
        _ => Ok(()),
    }
}

/// `require_forum_channel`, plus `messages.read` there (§3.5). For the
/// routes that otherwise checked only the channel type: search, tags, read
/// markers and reactions all expose or act on a forum's content.
async fn require_forum_read(
    db: &sqlx::PgPool,
    public_key: &str,
    channel_id: &str,
) -> Result<(), (StatusCode, String)> {
    require_forum_channel(db, channel_id).await?;
    permissions::channel_permissions(db, public_key, channel_id)
        .await?
        .require(permissions::MESSAGES_READ)
}

/// Load a post by id, verifying it belongs to the given channel.
async fn require_post(
    db: &sqlx::PgPool,
    channel_id: &str,
    post_id: &str,
) -> Result<PostRow, (StatusCode, String)> {
    let row = sqlx::query_as::<_, PostRow>(
        "SELECT id, channel_id, author_pubkey, title, body,
                created_at, edited_at, is_pinned, is_locked,
                reply_count, last_activity_at, deleted_at,
                author_hub
         FROM posts WHERE id = $1",
    )
    .bind(post_id)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "post_not_found".to_string()))?;

    if row.channel_id != channel_id {
        return Err((StatusCode::NOT_FOUND, "post_not_found".to_string()));
    }
    Ok(row)
}

/// Load a reply by id, verifying it belongs to the given post.
async fn require_reply(
    db: &sqlx::PgPool,
    post_id: &str,
    reply_id: &str,
) -> Result<ReplyRow, (StatusCode, String)> {
    let row = sqlx::query_as::<_, ReplyRow>(
        "SELECT id, post_id, author_pubkey, body,
                created_at, edited_at, reply_to_id, deleted_at,
                author_hub
         FROM post_replies WHERE id = $1",
    )
    .bind(reply_id)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "reply_not_found".to_string()))?;

    if row.post_id != post_id {
        return Err((StatusCode::NOT_FOUND, "reply_not_found".to_string()));
    }
    Ok(row)
}

/// Broadcast a forum event over the chat channel so WS subscribers receive it.
fn broadcast_forum_event(state: &AppState, channel_id: &str, event: serde_json::Value) {
    use crate::routes::chat_models::WsServerMessage;
    let ws_msg = WsServerMessage::ForumEvent {
        channel_id: channel_id.to_string(),
        event,
    };
    if let Ok(json) = serde_json::to_string(&ws_msg) {
        let json: Arc<str> = Arc::from(json.as_str());
        let _ = state.chat_tx.send((
            ChatEvent::Forum {
                channel_id: channel_id.to_string(),
            },
            json,
        ));
    }
}

// ── Reaction helpers ─────────────────────────────────────────────────────────

/// Load aggregated reaction counts for a post, with `me` set for the viewer.
async fn load_post_reactions(db: &sqlx::PgPool, post_id: &str, viewer: &str) -> Vec<ReactionCount> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT emoji, COUNT(*) as cnt,
                MAX(CASE WHEN user_key = $1 THEN 1 ELSE 0 END)::BIGINT as mine
         FROM post_reactions
         WHERE post_id = $2
         GROUP BY emoji
         ORDER BY MIN(created_at) ASC",
    )
    .bind(viewer)
    .bind(post_id)
    .fetch_all(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("load_post_reactions failed for {post_id}: {e}");
        Vec::new()
    });

    rows.into_iter()
        .map(|(emoji, count, mine)| ReactionCount {
            emoji,
            count,
            me: mine != 0,
        })
        .collect()
}

/// Load aggregated reaction counts for a reply, with `me` set for the viewer.
async fn load_reply_reactions(
    db: &sqlx::PgPool,
    reply_id: &str,
    viewer: &str,
) -> Vec<ReactionCount> {
    let rows: Vec<(String, i64, i64)> = sqlx::query_as(
        "SELECT emoji, COUNT(*) as cnt,
                MAX(CASE WHEN user_key = $1 THEN 1 ELSE 0 END)::BIGINT as mine
         FROM reply_reactions
         WHERE reply_id = $2
         GROUP BY emoji
         ORDER BY MIN(created_at) ASC",
    )
    .bind(viewer)
    .bind(reply_id)
    .fetch_all(db)
    .await
    .unwrap_or_else(|e| {
        tracing::warn!("load_reply_reactions failed for {reply_id}: {e}");
        Vec::new()
    });

    rows.into_iter()
        .map(|(emoji, count, mine)| ReactionCount {
            emoji,
            count,
            me: mine != 0,
        })
        .collect()
}

// ── Tag helpers (forum.md §10) ───────────────────────────────────────────────

/// Load tag refs for a single post. Used by the single-post write paths
/// (create/edit/get); the list route uses the batched variant below to stay
/// at one query per page.
async fn load_post_tags(db: &sqlx::PgPool, post_id: &str) -> Vec<TagRef> {
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT ft.id, ft.label, ft.color
         FROM post_tags pt JOIN forum_tags ft ON ft.id = pt.tag_id
         WHERE pt.post_id = $1
         ORDER BY ft.position, ft.created_at",
    )
    .bind(post_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();

    rows.into_iter()
        .map(|(id, label, color)| TagRef { id, label, color })
        .collect()
}

/// Batched variant of [`load_post_tags`]: one query for every post in a page
/// (forum.md §10.2 "one batched query over the page, not N+1").
async fn batch_load_post_tags(
    db: &sqlx::PgPool,
    post_ids: &[String],
) -> std::collections::HashMap<String, Vec<TagRef>> {
    if post_ids.is_empty() {
        return std::collections::HashMap::new();
    }
    let rows: Vec<(String, String, String, Option<String>)> = sqlx::query_as(
        "SELECT pt.post_id, ft.id, ft.label, ft.color
         FROM post_tags pt JOIN forum_tags ft ON ft.id = pt.tag_id
         WHERE pt.post_id = ANY($1)
         ORDER BY ft.position, ft.created_at",
    )
    .bind(post_ids)
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let mut map: std::collections::HashMap<String, Vec<TagRef>> = std::collections::HashMap::new();
    for (post_id, id, label, color) in rows {
        map.entry(post_id)
            .or_default()
            .push(TagRef { id, label, color });
    }
    map
}

/// Validate a hex color string (`#RRGGBB`), if present. Empty string is
/// treated the same as absent (clears to no color).
fn validate_tag_color(color: Option<&str>) -> Result<Option<String>, (StatusCode, String)> {
    match color {
        None => Ok(None),
        Some(c) if c.trim().is_empty() => Ok(None),
        Some(c) => {
            let bytes = c.as_bytes();
            let valid = bytes.len() == 7
                && bytes[0] == b'#'
                && bytes[1..].iter().all(u8::is_ascii_hexdigit);
            if valid {
                Ok(Some(c.to_string()))
            } else {
                Err((
                    StatusCode::BAD_REQUEST,
                    "color must be a #RRGGBB hex value".to_string(),
                ))
            }
        }
    }
}

/// Validate `tag_ids` against the channel's tag set: dedupe, cap at 5,
/// every id must belong to this channel, and (when `require_tag`) at least
/// one must be present. Returns the deduped list to actually assign.
/// `require_tag` is always checked on create; on edit the caller only
/// invokes this when `tag_ids` was actually provided (omitted = unchanged,
/// never re-validated against the require-tag rule).
async fn validate_post_tags(
    db: &sqlx::PgPool,
    channel_id: &str,
    tag_ids: &[String],
    require_tag: bool,
) -> Result<Vec<String>, (StatusCode, String)> {
    let mut seen = std::collections::HashSet::new();
    let deduped: Vec<String> = tag_ids
        .iter()
        .filter(|id| seen.insert((*id).clone()))
        .cloned()
        .collect();

    if deduped.len() > 5 {
        return Err((
            StatusCode::BAD_REQUEST,
            "a post may carry at most 5 tags".to_string(),
        ));
    }
    if require_tag && deduped.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "forum_require_tag".to_string()));
    }
    if deduped.is_empty() {
        return Ok(deduped);
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM forum_tags WHERE channel_id = $1 AND id = ANY($2)",
    )
    .bind(channel_id)
    .bind(&deduped)
    .fetch_one(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if count as usize != deduped.len() {
        return Err((StatusCode::BAD_REQUEST, "tag_id_not_in_channel".to_string()));
    }
    Ok(deduped)
}

// ── GET /channels/:cid/posts ─────────────────────────────────────────────────

pub async fn list_posts(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Query(params): Query<PostListParams>,
) -> Result<Json<Vec<PostSummary>>, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    list_posts_with(state, user, channel_id, params, perms).await
}

/// `list_posts` with the caller's permissions supplied: a federating peer
/// holds no role here, so the alliance route passes the `everyone` floor.
pub async fn list_posts_with(
    state: Arc<AppState>,
    user: AuthUser,
    channel_id: String,
    params: PostListParams,
    perms: permissions::UserPermissions,
) -> Result<Json<Vec<PostSummary>>, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;
    // Read-gating (§3.5), same as message history.
    perms.require(permissions::MESSAGES_READ)?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);

    let limit = params.limit.unwrap_or(50).clamp(1, 100);

    // Built with QueryBuilder rather than two static strings x a tag branch
    // (forum.md §10.2 tag filter) -- avoids a 2x2 combinatorial blowup of
    // near-identical SQL for cursor x tag-filter.
    let mut qb = sqlx::QueryBuilder::new(
        "SELECT id, channel_id, author_pubkey, title, body,
                created_at, edited_at, is_pinned, is_locked,
                reply_count, last_activity_at, deleted_at,
                author_hub
         FROM posts
         WHERE channel_id = ",
    );
    qb.push_bind(&channel_id);
    qb.push(" AND deleted_at IS NULL");

    if let Some(tag_id) = &params.tag {
        qb.push(
            " AND EXISTS (SELECT 1 FROM post_tags pt WHERE pt.post_id = posts.id AND pt.tag_id = ",
        );
        qb.push_bind(tag_id);
        qb.push(")");
    }

    // The cursor is the previous page's last post; the comparison covers the
    // whole sort key, pin included, so a pinned post never repeats or skips.
    if let Some(cursor) = &params.cursor {
        qb.push(" AND (is_pinned, last_activity_at, id) < (SELECT is_pinned, last_activity_at, id FROM posts WHERE id = ");
        qb.push_bind(cursor);
        qb.push(")");
    }

    qb.push(" ORDER BY is_pinned DESC, last_activity_at DESC, id DESC LIMIT ");
    qb.push_bind(limit);

    let rows: Vec<PostRow> = qb
        .build_query_as()
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Populate unread_reply_count, reactions, and tags for each post. Tags
    // are batched (one query for the whole page); reactions still fetch
    // per-post (pre-existing behavior, unchanged here).
    let post_ids: Vec<String> = rows.iter().map(|r| r.id.clone()).collect();
    let mut tags_by_post = batch_load_post_tags(&state.db, &post_ids).await;
    let mut attachments_by_post =
        crate::attachments::load(&state.db, crate::attachments::Owner::Post, &post_ids).await?;

    let mut posts: Vec<_> = Vec::with_capacity(rows.len());
    for row in &rows {
        let reactions = load_post_reactions(&state.db, &row.id, &user.public_key).await;
        let tags = tags_by_post.remove(&row.id).unwrap_or_default();
        let attachments = attachments_by_post.remove(&row.id).unwrap_or_default();
        let mut summary = post_to_summary(row, can_moderate, reactions, tags, attachments);

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM post_replies
             WHERE post_id = $1 AND created_at > COALESCE(
                 (SELECT read_at FROM post_reads WHERE user_pubkey = $2 AND post_id = $3),
                 0
             )",
        )
        .bind(&row.id)
        .bind(&user.public_key)
        .bind(&row.id)
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        summary.unread_reply_count = Some(count);

        posts.push(summary);
    }

    Ok(Json(posts))
}

// ── POST /channels/:cid/posts ────────────────────────────────────────────────

async fn created_post(
    state: &AppState,
    channel_id: &str,
    id: &str,
    viewer: &str,
    perms: &permissions::UserPermissions,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    let row = require_post(&state.db, channel_id, id).await?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);
    let reactions = load_post_reactions(&state.db, id, viewer).await;
    let tags = load_post_tags(&state.db, id).await;
    let attachments =
        crate::attachments::load_one(&state.db, crate::attachments::Owner::Post, id).await?;
    let summary = post_to_summary(&row, can_moderate, reactions, tags, attachments);
    let detail = PostDetail {
        body: Some(row.body.clone()),
        replies: Vec::new(),
        reply_cursor: None,
        summary,
    };
    Ok((StatusCode::CREATED, Json(detail)))
}

pub async fn create_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<CreatePostRequest>,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = store_post(state.clone(), user, channel_id, req, id.clone());
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_post(
    state: Arc<AppState>,
    user: AuthUser,
    channel_id: String,
    req: CreatePostRequest,
    id: String,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_CREATE)?;
    let stored = sqlx::query_as("SELECT author_pubkey, channel_id FROM posts WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, &user.public_key, &channel_id)? {
        return created_post(&state, &channel_id, &id, &user.public_key, &perms).await;
    }
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;

    let title = req.title.trim().to_string();
    let body = req.body.trim().to_string();
    if title.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "title_required".to_string()));
    }
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "body_required".to_string()));
    }

    // Tags (forum.md §10.2): forum_require_tag always applies on create.
    let require_tag: bool =
        sqlx::query_scalar("SELECT forum_require_tag FROM channels WHERE id = $1")
            .bind(&channel_id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let requested_tags = req.tag_ids.clone().unwrap_or_default();
    let tag_ids = validate_post_tags(&state.db, &channel_id, &requested_tags, require_tag).await?;

    crate::attachments::reject_legacy(req.attachments.as_ref().is_some_and(|a| !a.is_empty()))?;
    crate::attachments::check_ids(
        &state.db,
        &req.attachment_ids,
        &user.public_key,
        &channel_id,
    )
    .await?;

    let now = unix_timestamp();

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query(
        "INSERT INTO posts (id, channel_id, author_pubkey, title, body, created_at, last_activity_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(&channel_id)
    .bind(&user.public_key)
    .bind(&title)
    .bind(&body)
    .bind(now)
    .bind(now)
    .execute(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::link(
        &mut tx,
        crate::attachments::Owner::Post,
        &id,
        &req.attachment_ids,
    )
    .await?;

    for tag_id in &tag_ids {
        sqlx::query("INSERT INTO post_tags (post_id, tag_id) VALUES ($1, $2)")
            .bind(&id)
            .bind(tag_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_created",
            "channel_id": channel_id,
            "post_id": id,
        }),
    );

    created_post(&state, &channel_id, &id, &user.public_key, &perms).await
}

// ── GET /channels/:cid/posts/:pid ───────────────────────────────────────────

pub async fn get_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
    Query(params): Query<ReplyListParams>,
) -> Result<Json<PostDetail>, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    get_post_with(state, user, channel_id, post_id, params, perms).await
}

/// `get_post` with the caller's permissions supplied; see `list_posts_with`.
pub async fn get_post_with(
    state: Arc<AppState>,
    user: AuthUser,
    channel_id: String,
    post_id: String,
    params: ReplyListParams,
    perms: permissions::UserPermissions,
) -> Result<Json<PostDetail>, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;
    perms.require(permissions::MESSAGES_READ)?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    let reactions = load_post_reactions(&state.db, &post_id, &user.public_key).await;
    let tags = load_post_tags(&state.db, &post_id).await;
    let attachments =
        crate::attachments::load_one(&state.db, crate::attachments::Owner::Post, &post_id).await?;
    let mut summary = post_to_summary(&row, can_moderate, reactions, tags, attachments);

    // Populate unread_reply_count using the caller's read cursor.
    let unread: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM post_replies
         WHERE post_id = $1 AND created_at > COALESCE(
             (SELECT read_at FROM post_reads WHERE user_pubkey = $2 AND post_id = $3),
             0
         )",
    )
    .bind(&post_id)
    .bind(&user.public_key)
    .bind(&post_id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    summary.unread_reply_count = Some(unread);

    let limit = params.limit.unwrap_or(50).clamp(1, 100);

    let reply_rows: Vec<ReplyRow> = if let Some(after_id) = &params.after {
        sqlx::query_as::<_, ReplyRow>(
            "SELECT id, post_id, author_pubkey, body, created_at, edited_at, reply_to_id, deleted_at,
                    author_hub
             FROM post_replies
             WHERE post_id = $1
               -- The cursor is the same tuple the page is ordered by: created_at
               -- alone has one-second resolution and skipped same-second replies.
               AND (created_at, id) > (SELECT created_at, id FROM post_replies WHERE id = $2)
             ORDER BY created_at ASC, id ASC
             LIMIT $3",
        )
        .bind(&post_id)
        .bind(after_id)
        .bind(limit + 1)
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    } else {
        sqlx::query_as::<_, ReplyRow>(
            "SELECT id, post_id, author_pubkey, body, created_at, edited_at, reply_to_id, deleted_at,
                    author_hub
             FROM post_replies
             WHERE post_id = $1
             ORDER BY created_at ASC, id ASC
             LIMIT $2",
        )
        .bind(&post_id)
        .bind(limit + 1)
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    };

    let has_more = reply_rows.len() as i64 > limit;
    let reply_rows: Vec<ReplyRow> = reply_rows.into_iter().take(limit as usize).collect();
    let reply_cursor = if has_more {
        reply_rows.last().map(|r| r.id.clone())
    } else {
        None
    };

    let mut replies = Vec::with_capacity(reply_rows.len());
    let reply_ids: Vec<String> = reply_rows.iter().map(|r| r.id.clone()).collect();
    let mut reply_attachments =
        crate::attachments::load(&state.db, crate::attachments::Owner::Reply, &reply_ids).await?;
    for r in &reply_rows {
        let r_reactions = load_reply_reactions(&state.db, &r.id, &user.public_key).await;
        let attachments = reply_attachments.remove(&r.id).unwrap_or_default();
        replies.push(reply_to_view(r, can_moderate, r_reactions, attachments));
    }

    Ok(Json(PostDetail {
        body: if row.deleted_at.is_some() {
            None
        } else {
            Some(row.body)
        },
        replies,
        reply_cursor,
        summary,
    }))
}

// ── PATCH /channels/:cid/posts/:pid ─────────────────────────────────────────

pub async fn edit_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<EditPostRequest>,
) -> Result<Json<PostDetail>, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);
    if row.author_pubkey != user.public_key && !can_moderate {
        return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
    }

    let new_title = req
        .title
        .as_deref()
        .unwrap_or(&row.title)
        .trim()
        .to_string();
    let new_body = req.body.as_deref().unwrap_or(&row.body).trim().to_string();
    if new_title.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "title_required".to_string()));
    }

    // Tags (forum.md §10.2): omitted `tag_ids` = unchanged, never cleared.
    // `forum_require_tag` is only (re-)enforced when the caller actually
    // provided tag_ids on this edit.
    let new_tag_ids: Option<Vec<String>> = match &req.tag_ids {
        Some(requested) => {
            let require_tag: bool =
                sqlx::query_scalar("SELECT forum_require_tag FROM channels WHERE id = $1")
                    .bind(&channel_id)
                    .fetch_one(&state.db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            Some(validate_post_tags(&state.db, &channel_id, requested, require_tag).await?)
        }
        None => None,
    };

    let now = unix_timestamp();
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query("UPDATE posts SET title = $1, body = $2, edited_at = $3 WHERE id = $4")
        .bind(&new_title)
        .bind(&new_body)
        .bind(now)
        .bind(&post_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(tag_ids) = &new_tag_ids {
        sqlx::query("DELETE FROM post_tags WHERE post_id = $1")
            .bind(&post_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        for tag_id in tag_ids {
            sqlx::query("INSERT INTO post_tags (post_id, tag_id) VALUES ($1, $2)")
                .bind(&post_id)
                .bind(tag_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
    }

    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let updated_row = require_post(&state.db, &channel_id, &post_id).await?;
    let reactions = load_post_reactions(&state.db, &post_id, &user.public_key).await;
    let tags = load_post_tags(&state.db, &post_id).await;
    let attachments =
        crate::attachments::load_one(&state.db, crate::attachments::Owner::Post, &post_id).await?;
    let summary = post_to_summary(&updated_row, can_moderate, reactions, tags, attachments);
    let detail = PostDetail {
        body: Some(updated_row.body.clone()),
        replies: Vec::new(),
        reply_cursor: None,
        summary,
    };

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(Json(detail))
}

// ── DELETE /channels/:cid/posts/:pid ────────────────────────────────────────

pub async fn delete_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    if row.author_pubkey != user.public_key && !perms.has(permissions::FORUM_POSTS_MANAGE) {
        return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
    }

    let now = unix_timestamp();
    sqlx::query("UPDATE posts SET deleted_at = $1 WHERE id = $2")
        .bind(now)
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::remove_owned(&state.db, crate::attachments::Owner::Post, &post_id).await?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_deleted",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /channels/:cid/posts/:pid/replies ───────────────────────────────────

async fn created_reply(
    state: &AppState,
    post_id: &str,
    id: &str,
    viewer: &str,
    perms: &permissions::UserPermissions,
) -> Result<(StatusCode, Json<ReplyView>), (StatusCode, String)> {
    let reply_row = require_reply(&state.db, post_id, id).await?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);
    let reactions = load_reply_reactions(&state.db, id, viewer).await;
    let attachments =
        crate::attachments::load_one(&state.db, crate::attachments::Owner::Reply, id).await?;
    let view = reply_to_view(&reply_row, can_moderate, reactions, attachments);
    Ok((StatusCode::CREATED, Json(view)))
}

pub async fn create_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<CreateReplyRequest>,
) -> Result<(StatusCode, Json<crate::routes::post_models::ReplyView>), (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = store_reply(state.clone(), user, (channel_id, post_id), req, id.clone());
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_reply(
    state: Arc<AppState>,
    user: AuthUser,
    (channel_id, post_id): (String, String),
    req: CreateReplyRequest,
    id: String,
) -> Result<(StatusCode, Json<crate::routes::post_models::ReplyView>), (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    // Channel-scoped: this same `perms` also gates the FORUM_POSTS_MANAGE lock
    // check below, and FORUM_POSTS_MANAGE must be channel-scoped, so resolve
    // once through channel_permissions rather than splitting the two
    // checks across two resolvers.
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::MESSAGES_SEND)?;
    let stored = sqlx::query_as("SELECT author_pubkey, post_id FROM post_replies WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, &user.public_key, &post_id)? {
        return created_reply(&state, &post_id, &id, &user.public_key, &perms).await;
    }
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }
    if row.is_locked && !perms.has(permissions::FORUM_POSTS_MANAGE) {
        return Err((StatusCode::FORBIDDEN, "post_locked".to_string()));
    }

    let body = req.body.trim().to_string();
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "body_required".to_string()));
    }

    // Validate reply_to_id belongs to this post.
    if let Some(ref rto) = req.reply_to_id {
        let belongs: Option<String> =
            sqlx::query_scalar("SELECT id FROM post_replies WHERE id = $1 AND post_id = $2")
                .bind(rto)
                .bind(&post_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if belongs.is_none() {
            return Err((StatusCode::NOT_FOUND, "reply_to_not_found".to_string()));
        }
    }

    crate::attachments::reject_legacy(req.attachments.as_ref().is_some_and(|a| !a.is_empty()))?;
    crate::attachments::check_ids(
        &state.db,
        &req.attachment_ids,
        &user.public_key,
        &channel_id,
    )
    .await?;

    let now = unix_timestamp();

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    sqlx::query(
        "INSERT INTO post_replies (id, post_id, author_pubkey, body, created_at, reply_to_id)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(&post_id)
    .bind(&user.public_key)
    .bind(&body)
    .bind(now)
    .bind(&req.reply_to_id)
    .execute(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::link(
        &mut tx,
        crate::attachments::Owner::Reply,
        &id,
        &req.attachment_ids,
    )
    .await?;
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Update denormalized counters on the parent post.
    sqlx::query(
        "UPDATE posts SET reply_count = reply_count + 1, last_activity_at = $1 WHERE id = $2",
    )
    .bind(now)
    .bind(&post_id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_created",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": id,
        }),
    );

    created_reply(&state, &post_id, &id, &user.public_key, &perms).await
}

// ── PATCH /channels/:cid/posts/:pid/replies/:rid ─────────────────────────────

pub async fn edit_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id, reply_id)): Path<(String, String, String)>,
    Json(req): Json<EditReplyRequest>,
) -> Result<Json<crate::routes::post_models::ReplyView>, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let _post = require_post(&state.db, &channel_id, &post_id).await?;
    let reply = require_reply(&state.db, &post_id, &reply_id).await?;
    if reply.deleted_at.is_some() {
        return Err((StatusCode::GONE, "reply_deleted".to_string()));
    }

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    let can_moderate = perms.has(permissions::FORUM_POSTS_MANAGE);
    if reply.author_pubkey != user.public_key && !can_moderate {
        return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
    }

    let body = req.body.trim().to_string();
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "body_required".to_string()));
    }

    let now = unix_timestamp();
    sqlx::query("UPDATE post_replies SET body = $1, edited_at = $2 WHERE id = $3")
        .bind(&body)
        .bind(now)
        .bind(&reply_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let updated = require_reply(&state.db, &post_id, &reply_id).await?;
    let reactions = load_reply_reactions(&state.db, &reply_id, &user.public_key).await;
    let attachments =
        crate::attachments::load_one(&state.db, crate::attachments::Owner::Reply, &reply_id)
            .await?;
    let view = reply_to_view(&updated, can_moderate, reactions, attachments);

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_updated",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
    );

    Ok(Json(view))
}

// ── DELETE /channels/:cid/posts/:pid/replies/:rid ────────────────────────────

pub async fn delete_reply(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id, reply_id)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let _post = require_post(&state.db, &channel_id, &post_id).await?;
    let reply = require_reply(&state.db, &post_id, &reply_id).await?;
    if reply.deleted_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    if reply.author_pubkey != user.public_key && !perms.has(permissions::FORUM_POSTS_MANAGE) {
        return Err((StatusCode::FORBIDDEN, "forbidden".to_string()));
    }

    let now = unix_timestamp();
    sqlx::query("UPDATE post_replies SET deleted_at = $1 WHERE id = $2")
        .bind(now)
        .bind(&reply_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::remove_owned(&state.db, crate::attachments::Owner::Reply, &reply_id)
        .await?;

    // Decrement reply_count (don't go below 0).
    sqlx::query("UPDATE posts SET reply_count = GREATEST(0, reply_count - 1) WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_deleted",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /channels/:cid/posts/:pid/pin ──────────────────────────────────────

pub async fn pin_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }

    sqlx::query("UPDATE posts SET is_pinned = TRUE WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── DELETE /channels/:cid/posts/:pid/pin ────────────────────────────────────

pub async fn unpin_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }

    sqlx::query("UPDATE posts SET is_pinned = FALSE WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /channels/:cid/posts/:pid/lock ─────────────────────────────────────

pub async fn lock_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }

    sqlx::query("UPDATE posts SET is_locked = TRUE WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── DELETE /channels/:cid/posts/:pid/lock ───────────────────────────────────

pub async fn unlock_post(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }

    sqlx::query("UPDATE posts SET is_locked = FALSE WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /channels/:cid/posts/:pid/read ─────────────────────────────────────

pub async fn mark_post_read(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;
    // Ensure the post exists and belongs to this channel.
    let _ = require_post(&state.db, &channel_id, &post_id).await?;

    let now = unix_timestamp();
    sqlx::query(
        "INSERT INTO post_reads (user_pubkey, post_id, read_at) VALUES ($1, $2, $3)
         ON CONFLICT (user_pubkey, post_id) DO UPDATE SET read_at = EXCLUDED.read_at",
    )
    .bind(&user.public_key)
    .bind(&post_id)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /channels/:cid/posts/:pid/reactions ─────────────────────────────────

#[derive(serde::Deserialize)]
pub struct ReactionRequest {
    pub emoji: String,
}

pub async fn add_post_reaction(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<ReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;
    let _ = require_post(&state.db, &channel_id, &post_id).await?;

    let emoji = req.emoji.trim();
    if emoji.is_empty() || emoji.chars().count() > 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "emoji must be 1..8 chars".to_string(),
        ));
    }

    let now = unix_timestamp();
    sqlx::query(
        "INSERT INTO post_reactions (post_id, emoji, user_key, created_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT (post_id, emoji, user_key) DO NOTHING",
    )
    .bind(&post_id)
    .bind(emoji)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::CREATED)
}

// ── DELETE /channels/:cid/posts/:pid/reactions/:emoji ─────────────────────────

pub async fn remove_post_reaction(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id, emoji)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;
    let _ = require_post(&state.db, &channel_id, &post_id).await?;

    sqlx::query("DELETE FROM post_reactions WHERE post_id = $1 AND emoji = $2 AND user_key = $3")
        .bind(&post_id)
        .bind(&emoji)
        .bind(&user.public_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── POST /posts/:rid/reactions ────────────────────────────────────────────────
// Note: these routes are registered at /channels/:cid/posts/:pid/replies/:rid/reactions

pub async fn add_reply_reaction(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id, reply_id)): Path<(String, String, String)>,
    Json(req): Json<ReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;
    let _ = require_post(&state.db, &channel_id, &post_id).await?;
    let _ = require_reply(&state.db, &post_id, &reply_id).await?;

    let emoji = req.emoji.trim();
    if emoji.is_empty() || emoji.chars().count() > 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "emoji must be 1..8 chars".to_string(),
        ));
    }

    let now = unix_timestamp();
    sqlx::query(
        "INSERT INTO reply_reactions (reply_id, emoji, user_key, created_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT (reply_id, emoji, user_key) DO NOTHING",
    )
    .bind(&reply_id)
    .bind(emoji)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_updated",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
    );

    Ok(StatusCode::CREATED)
}

// ── DELETE /posts/:pid/replies/:rid/reactions/:emoji ──────────────────────────

pub async fn remove_reply_reaction(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, post_id, reply_id, emoji)): Path<(String, String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;
    let _ = require_post(&state.db, &channel_id, &post_id).await?;
    let _ = require_reply(&state.db, &post_id, &reply_id).await?;

    sqlx::query("DELETE FROM reply_reactions WHERE reply_id = $1 AND emoji = $2 AND user_key = $3")
        .bind(&reply_id)
        .bind(&emoji)
        .bind(&user.public_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_updated",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── GET /channels/:cid/posts/search?q= ──────────────────────────────────────

pub async fn search_posts(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Query(params): Query<SearchParams>,
) -> Result<Json<Vec<PostSearchHit>>, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;

    let q = params
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| (StatusCode::BAD_REQUEST, "q_required".to_string()))?;

    #[derive(sqlx::FromRow)]
    struct SearchRow {
        post_id: String,
        title_snippet: String,
        body_snippet: String,
    }

    let rows: Vec<SearchRow> = sqlx::query_as::<_, SearchRow>(
        "SELECT p.id AS post_id,
                COALESCE(ts_headline('simple', p.title, plainto_tsquery('simple', $1),
                    'StartSel=<b>,StopSel=</b>,MaxWords=10,MinWords=5,MaxFragments=1'), '') AS title_snippet,
                COALESCE(ts_headline('simple', p.body, plainto_tsquery('simple', $1),
                    'StartSel=<b>,StopSel=</b>,MaxWords=20,MinWords=10,MaxFragments=2'), '') AS body_snippet
         FROM posts p
         WHERE p.search_vector @@ plainto_tsquery('simple', $1)
           AND p.channel_id = $2
           AND p.deleted_at IS NULL
           AND ($3::text IS NULL OR p.id < $3)
         ORDER BY p.id DESC
         LIMIT $4",
    )
    .bind(q)
    .bind(&channel_id)
    .bind(&params.cursor)
    .bind(params.limit.unwrap_or(50).clamp(1, 100))
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let results = rows
        .into_iter()
        .map(|r| PostSearchHit {
            post_id: r.post_id,
            title_snippet: r.title_snippet,
            body_snippet: r.body_snippet,
            is_reply: false,
            reply_id: None,
        })
        .collect();

    Ok(Json(results))
}

// ── Tag CRUD (forum.md §10.2) ────────────────────────────────────────────────
//
// Tag definitions live on a forum channel; assignment/filtering ride the
// post routes above. `GET`/`POST` are channel-scoped (`/channels/:cid/tags`)
// so `require_forum_channel` applies the same 409 as the rest of this file.
// `PATCH`/`DELETE` take a bare tag id (`/tags/:tid`, no channel in the path)
// -- the channel is looked up from the tag row itself, so there's no
// separate not-a-forum check there: a `forum_tags` row only ever exists on
// a channel that was a forum at creation time (fixed at creation, no
// conversion, forum.md §8).

// ── GET /channels/:cid/tags ─────────────────────────────────────────────────

pub async fn list_tags(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<Vec<ForumTag>>, (StatusCode, String)> {
    require_forum_read(&state.db, &user.public_key, &channel_id).await?;

    let rows = sqlx::query_as::<_, ForumTag>(
        "SELECT id, channel_id, label, color, position, created_at
         FROM forum_tags WHERE channel_id = $1
         ORDER BY position, created_at",
    )
    .bind(&channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(rows))
}

// ── POST /channels/:cid/tags ─────────────────────────────────────────────────

pub async fn create_tag(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<CreateTagRequest>,
) -> Result<(StatusCode, Json<ForumTag>), (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let label = req.label.trim().to_string();
    if label.is_empty() || label.chars().count() > 50 {
        return Err((
            StatusCode::BAD_REQUEST,
            "label must be 1..50 characters".to_string(),
        ));
    }
    let color = validate_tag_color(req.color.as_deref())?;
    let position = req.position.unwrap_or(0);

    let id = Uuid::new_v4().to_string();
    let now = unix_timestamp();
    sqlx::query(
        "INSERT INTO forum_tags (id, channel_id, label, color, position, created_at)
         VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&id)
    .bind(&channel_id)
    .bind(&label)
    .bind(&color)
    .bind(position)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(ForumTag {
            id,
            channel_id,
            label,
            color,
            position,
            created_at: now,
        }),
    ))
}

// ── PATCH /tags/:tid ─────────────────────────────────────────────────────────

pub async fn edit_tag(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(tag_id): Path<String>,
    Json(req): Json<EditTagRequest>,
) -> Result<Json<ForumTag>, (StatusCode, String)> {
    let row = sqlx::query_as::<_, ForumTag>(
        "SELECT id, channel_id, label, color, position, created_at FROM forum_tags WHERE id = $1",
    )
    .bind(&tag_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or_else(|| (StatusCode::NOT_FOUND, "tag_not_found".to_string()))?;

    let perms =
        permissions::channel_permissions(&state.db, &user.public_key, &row.channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    let new_label = match &req.label {
        Some(l) => {
            let trimmed = l.trim().to_string();
            if trimmed.is_empty() || trimmed.chars().count() > 50 {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "label must be 1..50 characters".to_string(),
                ));
            }
            trimmed
        }
        None => row.label.clone(),
    };
    let new_color = match &req.color {
        Some(inner) => validate_tag_color(inner.as_deref())?,
        None => row.color.clone(),
    };
    let new_position = req.position.unwrap_or(row.position);

    sqlx::query("UPDATE forum_tags SET label = $1, color = $2, position = $3 WHERE id = $4")
        .bind(&new_label)
        .bind(&new_color)
        .bind(new_position)
        .bind(&tag_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(ForumTag {
        id: tag_id,
        channel_id: row.channel_id,
        label: new_label,
        color: new_color,
        position: new_position,
        created_at: row.created_at,
    }))
}

// ── DELETE /tags/:tid ────────────────────────────────────────────────────────

pub async fn delete_tag(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(tag_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let channel_id: Option<String> =
        sqlx::query_scalar("SELECT channel_id FROM forum_tags WHERE id = $1")
            .bind(&tag_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let Some(channel_id) = channel_id else {
        // Already gone -- delete is idempotent, same as the post/reply
        // soft-delete routes above.
        return Ok(StatusCode::NO_CONTENT);
    };

    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::FORUM_POSTS_MANAGE)?;

    // FK cascade (`post_tags.tag_id ... ON DELETE CASCADE`) removes every
    // assignment of this tag -- no app-side sweep needed (forum.md §10.1).
    sqlx::query("DELETE FROM forum_tags WHERE id = $1")
        .bind(&tag_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

// ── Federation: proxied writes (forum.md §9 phase 2) ────────────────────────
//
// Hit only by an allied hub over `/federation/forum/...`, never by an end
// user directly. `PeerHub` (not `AuthUser`) gates entry, mirroring
// `receive_federated_dm`. Crucially, the CALLER's own local
// `create_posts`/`send_messages`/`manage_posts` permissions do NOT apply
// here -- the caller authenticates as itself (its hub identity), which
// doesn't map to a member of this hub, so the only gate that matters is
// alliance membership (does the channel's alliance share include this peer?)
// plus what the channel grants the alliance roles the peer vouches for. Content is attributed to
// the asserted `author_pubkey` with `author_hub` set to the caller's own
// public key -- never a client-supplied value, so a peer cannot claim to be
// forwarding on behalf of a different hub.

/// What a visitor relayed by `peer` may do in `channel_id`: the base role of
/// the alliance it names (or of every alliance sharing the channel with it, when
/// it names none) plus the roles it vouches for, from this channel's overwrites.
/// Not shared with the caller at all is a 403, so an ally cannot tell "you are
/// not allied here" from "this channel does not exist".
pub(crate) async fn federated_visitor_permissions(
    state: &AppState,
    peer: &PeerHub,
    headers: &HeaderMap,
    channel_id: &str,
) -> Result<permissions::UserPermissions, (StatusCode, String)> {
    let mut candidates =
        crate::routes::alliances::alliances_sharing(&state.db, channel_id, &peer.public_key)
            .await?;
    if let Some(named) = crate::routes::alliances::vouched_alliance(headers) {
        candidates.retain(|c| *c == named);
    }
    if candidates.is_empty() {
        return Err((
            StatusCode::FORBIDDEN,
            "channel_not_shared_with_caller".to_string(),
        ));
    }
    let roles = crate::routes::alliances::vouched_roles(headers);
    let mut effective = std::collections::HashSet::new();
    for alliance_id in candidates {
        effective.extend(
            permissions::visitor_channel_permissions(&state.db, &alliance_id, &roles, channel_id)
                .await?
                .effective,
        );
    }
    Ok(permissions::UserPermissions {
        roles: Vec::new(),
        effective,
        max_priority: 0,
        is_owner: false,
    })
}

/// Enforce the per-origin-hub federated forum write limiter. Mirrors the
/// `badge_offer` limiter in `federation/handlers.rs` (fixed window, same
/// eviction policy) — see `RateLimiters::forum_federated_write`.
pub(crate) fn check_forum_federated_rate_limit(
    state: &AppState,
    origin_hub_pubkey: &str,
) -> Result<(), (StatusCode, String)> {
    const LIMIT: u32 = 30;
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
    const EVICTION_THRESHOLD: usize = 2_000;

    let mut map = state
        .rate_limiters
        .forum_federated_write
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    if map.len() >= EVICTION_THRESHOLD {
        map.retain(|_, (_, ts)| now.duration_since(*ts) <= WINDOW);
    }
    let entry = map.entry(origin_hub_pubkey.to_string()).or_insert((0, now));
    if now.duration_since(entry.1) > WINDOW {
        *entry = (0, now);
    }
    if entry.0 >= LIMIT {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited".to_string()));
    }
    entry.0 += 1;
    Ok(())
}

// ── POST /federation/forum/channels/:cid/posts ──────────────────────────────

/// A peer speaks for its own members. A post, reply or reaction filed here
/// under one of *ours* would read as theirs, with nothing to tell it apart.
pub(crate) async fn refuse_local_author(
    state: &AppState,
    author_pubkey: &str,
) -> Result<(), (StatusCode, String)> {
    let local_member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE public_key = $1 AND is_member)",
    )
    .bind(author_pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if local_member {
        return Err((
            StatusCode::FORBIDDEN,
            "author is a member of this hub".to_string(),
        ));
    }
    Ok(())
}

async fn created_federated_post(
    state: &AppState,
    channel_id: &str,
    id: &str,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    let row = require_post(&state.db, channel_id, id).await?;
    // A freshly-created post is never a moderation-hidden tombstone, so the
    // viewer_can_moderate flag has no effect here. No tags -- forum.md §10.4:
    // `FederatedCreatePostRequest` carries no tag field, so a remote-hub
    // create can never assign the owner's tags. The owner's own
    // `manage_posts` mods can tag it locally afterward.
    let summary = post_to_summary(&row, false, Vec::new(), Vec::new(), Vec::new());
    let detail = PostDetail {
        body: Some(row.body.clone()),
        replies: Vec::new(),
        reply_cursor: None,
        summary,
    };
    Ok((StatusCode::CREATED, Json(detail)))
}

pub async fn federated_create_post(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path(channel_id): Path<String>,
    Json(req): Json<FederatedCreatePostRequest>,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = store_federated_post(state.clone(), peer, headers, channel_id, req, id.clone());
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_federated_post(
    state: Arc<AppState>,
    peer: PeerHub,
    headers: HeaderMap,
    channel_id: String,
    req: FederatedCreatePostRequest,
    id: String,
) -> Result<(StatusCode, Json<PostDetail>), (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    federated_visitor_permissions(&state, &peer, &headers, &channel_id)
        .await?
        .require(permissions::FORUM_POSTS_CREATE)?;
    let stored = sqlx::query_as("SELECT author_pubkey, channel_id FROM posts WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, req.author_pubkey.trim(), &channel_id)? {
        return created_federated_post(&state, &channel_id, &id).await;
    }
    check_forum_federated_rate_limit(&state, &peer.public_key)?;

    let author_pubkey = req.author_pubkey.trim().to_string();
    let title = req.title.trim().to_string();
    let body = req.body.trim().to_string();
    if author_pubkey.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    refuse_local_author(&state, &author_pubkey).await?;
    if title.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "title_required".to_string()));
    }
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "body_required".to_string()));
    }

    let now = unix_timestamp();

    sqlx::query(
        "INSERT INTO posts (id, channel_id, author_pubkey, author_hub, title, body, created_at, last_activity_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8)",
    )
    .bind(&id)
    .bind(&channel_id)
    .bind(&author_pubkey)
    .bind(&peer.public_key)
    .bind(&title)
    .bind(&body)
    .bind(now)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_created",
            "channel_id": channel_id,
            "post_id": id,
        }),
    );

    created_federated_post(&state, &channel_id, &id).await
}

// ── POST /federation/forum/channels/:cid/posts/:pid/replies ─────────────────

async fn created_federated_reply(
    state: &AppState,
    post_id: &str,
    id: &str,
) -> Result<(StatusCode, Json<ReplyView>), (StatusCode, String)> {
    let reply_row = require_reply(&state.db, post_id, id).await?;
    let view = reply_to_view(&reply_row, false, Vec::new(), Vec::new());
    Ok((StatusCode::CREATED, Json(view)))
}

pub async fn federated_create_reply(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<FederatedCreateReplyRequest>,
) -> Result<(StatusCode, Json<ReplyView>), (StatusCode, String)> {
    let id = crate::idempotent::id_or_new(req.id.as_deref())?;
    let store = store_federated_reply(
        state.clone(),
        peer,
        headers,
        (channel_id, post_id),
        req,
        id.clone(),
    );
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_federated_reply(
    state: Arc<AppState>,
    peer: PeerHub,
    headers: HeaderMap,
    (channel_id, post_id): (String, String),
    req: FederatedCreateReplyRequest,
    id: String,
) -> Result<(StatusCode, Json<ReplyView>), (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;

    federated_visitor_permissions(&state, &peer, &headers, &channel_id)
        .await?
        .require(permissions::MESSAGES_SEND)?;
    let stored = sqlx::query_as("SELECT author_pubkey, post_id FROM post_replies WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, req.author_pubkey.trim(), &post_id)? {
        return created_federated_reply(&state, &post_id, &id).await;
    }
    check_forum_federated_rate_limit(&state, &peer.public_key)?;

    let post_row = require_post(&state.db, &channel_id, &post_id).await?;
    if post_row.deleted_at.is_some() {
        return Err((StatusCode::GONE, "post_deleted".to_string()));
    }
    if post_row.is_locked {
        return Err((StatusCode::FORBIDDEN, "post_locked".to_string()));
    }

    let author_pubkey = req.author_pubkey.trim().to_string();
    let body = req.body.trim().to_string();
    if author_pubkey.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    refuse_local_author(&state, &author_pubkey).await?;
    if body.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "body_required".to_string()));
    }

    if let Some(ref rto) = req.reply_to_id {
        let belongs: Option<String> =
            sqlx::query_scalar("SELECT id FROM post_replies WHERE id = $1 AND post_id = $2")
                .bind(rto)
                .bind(&post_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if belongs.is_none() {
            return Err((StatusCode::NOT_FOUND, "reply_to_not_found".to_string()));
        }
    }

    let now = unix_timestamp();

    sqlx::query(
        "INSERT INTO post_replies (id, post_id, author_pubkey, author_hub, body, created_at, reply_to_id)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&id)
    .bind(&post_id)
    .bind(&author_pubkey)
    .bind(&peer.public_key)
    .bind(&body)
    .bind(now)
    .bind(&req.reply_to_id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query(
        "UPDATE posts SET reply_count = reply_count + 1, last_activity_at = $1 WHERE id = $2",
    )
    .bind(now)
    .bind(&post_id)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_created",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": id,
        }),
    );

    created_federated_reply(&state, &post_id, &id).await
}

// ── Federated reactions: add/remove, on a post or a reply ──────────────────
//
// The ally asserts which of its members reacts. Adding is gated like any
// federated write; a removal touches only a row this same peer placed for
// that same member (`author_hub`), so one ally cannot take back another's.

pub async fn federated_add_post_reaction(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<FederatedReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    federated_react(
        &state,
        &peer,
        &headers,
        &channel_id,
        &post_id,
        None,
        &req.author_pubkey,
        &req.emoji,
        true,
    )
    .await
}

pub async fn federated_remove_post_reaction(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id, emoji)): Path<(String, String, String)>,
    Json(req): Json<FederatedRetractRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    federated_react(
        &state,
        &peer,
        &headers,
        &channel_id,
        &post_id,
        None,
        &req.author_pubkey,
        &emoji,
        false,
    )
    .await
}

pub async fn federated_add_reply_reaction(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id, reply_id)): Path<(String, String, String)>,
    Json(req): Json<FederatedReactionRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    federated_react(
        &state,
        &peer,
        &headers,
        &channel_id,
        &post_id,
        Some(&reply_id),
        &req.author_pubkey,
        &req.emoji,
        true,
    )
    .await
}

pub async fn federated_remove_reply_reaction(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id, reply_id, emoji)): Path<(String, String, String, String)>,
    Json(req): Json<FederatedRetractRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    federated_react(
        &state,
        &peer,
        &headers,
        &channel_id,
        &post_id,
        Some(&reply_id),
        &req.author_pubkey,
        &emoji,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn federated_react(
    state: &Arc<AppState>,
    peer: &PeerHub,
    headers: &HeaderMap,
    channel_id: &str,
    post_id: &str,
    reply_id: Option<&str>,
    author_pubkey: &str,
    emoji: &str,
    add: bool,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, channel_id).await?;
    let perms = federated_visitor_permissions(state, peer, headers, channel_id).await?;
    if add {
        perms.require(permissions::MESSAGES_SEND)?;
    }
    check_forum_federated_rate_limit(state, &peer.public_key)?;

    let _ = require_post(&state.db, channel_id, post_id).await?;
    if let Some(reply_id) = reply_id {
        let _ = require_reply(&state.db, post_id, reply_id).await?;
    }

    let author_pubkey = author_pubkey.trim();
    if author_pubkey.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    refuse_local_author(state, author_pubkey).await?;
    let emoji = emoji.trim();
    if emoji.is_empty() || emoji.chars().count() > 8 {
        return Err((
            StatusCode::BAD_REQUEST,
            "emoji must be 1..8 chars".to_string(),
        ));
    }

    let (table, key) = match reply_id {
        Some(_) => ("reply_reactions", "reply_id"),
        None => ("post_reactions", "post_id"),
    };
    let target = reply_id.unwrap_or(post_id);
    let sql = if add {
        format!(
            "INSERT INTO {table} ({key}, emoji, user_key, created_at, author_hub)
             VALUES ($1, $2, $3, $4, $5) ON CONFLICT ({key}, emoji, user_key) DO NOTHING"
        )
    } else {
        format!(
            "DELETE FROM {table}
             WHERE {key} = $1 AND emoji = $2 AND user_key = $3 AND author_hub = $4"
        )
    };
    let query = if add {
        sqlx::query(&sql)
            .bind(target)
            .bind(emoji)
            .bind(author_pubkey)
            .bind(unix_timestamp())
            .bind(&peer.public_key)
    } else {
        sqlx::query(&sql)
            .bind(target)
            .bind(emoji)
            .bind(author_pubkey)
            .bind(&peer.public_key)
    };
    query
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let event = match reply_id {
        Some(reply_id) => serde_json::json!({
            "type": "reply_updated",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
        None => serde_json::json!({
            "type": "post_updated",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    };
    broadcast_forum_event(state, channel_id, event);

    Ok(if add {
        StatusCode::CREATED
    } else {
        StatusCode::NO_CONTENT
    })
}

// ── Federation: origin-hub retraction (forum.md §9 phase 3) ────────────────
//
// Hit only by an allied hub over `/federation/forum/...`, gated by `PeerHub`
// like the phase-2 write endpoints above. Unlike creates, retraction is not
// gated by the channel's permissions for creating -- those control whether NEW
// content is accepted, not whether a hub may withdraw content it already
// placed. The authorization that matters here is narrower and stricter: the
// target row's `author_hub` must be this exact calling hub AND its
// `author_pubkey` must match the asserted author, so a hub can only retract its
// own users' content (locally-authored rows have `author_hub = NULL` and so can
// never match a federated caller) -- unless the channel grants
// `forum.posts.manage` to the visitor's alliance roles, which makes it a
// moderation act and is recorded with the visitor's hub. Pin/lock stay with the
// owning hub.

// ── DELETE /federation/forum/channels/:cid/posts/:pid ───────────────────────

pub async fn federated_delete_post(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id)): Path<(String, String)>,
    Json(req): Json<FederatedRetractRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;
    check_forum_federated_rate_limit(&state, &peer.public_key)?;

    let row = require_post(&state.db, &channel_id, &post_id).await?;
    if row.deleted_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let own = row.author_hub.as_deref() == Some(peer.public_key.as_str())
        && row.author_pubkey == req.author_pubkey;
    if !own {
        if !federated_visitor_permissions(&state, &peer, &headers, &channel_id)
            .await?
            .has(permissions::FORUM_POSTS_MANAGE)
        {
            return Err((StatusCode::FORBIDDEN, "not_your_content".to_string()));
        }
        crate::apps::events::publish_hub_event_from(
            &state,
            "forum.post_deleted_by_visitor",
            None,
            Some(&row.author_pubkey),
            Some(&channel_id),
            Some(&peer.public_key),
            serde_json::json!({ "post_id": post_id, "visitor": req.author_pubkey }),
        )
        .await;
    }

    let now = unix_timestamp();
    sqlx::query("UPDATE posts SET deleted_at = $1 WHERE id = $2")
        .bind(now)
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::remove_owned(&state.db, crate::attachments::Owner::Post, &post_id).await?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "post_deleted",
            "channel_id": channel_id,
            "post_id": post_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}

// ── DELETE /federation/forum/channels/:cid/posts/:pid/replies/:rid ─────────

pub async fn federated_delete_reply(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path((channel_id, post_id, reply_id)): Path<(String, String, String)>,
    Json(req): Json<FederatedRetractRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_forum_channel(&state.db, &channel_id).await?;
    check_forum_federated_rate_limit(&state, &peer.public_key)?;

    let _post = require_post(&state.db, &channel_id, &post_id).await?;
    let reply = require_reply(&state.db, &post_id, &reply_id).await?;
    if reply.deleted_at.is_some() {
        return Ok(StatusCode::NO_CONTENT);
    }
    let own = reply.author_hub.as_deref() == Some(peer.public_key.as_str())
        && reply.author_pubkey == req.author_pubkey;
    if !own {
        if !federated_visitor_permissions(&state, &peer, &headers, &channel_id)
            .await?
            .has(permissions::FORUM_POSTS_MANAGE)
        {
            return Err((StatusCode::FORBIDDEN, "not_your_content".to_string()));
        }
        crate::apps::events::publish_hub_event_from(
            &state,
            "forum.reply_deleted_by_visitor",
            None,
            Some(&reply.author_pubkey),
            Some(&channel_id),
            Some(&peer.public_key),
            serde_json::json!({ "post_id": post_id, "reply_id": reply_id, "visitor": req.author_pubkey }),
        )
        .await;
    }

    let now = unix_timestamp();
    sqlx::query("UPDATE post_replies SET deleted_at = $1 WHERE id = $2")
        .bind(now)
        .bind(&reply_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::attachments::remove_owned(&state.db, crate::attachments::Owner::Reply, &reply_id)
        .await?;

    sqlx::query("UPDATE posts SET reply_count = GREATEST(0, reply_count - 1) WHERE id = $1")
        .bind(&post_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_forum_event(
        &state,
        &channel_id,
        serde_json::json!({
            "type": "reply_deleted",
            "channel_id": channel_id,
            "post_id": post_id,
            "reply_id": reply_id,
        }),
    );

    Ok(StatusCode::NO_CONTENT)
}
