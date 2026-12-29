use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use super::models;
use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::routes::alliance_models::*;
use crate::state::AppState;

use super::models::EffectiveChannelRow;

/// How many channels are shared into `alliance_id`, by every hub in it. A
/// category is a container rather than a channel, so it is not counted.
pub(super) async fn shared_channel_count(
    state: &AppState,
    alliance_id: &str,
) -> Result<i64, (StatusCode, String)> {
    let own = effective_shared_channels(&state.db, alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let allies = state.allied.shared_into(alliance_id).await;
    Ok((own.iter().filter(|c| !c.is_category).count()
        + allies.iter().filter(|c| !c.is_category).count()) as i64)
}

pub(crate) async fn effective_shared_channels(
    db: &sqlx::PgPool,
    alliance_id: &str,
) -> Result<Vec<EffectiveChannelRow>, sqlx::Error> {
    let mut rows = sqlx::query_as::<_, EffectiveChannelRow>(
        "WITH RECURSIVE shared_tree AS (
            SELECT c.id, c.name, c.channel_type, c.is_category, c.parent_id, c.display_order,
                   0 AS depth, asc_.include_descendants AS include_descendants
            FROM alliance_shared_channels asc_
            JOIN channels c ON c.id = asc_.channel_id
            WHERE asc_.alliance_id = $1
            UNION ALL
            SELECT c.id, c.name, c.channel_type, c.is_category, c.parent_id, c.display_order,
                   t.depth + 1, t.include_descendants
            FROM channels c
            JOIN shared_tree t ON c.parent_id = t.id
            WHERE t.include_descendants AND t.depth < 32
        )
        SELECT c.id, c.name, c.channel_type, c.is_category, c.parent_id,
               c.description, c.icon, c.color, c.custom_icon_svg, c.banner_url,
               c.banner_file_id, c.forum_require_tag, c.nsfw, c.slowmode_secs
        FROM (
            SELECT DISTINCT ON (id) id, depth
            FROM shared_tree
            ORDER BY id, depth
        ) ranked
        JOIN channels c ON c.id = ranked.id
        ORDER BY ranked.depth, c.display_order",
    )
    .bind(alliance_id)
    .fetch_all(db)
    .await?;

    let ids: std::collections::HashSet<String> = rows.iter().map(|r| r.id.clone()).collect();
    for row in rows.iter_mut() {
        if let Some(pid) = &row.parent_id {
            if !ids.contains(pid) {
                row.parent_id = None;
            }
        }
    }

    Ok(rows)
}

pub async fn share_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Json(req): Json<ShareChannelRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // Both halves, and the second one is the point (decisions.md, "Alliance
    // permissions"): sharing a channel is also a channel act, so managing one
    // federation link must not let someone expose a private channel they
    // cannot even read.
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;
    permissions::channel_permissions(&state.db, &user.public_key, &req.channel_id)
        .await?
        .require(permissions::CHANNELS_MANAGE)?;

    // Verify alliance exists
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM alliances WHERE id = $1")
        .bind(&alliance_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }

    // Verify channel exists. Any space type is shareable -- no channel_type
    // restriction here; sharing a category is what enables `include_descendants`.
    let ch_exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(&req.channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if ch_exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    let now = crate::auth::handlers::unix_timestamp();

    let inserted = sqlx::query(
        "INSERT INTO alliance_shared_channels (alliance_id, channel_id, shared_at, include_descendants)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT (alliance_id, channel_id)
         DO UPDATE SET include_descendants = EXCLUDED.include_descendants
         WHERE alliance_shared_channels.include_descendants IS DISTINCT FROM EXCLUDED.include_descendants",
    )
    .bind(&alliance_id)
    .bind(&req.channel_id)
    .bind(now)
    .bind(req.include_descendants)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .rows_affected();

    // What every member starts with (`seed_everyone_defaults`), as ordinary
    // permissions of the base role, and their own hub's stickers. Only when the channel has
    // nothing set for the alliance yet, so a share that is added again never
    // undoes what its owner chose.
    if inserted > 0 {
        let base = permissions::alliance_base_role_id(&alliance_id);
        let defaults = vec![
            permissions::MESSAGES_READ.to_string(),
            permissions::MESSAGES_SEND.to_string(),
            permissions::FORUM_POSTS_CREATE.to_string(),
            permissions::VOICE_JOIN.to_string(),
            permissions::VOICE_SCREEN_SHARE.to_string(),
            permissions::VOICE_CAMERA.to_string(),
            permissions::EVENTS_CREATE.to_string(),
            permissions::STICKERS_EXTERNAL.to_string(),
        ];
        sqlx::query(
            "INSERT INTO channel_alliance_overwrites
                 (channel_id, alliance_id, role_id, permission, allow, created_at)
             SELECT $1, $2, $3, p, TRUE, $5 FROM unnest($4::text[]) AS p
             WHERE NOT EXISTS (SELECT 1 FROM channel_alliance_overwrites
                               WHERE channel_id = $1 AND role_id = $3)
             ON CONFLICT DO NOTHING",
        )
        .bind(&req.channel_id)
        .bind(&alliance_id)
        .bind(&base)
        .bind(&defaults)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        // Whoever has it open gets the allies in the list.
        let shared = effective_shared_channels(&state.db, &alliance_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        crate::allied::members::members_changed(&state, shared.into_iter().map(|c| c.id));
    }

    Ok(StatusCode::OK)
}

pub async fn unshare_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    // Same pair as sharing: unsharing is the same channel act in reverse, and
    // an asymmetric check would let a delegate undo a decision they could not
    // have made.
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;
    permissions::channel_permissions(&state.db, &user.public_key, &channel_id)
        .await?
        .require(permissions::CHANNELS_MANAGE)?;

    let shared = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    sqlx::query("DELETE FROM alliance_shared_channels WHERE alliance_id = $1 AND channel_id = $2")
        .bind(&alliance_id)
        .bind(&channel_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // What hangs below it went too, and the allies are out of both lists.
    crate::allied::members::members_changed(&state, shared.into_iter().map(|c| c.id));

    Ok(StatusCode::NO_CONTENT)
}

/// GET /alliances/{alliance_id}/channels
///
/// This hub's own shared channels and, for its members, those the allied hubs
/// share: known from their links, so no hub is asked and one that is down keeps
/// its channels listed as unreachable.
pub async fn list_shared_channels(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
) -> Result<Json<Vec<SharedChannelResponse>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let hub_key = state.hub_identity.public_key_hex();
    let hub_name = crate::routes::hub::current_hub_name(&state).await;
    let mut out: Vec<SharedChannelResponse> = effective_shared_channels(&state.db, &alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .into_iter()
        .map(|r| SharedChannelResponse {
            channel_id: r.id,
            channel_name: r.name,
            hub_public_key: hub_key.clone(),
            hub_name: hub_name.clone(),
            channel_type: r.channel_type,
            parent_id: r.parent_id,
            is_category: r.is_category,
            look: r.look,
            unreachable: false,
            accessible: true,
            banned: false,
            shown: true,
        })
        .collect();
    if !models::caller_is_peer(&state, &user.public_key).await? {
        out.extend(crate::allied::listed_for(&state, &user.public_key, &alliance_id).await?);
    }
    Ok(Json(out))
}

/// GET /alliances/{alliance_id}/stickers/{sha256}
///
/// A sticker's bytes from whichever member hub holds them, as
/// [`get_alliance_upload`] does for files.
pub async fn get_alliance_sticker(
    State(state): State<Arc<AppState>>,
    Path((alliance_id, sha)): Path<(String, String)>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    if !crate::routes::stickers::valid_sha256(&sha) {
        return Err((StatusCode::NOT_FOUND, "Sticker not found".to_string()));
    }
    proxy_from_members(
        &state,
        &alliance_id,
        &format!("stickers/{sha}"),
        "Sticker not found",
    )
    .await
}

/// GET /alliances/{alliance_id}/emojis/{id}/image -- as [`get_alliance_sticker`].
pub async fn get_alliance_emoji(
    State(state): State<Arc<AppState>>,
    Path((alliance_id, id)): Path<(String, String)>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    if uuid::Uuid::parse_str(&id).is_err() {
        return Err((StatusCode::NOT_FOUND, "Emoji not found".to_string()));
    }
    proxy_from_members(
        &state,
        &alliance_id,
        &format!("emojis/{id}/image"),
        "Emoji not found",
    )
    .await
}

/// GET /alliances/{alliance_id}/uploads/{id}
///
/// Streams an attachment from whichever member hub holds it, so a reader of an
/// allied channel never contacts a hub it did not choose. Public like
/// `/uploads/{id}`: an `<img>` sends no token, and this adds nothing the
/// holding hub does not already serve. The reader's own headers are applied
/// whatever the holder sent, and only a re-encoded image stays inline.
/// Bounds one member hub's answer, body included.
const UPLOAD_PROXY_TIMEOUT_SECS: u64 = 60;

pub async fn get_alliance_upload(
    State(state): State<Arc<AppState>>,
    Path((alliance_id, id)): Path<(String, String)>,
) -> Result<axum::response::Response, (StatusCode, String)> {
    if uuid::Uuid::parse_str(&id).is_err() {
        return Err((StatusCode::NOT_FOUND, "File not found".to_string()));
    }
    proxy_from_members(
        &state,
        &alliance_id,
        &format!("uploads/{id}"),
        "File not found",
    )
    .await
}

/// Streams `path` from the first other member hub of the alliance that serves
/// it, with this hub's own headers on the answer.
async fn proxy_from_members(
    state: &AppState,
    alliance_id: &str,
    path: &str,
    missing: &str,
) -> Result<axum::response::Response, (StatusCode, String)> {
    use axum::http::{header, HeaderValue};
    let known: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM alliances WHERE id = $1)")
        .bind(alliance_id)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if !known {
        return Err((StatusCode::NOT_FOUND, missing.to_string()));
    }
    let members: Vec<String> = sqlx::query_scalar(
        "SELECT hub_url FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for hub_url in members {
        // Anonymous callers drive this fetch, and a member hub chooses what
        // its URL answers: every hop goes through the SSRF check.
        let url = format!("{}/{path}", hub_url.trim_end_matches('/'));
        let Ok(resp) = crate::routes::preview::fetch_checked(
            &url,
            state.allow_private_webhooks,
            std::time::Duration::from_secs(UPLOAD_PROXY_TIMEOUT_SECS),
        )
        .await
        else {
            continue;
        };
        let status = resp.status();
        if !status.is_success() && status != StatusCode::GONE {
            continue;
        }
        let header_of = |name| {
            resp.headers()
                .get(name)
                .and_then(|v| v.to_str().ok())
                .map(str::to_string)
        };
        let ctype = header_of(header::CONTENT_TYPE).unwrap_or_default();
        let inline = matches!(ctype.as_str(), "image/webp" | "image/jpeg")
            && header_of(header::CONTENT_DISPOSITION).is_some_and(|d| d.starts_with("inline"));
        let disposition = if inline {
            "inline".to_string()
        } else {
            header_of(header::CONTENT_DISPOSITION)
                .filter(|d| d.starts_with("attachment"))
                .unwrap_or_else(|| "attachment".to_string())
        };
        let mut out =
            axum::response::Response::new(axum::body::Body::from_stream(resp.bytes_stream()));
        *out.status_mut() = status;
        let h = out.headers_mut();
        for (name, value) in [
            (header::CONTENT_TYPE, ctype),
            (header::CONTENT_DISPOSITION, disposition),
        ] {
            if let Ok(v) = HeaderValue::from_str(&value) {
                h.insert(name, v);
            }
        }
        h.insert(
            header::X_CONTENT_TYPE_OPTIONS,
            HeaderValue::from_static("nosniff"),
        );
        h.insert(
            header::CONTENT_SECURITY_POLICY,
            HeaderValue::from_static("default-src 'none'; sandbox"),
        );
        h.insert(
            header::CACHE_CONTROL,
            HeaderValue::from_static("private, max-age=31536000, immutable"),
        );
        return Ok(out);
    }
    Err((StatusCode::NOT_FOUND, missing.to_string()))
}
