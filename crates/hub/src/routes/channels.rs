use std::collections::HashMap;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::auth::channel_caller::ChannelCaller;
use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::routes::chat_models::{
    ChannelResponse, ChatEvent, CreateChannelRequest, UpdateChannelRequest, WsServerMessage,
};
use crate::state::AppState;

/// Returns voice participants grouped by channel, enriched with each
/// member's display_name from the local users table. Lets the sidebar
/// show participant names nested under each voice-active channel rather
/// than just a count.
///
/// Shape: { channel_id: [{ public_key, display_name }] }. Channels with
/// zero participants are omitted. Invisible members are hidden from
/// everyone but themselves (decisions.md 2026-07-12 -- same gate as the
/// member roster's `reported_online`).
pub async fn voice_channel_participants(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<HashMap<String, Vec<VoiceParticipantInfo>>>, (StatusCode, String)> {
    let voice = state.voice_channels.read().await;

    // Collect every distinct pubkey first so we can look up display names
    // in one query. Avoids N round-trips for a hub with many in-voice users.
    let mut all_keys: std::collections::HashSet<String> = std::collections::HashSet::new();
    for members in voice.values() {
        for pk in members.keys() {
            all_keys.insert(pk.clone());
        }
    }
    let key_vec: Vec<String> = all_keys.iter().cloned().collect();
    let invisible = crate::routes::users::invisible_subset(&state, &key_vec).await;

    struct UserInfo {
        display_name: Option<String>,
        visiting_from: Option<String>,
    }
    let mut info_by_key: HashMap<String, UserInfo> = HashMap::new();
    if !all_keys.is_empty() {
        // sqlx doesn't have great IN-clause helpers; this loop is cheap and
        // bounded by hub size. The lookup itself is one indexed PK fetch.
        for key in &all_keys {
            // Same resolution as the WS roster, visitors included — a client
            // that refetches the roster must not lose the hub a visitor is
            // vouched by (alliances.md).
            let (display_name, visiting_from) =
                crate::routes::ws::voice_identity(&state, key).await;
            info_by_key.insert(
                key.clone(),
                UserInfo {
                    display_name,
                    visiting_from,
                },
            );
        }
    }

    let self_state = state.voice_self_state.read().await.clone();
    let cameras = state.video_channels.read().await.clone();
    let records = state.voice_device_records.read().await.clone();
    let chains = state.voice_device_chains.read().await.clone();
    let mut out: HashMap<String, Vec<VoiceParticipantInfo>> = HashMap::new();
    for (channel_id, members) in voice.iter() {
        let participants: Vec<VoiceParticipantInfo> = members
            .keys()
            .filter(|pk| **pk == user.public_key || !invisible.contains(*pk))
            .map(|pk| {
                let info = info_by_key.get(pk);
                VoiceParticipantInfo {
                    public_key: pk.clone(),
                    display_name: info.and_then(|i| i.display_name.clone()),
                    visiting_from: info.and_then(|i| i.visiting_from.clone()),
                    muted: self_state.get(pk).is_some_and(|s| s.0),
                    deafened: self_state.get(pk).is_some_and(|s| s.1),
                    camera: cameras.get(channel_id).is_some_and(|on| on.contains(pk)),
                    device_record: records.get(pk).cloned(),
                    device_chain: chains.get(pk).cloned(),
                }
            })
            .collect();
        if !participants.is_empty() {
            out.insert(channel_id.clone(), participants);
        }
    }
    let reach = crate::allied::reach(&state, &user.public_key).await;
    for (channel_id, room) in state.allied.rooms().await {
        if !reach.open.contains(&channel_id) || room.participants.is_empty() {
            continue;
        }
        let people = room
            .participants
            .into_iter()
            .map(|p| VoiceParticipantInfo {
                public_key: p.public_key,
                display_name: p.display_name,
                visiting_from: p.visiting_from,
                muted: p.muted,
                deafened: p.deafened,
                camera: p.camera,
                device_record: None,
                device_chain: None,
            })
            .collect();
        out.insert(channel_id, people);
    }
    Ok(Json(out))
}

#[derive(serde::Serialize)]
pub struct VoiceParticipantInfo {
    pub public_key: String,
    pub display_name: Option<String>,
    /// The hub vouching for an alliance-voice visitor; absent for members.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub visiting_from: Option<String>,
    pub muted: bool,
    pub deafened: bool,
    /// Whether their camera is on, for whoever looks from outside the room.
    pub camera: bool,
    /// The device record the participant joined with, when it joined with one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_record: Option<wavvon_identity::DeviceKeyRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
}

pub async fn create_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateChannelRequest>,
) -> Result<(StatusCode, Json<ChannelResponse>), (StatusCode, String)> {
    // Creating a channel under a parent category is "acting on" that
    // existing channel, so it's gated by the parent's cascaded
    // CHANNELS_MANAGE. Root-level creation has no channel to cascade
    // through, so it stays on the hub-wide check.
    let perms = match &req.parent_id {
        Some(parent_id) => {
            permissions::channel_permissions(&state.db, &user.public_key, parent_id).await?
        }
        None => permissions::user_permissions(&state.db, &user.public_key).await?,
    };
    perms.require(permissions::CHANNELS_MANAGE)?;

    // Validate parent if specified
    if let Some(parent_id) = &req.parent_id {
        let parent_is_category: Option<bool> =
            sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
                .bind(parent_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        match parent_is_category {
            None => {
                return Err((
                    StatusCode::NOT_FOUND,
                    "Parent channel not found".to_string(),
                ))
            }
            Some(false) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Parent must be a category".to_string(),
                ))
            }
            _ => {}
        }
    }

    // Enforce max_channel_depth
    let max_depth = read_max_depth(&state.db).await;
    if max_depth > 0 {
        let new_depth = node_depth(&state.db, req.parent_id.as_deref()).await?;
        let max_code_depth = max_depth - 1;
        if new_depth > max_code_depth {
            return Err((StatusCode::BAD_REQUEST, "depth_exceeded".to_string()));
        }
        if req.is_category && new_depth >= max_code_depth {
            return Err((StatusCode::BAD_REQUEST, "category_at_max_depth".to_string()));
        }
    }

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();

    // Validate channel_type: "text", "voice", "forum", "banner", or "spawner" on
    // leaf channels. Only a voice channel can be joined for voice.
    let channel_type = if req.is_category {
        "text".to_string()
    } else {
        match req.channel_type.as_deref() {
            None | Some("text") => "text".to_string(),
            Some("voice") => "voice".to_string(),
            Some("forum") => "forum".to_string(),
            Some("banner") => "banner".to_string(),
            Some("spawner") => "spawner".to_string(),
            Some(other) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("unknown channel_type: {other}"),
                ))
            }
        }
    };

    if req.spawner_name_template.is_some() && channel_type != "spawner" {
        return Err((
            StatusCode::BAD_REQUEST,
            "spawner_name_template is only valid for spawner channels".to_string(),
        ));
    }

    if channel_type == "banner" {
        if req.banner_url.is_some() && req.banner_file_id.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "banner_url and banner_file_id are mutually exclusive".to_string(),
            ));
        }
        if let Some(ref url) = req.banner_url {
            if !url.starts_with("https://") {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "banner_url must be an https:// URL".to_string(),
                ));
            }
        }
    } else {
        if req.banner_url.is_some() || req.banner_file_id.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "banner_url and banner_file_id are only valid for banner channels".to_string(),
            ));
        }
    }

    // Append at the end of the current order
    let next_order: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(display_order), -1) + 1 FROM channels")
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // A category is never left to inherit: it is what its channels inherit.
    let default_shown = if req.is_category {
        Some(req.default_shown.unwrap_or(true))
    } else {
        req.default_shown
    };

    sqlx::query(
        "INSERT INTO channels (id, name, created_by, parent_id, is_category, display_order, description, channel_type, created_at, banner_url, banner_file_id, spawner_name_template, nsfw, default_shown)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14)",
    )
    .bind(&id)
    .bind(&req.name)
    .bind(&user.public_key)
    .bind(&req.parent_id)
    .bind(req.is_category)
    .bind(next_order)
    .bind(&req.description)
    .bind(&channel_type)
    .bind(now)
    .bind(&req.banner_url)
    .bind(&req.banner_file_id)
    .bind(&req.spawner_name_template)
    .bind(req.nsfw)
    .bind(default_shown)
    .execute(&state.db)
    .await
    .map_err(|e| {
        if matches!(&e, sqlx::Error::Database(dbe) if dbe.code().is_some_and(|c| c == "23505")) {
            (StatusCode::CONFLICT, format!("Channel '{}' already exists", req.name))
        } else {
            (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
        }
    })?;

    // A channel this fresh carries no overwrites, so this is the creator own
    // hub-wide answer — but it is computed, not assumed, so the field means the
    // same thing here as in the list.
    let can_move_members = permissions::channel_permissions(&state.db, &user.public_key, &id)
        .await
        .map(|p| p.has(permissions::VOICE_MOVE_MEMBERS))
        .unwrap_or(false);
    let shown = crate::routes::channel_visibility::is_shown(&state.db, &user.public_key, &id).await;

    let resp = ChannelResponse {
        can_move_members,
        default_shown,
        shown,
        id: id.clone(),
        name: req.name.clone(),
        created_by: user.public_key.clone(),
        parent_id: req.parent_id.clone(),
        is_category: req.is_category,
        display_order: next_order,
        description: req.description.clone(),
        icon: None,
        color: None,
        custom_icon_svg: None,
        created_at: now,
        channel_type,
        banner_url: req.banner_url.clone(),
        banner_file_id: req.banner_file_id.clone(),
        is_temporary: false,
        owner_pubkey: None,
        spawner_name_template: req.spawner_name_template.clone(),
        event_id: None,
        forum_require_tag: false,
        nsfw: req.nsfw,
        slowmode_secs: 0,
    };

    // Publish channel.created audit event.
    {
        let state_c = state.clone();
        let ch_id = id.clone();
        let ch_name = req.name.clone();
        let creator = user.public_key.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "channel.created",
                Some(&creator),
                None,
                Some(&ch_id),
                serde_json::json!({ "channel_id": ch_id, "name": ch_name }),
            )
            .await;
        });
    }

    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(&WsServerMessage::ChannelsUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state.chat_tx.send((ChatEvent::ChannelsUpdated, json));

    Ok((StatusCode::CREATED, Json(resp)))
}

pub async fn update_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<UpdateChannelRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Acting on a specific existing channel -- cascade through it.
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;

    let existing_row: Option<(String, bool, Option<String>)> = sqlx::query_as(
        "SELECT channel_type, is_temporary, owner_pubkey FROM channels WHERE id = $1",
    )
    .bind(&channel_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let (existing_type, is_temporary, owner_pubkey) =
        existing_row.ok_or_else(|| (StatusCode::NOT_FOUND, "Channel not found".to_string()))?;

    let changing_structure = req.name.is_some()
        || req.default_shown.is_some()
        || req.description.is_some()
        || req.parent_id.is_some()
        || req.banner_url.is_some()
        || req.banner_file_id.is_some()
        || req.nsfw.is_some()
        || req.slowmode_secs.is_some();
    if req
        .slowmode_secs
        .is_some_and(|s| !(0..=MAX_SLOWMODE_SECS).contains(&s))
    {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("slowmode_secs must be 0 to {MAX_SLOWMODE_SECS}"),
        ));
    }
    let changing_appearance =
        req.icon.is_some() || req.color.is_some() || req.custom_icon_svg.is_some();
    if let Some(mtp) = req.min_talk_power {
        crate::routes::input::require_talk_power(mtp, "min_talk_power")?;
    }
    let changing_talk_power = req.min_talk_power.is_some();
    let changing_retention = req.retention_days.is_some();
    let changing_forum_require_tag = req.forum_require_tag.is_some();
    // Text and voice both carry a chat, so a channel can switch between them
    // keeping its history: the step an admin takes after an upgrade to turn
    // the rooms people talked in into voice channels.
    if let Some(ct) = req.channel_type.as_deref() {
        let switchable = |t: &str| t == "text" || t == "voice";
        if !switchable(ct) || !switchable(&existing_type) {
            return Err((
                StatusCode::BAD_REQUEST,
                "channel_type can only switch between text and voice".to_string(),
            ));
        }
        perms.require(permissions::CHANNELS_MANAGE)?;
    }

    // Owner powers, v1: rename only (temp-voice-channels.md §3). A temp
    // channel's owner may change its name without CHANNELS_MANAGE, but any
    // other structural field in the same request still requires it.
    let owner_rename_only = is_temporary
        && owner_pubkey.as_deref() == Some(user.public_key.as_str())
        && req.name.is_some()
        && req.default_shown.is_none()
        && req.description.is_none()
        && req.parent_id.is_none()
        && req.banner_url.is_none()
        && req.banner_file_id.is_none()
        && req.nsfw.is_none();

    if changing_structure && !owner_rename_only {
        perms.require(permissions::CHANNELS_MANAGE)?;
    }
    if changing_appearance {
        perms.require(permissions::CHANNELS_APPEARANCE)?;
    }
    if changing_talk_power || changing_retention {
        perms.require(permissions::CHANNELS_MANAGE)?;
    }
    if changing_forum_require_tag {
        if existing_type != "forum" {
            return Err((
                StatusCode::BAD_REQUEST,
                "forum_require_tag is only valid for forum channels".to_string(),
            ));
        }
        perms.require(permissions::FORUM_POSTS_MANAGE)?;
    }

    if let Some(Some(parent_id)) = &req.parent_id {
        if parent_id == &channel_id {
            return Err((
                StatusCode::BAD_REQUEST,
                "A channel can't be its own parent".to_string(),
            ));
        }
        let parent_is_category: Option<bool> =
            sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
                .bind(parent_id)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        match parent_is_category {
            None => {
                return Err((
                    StatusCode::NOT_FOUND,
                    "Parent channel not found".to_string(),
                ))
            }
            Some(false) => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "Parent must be a category".to_string(),
                ))
            }
            _ => {}
        }

        // Server-side cycle detection
        if is_ancestor(&state.db, &channel_id, parent_id).await? {
            return Err((
                StatusCode::BAD_REQUEST,
                "Cannot move a channel into its own descendant".to_string(),
            ));
        }
        // Depth enforcement
        let max_depth = read_max_depth(&state.db).await;
        if max_depth > 0 {
            let parent_depth = node_depth(&state.db, Some(parent_id)).await?;
            let moved_depth = parent_depth + 1;
            let max_code_depth = max_depth - 1;
            if moved_depth > max_code_depth {
                return Err((StatusCode::BAD_REQUEST, "depth_exceeded".to_string()));
            }
            let is_cat: bool = sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
                .bind(&channel_id)
                .fetch_one(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if is_cat && moved_depth >= max_code_depth {
                return Err((StatusCode::BAD_REQUEST, "category_at_max_depth".to_string()));
            }
        }
    }

    if req.default_shown == Some(None) {
        let is_category: bool =
            sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
                .bind(&channel_id)
                .fetch_one(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if is_category {
            return Err((
                StatusCode::BAD_REQUEST,
                "A category has no category to inherit default_shown from".to_string(),
            ));
        }
    }

    // Banner field validation
    if req.banner_url.is_some() || req.banner_file_id.is_some() {
        if existing_type != "banner" {
            return Err((
                StatusCode::BAD_REQUEST,
                "banner_url and banner_file_id are only valid for banner channels".to_string(),
            ));
        }
        if let Some(ref url) = req.banner_url {
            if !url.starts_with("https://") {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "banner_url must be an https:// URL".to_string(),
                ));
            }
        }
        if let Some(ref fid) = req.banner_file_id {
            let valid: Option<String> = sqlx::query_scalar(
                "SELECT a.id FROM attachments a JOIN attachment_blobs b ON b.sha256 = a.sha256
                 WHERE a.id = $1 AND a.channel_id = $2 AND b.kind = 'image'
                   AND a.removed_at IS NULL AND a.expired_at IS NULL",
            )
            .bind(fid)
            .bind(&channel_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if valid.is_none() {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "banner_file_id must reference an image uploaded to this channel".to_string(),
                ));
            }
        }
        if req.banner_url.is_some() && req.banner_file_id.is_some() {
            return Err((
                StatusCode::BAD_REQUEST,
                "banner_url and banner_file_id are mutually exclusive".to_string(),
            ));
        }
    }

    let needs_update = req.description.is_some()
        || req.icon.is_some()
        || req.color.is_some()
        || req.custom_icon_svg.is_some()
        || req.parent_id.is_some()
        || req.min_talk_power.is_some()
        || req.retention_days.is_some()
        || req.banner_url.is_some()
        || req.banner_file_id.is_some()
        || req.forum_require_tag.is_some()
        || req.nsfw.is_some()
        || req.slowmode_secs.is_some()
        || req.channel_type.is_some()
        || req.default_shown.is_some();

    if needs_update {
        let mut qb = sqlx::QueryBuilder::new("UPDATE channels SET ");
        let mut sep = qb.separated(", ");
        if let Some(description) = &req.description {
            sep.push("description = ");
            sep.push_bind_unseparated(description.as_deref().filter(|d| !d.is_empty()));
        }
        if let Some(icon_opt) = &req.icon {
            sep.push("icon = ");
            sep.push_bind_unseparated(icon_opt.as_deref());
        }
        if let Some(color_opt) = &req.color {
            sep.push("color = ");
            sep.push_bind_unseparated(color_opt.as_deref());
        }
        if let Some(svg_opt) = &req.custom_icon_svg {
            sep.push("custom_icon_svg = ");
            sep.push_bind_unseparated(svg_opt.as_deref());
        }
        if let Some(parent_option) = &req.parent_id {
            sep.push("parent_id = ");
            sep.push_bind_unseparated(parent_option.as_deref());
        }
        if let Some(mtp) = req.min_talk_power {
            sep.push("min_talk_power = ");
            sep.push_bind_unseparated(mtp);
        }
        if let Some(rd_opt) = &req.retention_days {
            sep.push("retention_days = ");
            sep.push_bind_unseparated(*rd_opt);
        }
        // Setting one banner source atomically clears the other — the two are
        // mutually exclusive (validated above) and the PATCH surface has no
        // way to send an explicit NULL, so without this a url->upload switch
        // would leave the stale banner_url shadowing the new image.
        if req.banner_url.is_some() {
            sep.push("banner_url = ");
            sep.push_bind_unseparated(req.banner_url.as_deref());
            sep.push("banner_file_id = NULL");
        }
        if req.banner_file_id.is_some() {
            sep.push("banner_file_id = ");
            sep.push_bind_unseparated(req.banner_file_id.as_deref());
            sep.push("banner_url = NULL");
        }
        if let Some(require_tag) = req.forum_require_tag {
            sep.push("forum_require_tag = ");
            sep.push_bind_unseparated(require_tag);
        }
        if let Some(nsfw) = req.nsfw {
            sep.push("nsfw = ");
            sep.push_bind_unseparated(nsfw);
        }
        if let Some(secs) = req.slowmode_secs {
            sep.push("slowmode_secs = ");
            sep.push_bind_unseparated(secs);
        }
        if let Some(ct) = req.channel_type.as_deref() {
            sep.push("channel_type = ");
            sep.push_bind_unseparated(ct);
        }
        if let Some(default_shown) = req.default_shown {
            sep.push("default_shown = ");
            sep.push_bind_unseparated(default_shown);
        }
        qb.push(" WHERE id = ");
        qb.push_bind(&channel_id);
        qb.build()
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(name) = &req.name {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "Channel name cannot be empty".to_string(),
            ));
        }
        // The channels.name column has a UNIQUE constraint, so collisions
        // surface as a constraint error -- map to 409 for a clearer
        // client-side message than "DB error: ...".
        match sqlx::query("UPDATE channels SET name = $1 WHERE id = $2")
            .bind(trimmed)
            .bind(&channel_id)
            .execute(&state.db)
            .await
        {
            Ok(_) => {}
            Err(sqlx::Error::Database(e)) if e.code().is_some_and(|c| c == "23505") => {
                return Err((
                    StatusCode::CONFLICT,
                    "A channel with that name already exists".to_string(),
                ))
            }
            Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))),
        }
    }

    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(&WsServerMessage::ChannelsUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state.chat_tx.send((ChatEvent::ChannelsUpdated, json));

    Ok(StatusCode::OK)
}

/// The longest slowmode a channel takes: six hours.
const MAX_SLOWMODE_SECS: i32 = 6 * 3600;

pub async fn list_channels(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<ChannelResponse>>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, ChannelRow>(
        "SELECT id, name, created_by, parent_id, is_category, display_order, description, icon, color, custom_icon_svg, created_at, channel_type, banner_url, banner_file_id, is_temporary, owner_pubkey, spawner_name_template, event_id, forum_require_tag, nsfw, slowmode_secs, default_shown
         FROM channels
         ORDER BY display_order, created_at",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Visibility gating (§3.5): drop any channel the caller can neither read
    // nor join, once the ancestor-chain overwrite cascade is applied. Hidden
    // channels never reach the client -- no client-side secret-keeping
    // needed.
    //
    // **read OR voice-join, and only here** (permissions.md §3, "the split
    // that must not be got wrong"). A channel you may only talk in has to
    // reach the client or the permission is inert and nothing renders. The
    // WS auto-subscribe in `ws/connection.rs` asks the opposite question --
    // read *only* -- because a channel arriving on the voice-join condition
    // alone must never be subscribed, or its messages, edits, typing and
    // reactions ride the socket into a client that may not read them. Those
    // two call sites had one meaning before this; conflating them again is a
    // data leak rather than a UI bug.
    let readable = permissions::channels_with_permission(
        &state.db,
        &user.public_key,
        permissions::MESSAGES_READ,
    )
    .await?;
    let joinable =
        permissions::channels_with_permission(&state.db, &user.public_key, permissions::VOICE_JOIN)
            .await?;
    // events.md §7.1: which channels the caller may move members *into*, so a
    // destination picker can offer only those.
    let movable = permissions::channels_with_permission(
        &state.db,
        &user.public_key,
        permissions::VOICE_MOVE_MEMBERS,
    )
    .await?;

    let visibility =
        crate::routes::channel_visibility::Visibility::load(&state.db, &user.public_key)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let channels = rows
        .into_iter()
        .filter(|r| readable.contains(&r.id) || joinable.contains(&r.id))
        .map(|r| ChannelResponse {
            can_move_members: movable.contains(&r.id),
            shown: visibility.shown(&r.id),
            default_shown: r.default_shown,
            id: r.id,
            name: r.name,
            created_by: r.created_by,
            parent_id: r.parent_id,
            is_category: r.is_category,
            display_order: r.display_order,
            description: r.description,
            icon: r.icon,
            color: r.color,
            custom_icon_svg: r.custom_icon_svg,
            created_at: r.created_at,
            channel_type: r.channel_type,
            banner_url: r.banner_url,
            banner_file_id: r.banner_file_id,
            is_temporary: r.is_temporary,
            owner_pubkey: r.owner_pubkey,
            spawner_name_template: r.spawner_name_template,
            event_id: r.event_id,
            forum_require_tag: r.forum_require_tag,
            nsfw: r.nsfw,
            slowmode_secs: r.slowmode_secs,
        })
        .collect();

    Ok(Json(channels))
}

#[derive(serde::Deserialize)]
pub struct ReorderRequest {
    /// Ordered list of channel IDs as they should appear
    pub channel_ids: Vec<String>,
}

pub async fn reorder_channels(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<ReorderRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::CHANNELS_MANAGE)?;

    // Assign sequential display_order values
    for (index, channel_id) in req.channel_ids.iter().enumerate() {
        sqlx::query("UPDATE channels SET display_order = $1 WHERE id = $2")
            .bind(index as i64)
            .bind(channel_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(&WsServerMessage::ChannelsUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state.chat_tx.send((ChatEvent::ChannelsUpdated, json));

    Ok(StatusCode::OK)
}

/// `root` plus every descendant in the `channels` tree (any depth, any type),
/// in no particular order. The `seen` set also guards against a malformed
/// parent cycle.
pub(crate) async fn channel_subtree_ids(
    db: &sqlx::PgPool,
    root: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
    seen.insert(root.to_string());
    let mut frontier: Vec<String> = vec![root.to_string()];
    while !frontier.is_empty() {
        let children: Vec<String> =
            sqlx::query_scalar("SELECT id FROM channels WHERE parent_id = ANY($1)")
                .bind(&frontier)
                .fetch_all(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        frontier = children
            .into_iter()
            .filter(|c| seen.insert(c.clone()))
            .collect();
    }
    Ok(seen.into_iter().collect())
}

/// Deletes `ids` and every row that references them, in one transaction.
///
/// The tables listed reference `channels(id)` without `ON DELETE CASCADE`;
/// missing one used to let the earlier deletes commit and the last one fail
/// on the foreign key -- a 500, the channel still there, its history gone.
/// The others cascade. Every path that deletes a channel goes through here.
pub(crate) async fn delete_channels(db: &sqlx::PgPool, ids: &[String]) -> Result<(), sqlx::Error> {
    let mut tx = db.begin().await?;
    for table in [
        "messages",
        "polls",
        "hub_events",
        "webhooks",
        "channel_bans",
        "channel_settings",
        "alliance_shared_channels",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE channel_id = ANY($1)"))
            .bind(ids)
            .execute(&mut *tx)
            .await?;
    }
    sqlx::query("DELETE FROM channels WHERE id = ANY($1)")
        .bind(ids)
        .execute(&mut *tx)
        .await?;
    tx.commit().await
}

pub async fn delete_channel(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Acting on a specific existing channel -- cascade through it.
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(permissions::CHANNELS_MANAGE)?;

    // Check if channel exists
    let exists: Option<bool> = sqlx::query_scalar("SELECT is_category FROM channels WHERE id = $1")
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    // Delete the channel and everything nested under it rather than refusing.
    let ids = channel_subtree_ids(&state.db, &channel_id).await?;

    delete_channels(&state.db, &ids)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Publish channel.deleted audit event.
    {
        let state_c = state.clone();
        let ch_id = channel_id.clone();
        let actor = user.public_key.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "channel.deleted",
                Some(&actor),
                None,
                Some(&ch_id),
                serde_json::json!({ "channel_id": ch_id }),
            )
            .await;
        });
    }

    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(&WsServerMessage::ChannelsUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state.chat_tx.send((ChatEvent::ChannelsUpdated, json));

    Ok(StatusCode::NO_CONTENT)
}

#[derive(sqlx::FromRow)]
struct ChannelRow {
    id: String,
    name: String,
    created_by: String,
    parent_id: Option<String>,
    is_category: bool,
    display_order: i64,
    description: Option<String>,
    icon: Option<String>,
    color: Option<String>,
    custom_icon_svg: Option<String>,
    created_at: i64,
    channel_type: String,
    banner_url: Option<String>,
    banner_file_id: Option<String>,
    is_temporary: bool,
    owner_pubkey: Option<String>,
    spawner_name_template: Option<String>,
    event_id: Option<String>,
    forum_require_tag: bool,
    nsfw: bool,
    slowmode_secs: i32,
    default_shown: Option<bool>,
}

/// Returns the code-depth a new item would sit at if placed under `parent_id`
/// (0 = root-level, 1 = one level down, etc.).
pub(crate) async fn node_depth(
    db: &sqlx::PgPool,
    parent_id: Option<&str>,
) -> Result<u32, (StatusCode, String)> {
    let Some(pid) = parent_id else { return Ok(0) };
    let mut depth = 1u32;
    let mut current = pid.to_string();
    loop {
        let parent: Option<String> =
            sqlx::query_scalar("SELECT parent_id FROM channels WHERE id = $1")
                .bind(&current)
                .fetch_optional(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
                .flatten();
        match parent {
            None => break,
            Some(p) => {
                depth += 1;
                current = p;
                if depth > 50 {
                    return Err((
                        StatusCode::BAD_REQUEST,
                        "Channel nesting depth exceeds safety limit".to_string(),
                    ));
                }
            }
        }
    }
    Ok(depth)
}

/// Returns true if `candidate` is an ancestor of `start`
/// (i.e. walking up from `start` eventually reaches `candidate`).
/// Used for server-side cycle detection.
async fn is_ancestor(
    db: &sqlx::PgPool,
    candidate: &str,
    start: &str,
) -> Result<bool, (StatusCode, String)> {
    let mut current = start.to_string();
    for _ in 0..50 {
        let parent: Option<String> =
            sqlx::query_scalar("SELECT parent_id FROM channels WHERE id = $1")
                .bind(&current)
                .fetch_optional(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
                .flatten();
        match parent {
            None => return Ok(false),
            Some(p) if p == candidate => return Ok(true),
            Some(p) => current = p,
        }
    }
    Ok(false)
}

// ---------------------------------------------------------------------------
// Join-to-create temporary voice channels (temp-voice-channels.md §2)
// ---------------------------------------------------------------------------

/// Result of successfully spawning a join-to-create temp voice room.
pub struct SpawnedTempChannel {
    pub id: String,
    pub name: String,
}

/// Creates a personal temp voice room as a sibling of `spawner_id` for
/// `joiner_pubkey`. The room takes the spawner's `parent_id` and is placed
/// immediately after it in display order, so the ancestor-chain permission
/// cascade applies unchanged and depth can never exceed the spawner's own.
///
/// The name comes from the spawner's `spawner_name_template` (default
/// `"{user}'s room"`), with `{user}` substituted by `joiner_display_name`
/// (or a short slice of the pubkey if the joiner has none set). Because
/// `channels.name` is UNIQUE, a collision appends " 2", " 3", ... up to a
/// bounded retry.
///
/// Called from the voice-join WS handler; factored out here so it's
/// unit-testable independent of the WS transport.
pub async fn spawn_temp_channel(
    db: &sqlx::PgPool,
    spawner_id: &str,
    joiner_pubkey: &str,
    joiner_display_name: Option<&str>,
) -> Result<SpawnedTempChannel, (StatusCode, String)> {
    let row: Option<(Option<String>, i64, String, Option<String>)> = sqlx::query_as(
        "SELECT parent_id, display_order, channel_type, spawner_name_template
         FROM channels WHERE id = $1",
    )
    .bind(spawner_id)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (parent_id, spawner_order, channel_type, template) = row.ok_or_else(|| {
        (
            StatusCode::NOT_FOUND,
            "Spawner channel not found".to_string(),
        )
    })?;
    if channel_type != "spawner" {
        return Err((
            StatusCode::BAD_REQUEST,
            "Channel is not a spawner".to_string(),
        ));
    }

    let template = template.unwrap_or_else(|| "{user}'s room".to_string());
    let fallback_label = &joiner_pubkey[..8.min(joiner_pubkey.len())];
    let user_label = joiner_display_name
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(fallback_label);
    let base_name = template.replace("{user}", user_label);

    // Make room right after the spawner among its siblings.
    sqlx::query(
        "UPDATE channels SET display_order = display_order + 1
         WHERE parent_id IS NOT DISTINCT FROM $1 AND display_order > $2",
    )
    .bind(&parent_id)
    .bind(spawner_order)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let new_order = spawner_order + 1;
    let now = crate::auth::handlers::unix_timestamp();

    let mut name = base_name.clone();
    let mut attempt = 0u32;
    loop {
        let id = Uuid::new_v4().to_string();
        let result = sqlx::query(
            "INSERT INTO channels
                (id, name, created_by, parent_id, is_category, display_order, channel_type, created_at, is_temporary, owner_pubkey)
             VALUES ($1, $2, $3, $4, FALSE, $5, 'voice', $6, TRUE, $7)",
        )
        .bind(&id)
        .bind(&name)
        .bind(joiner_pubkey)
        .bind(&parent_id)
        .bind(new_order)
        .bind(now)
        .bind(joiner_pubkey)
        .execute(db)
        .await;

        match result {
            Ok(_) => return Ok(SpawnedTempChannel { id, name }),
            Err(sqlx::Error::Database(dbe)) if dbe.code().is_some_and(|c| c == "23505") => {
                attempt += 1;
                if attempt > 50 {
                    return Err((
                        StatusCode::CONFLICT,
                        "Could not allocate a unique room name".to_string(),
                    ));
                }
                name = format!("{base_name} {}", attempt + 1);
            }
            Err(e) => return Err((StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))),
        }
    }
}

pub(crate) async fn read_max_depth(db: &sqlx::PgPool) -> u32 {
    sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'max_channel_depth'",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .and_then(|v| v.parse().ok())
    .unwrap_or(0)
}

// ---------------------------------------------------------------------------
// Unread counts (Feature 2)
// ---------------------------------------------------------------------------

#[derive(serde::Serialize, serde::Deserialize)]
pub struct UnreadCount {
    pub channel_id: String,
    pub unread_count: i64,
    /// Of those, the ones addressed to this member: mentions and replies.
    pub mention_count: i64,
    /// Whether the member shows the channel (channel-browse.md). A hidden
    /// channel is still reported, so Browse channels can mark new activity,
    /// but it adds nothing to the hub's total.
    pub shown: bool,
    /// Up to where they read (unix ms, 0 = never): an allied hub counts its own
    /// member's mentions from there.
    #[serde(default)]
    pub last_read_at: i64,
}

/// GET /channels/unread — returns [{channel_id, unread_count}] for every
/// non-category channel the authenticated user can read.
pub async fn get_unread_counts(
    State(state): State<Arc<AppState>>,
    user: ChannelCaller,
) -> Result<Json<Vec<UnreadCount>>, (StatusCode, String)> {
    // A channel the caller cannot read is not reported at all: its id and
    // its activity are the hub's to keep.
    let readable = user.readable_channels(&state.db).await?;
    let channel_ids: Vec<String> =
        sqlx::query_scalar("SELECT id FROM channels WHERE is_category = false")
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .into_iter()
            .filter(|id| readable.contains(id))
            .collect();
    let visibility =
        crate::routes::channel_visibility::Visibility::load(&state.db, &user.public_key)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mentions = crate::routes::notifications::unread_counts(&state.db, &user.public_key)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let mut result = Vec::with_capacity(channel_ids.len());
    for channel_id in channel_ids {
        // Look up last_read_at for this user/channel; default to 0 (never read).
        let last_read_at: i64 = sqlx::query_scalar(
            "SELECT last_read_at FROM channel_last_read WHERE user_pubkey = $1 AND channel_id = $2",
        )
        .bind(&user.public_key)
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .unwrap_or(0);

        // A forum's posts and replies are news as messages are; they are dated
        // in seconds, the marker in milliseconds.
        let unread_count: i64 = sqlx::query_scalar(
            "SELECT (SELECT COUNT(*) FROM messages WHERE channel_id = $1 AND created_at > $2)
                  + (SELECT COUNT(*) FROM posts
                      WHERE channel_id = $1 AND created_at * 1000 > $2
                        AND deleted_at IS NULL AND author_pubkey <> $3)
                  + (SELECT COUNT(*) FROM post_replies r JOIN posts p ON p.id = r.post_id
                      WHERE p.channel_id = $1 AND r.created_at * 1000 > $2
                        AND r.deleted_at IS NULL AND p.deleted_at IS NULL
                        AND r.author_pubkey <> $3)",
        )
        .bind(&channel_id)
        .bind(last_read_at)
        .bind(&user.public_key)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        let mention_count = mentions.get(&channel_id).copied().unwrap_or(0);
        result.push(UnreadCount {
            shown: visibility.shown(&channel_id),
            channel_id,
            unread_count,
            mention_count,
            last_read_at,
        });
    }

    if user.visitor.is_none() {
        result.extend(crate::allied::unread(&state, &user.public_key).await?);
    }
    Ok(Json(result))
}

#[derive(serde::Deserialize)]
pub struct MarkReadRequest {
    /// Mark unread from this message: the marker lands just before it.
    pub message_id: Option<String>,
}

#[derive(serde::Serialize)]
pub struct MarkReadResponse {
    /// The marker before this call (unix ms, 0 = never read): a client opening
    /// the channel draws its new-messages divider above the first later message.
    pub previous_last_read_at: i64,
}

/// POST /channels/:id/read — upsert last_read_at for the authenticated user.
/// With `message_id`, the marker moves back to just before that message
/// ("mark unread"); without, it moves to now.
pub async fn mark_channel_read(
    State(state): State<Arc<AppState>>,
    user: ChannelCaller,
    Path(channel_id): Path<String>,
    body: Option<Json<MarkReadRequest>>,
) -> Result<Json<MarkReadResponse>, (StatusCode, String)> {
    // Verify the channel exists
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }
    if user.visitor.is_some() {
        user.channel_permissions(&state.db, &channel_id)
            .await?
            .require(permissions::MESSAGES_READ)?;
    }

    let previous_last_read_at: i64 = sqlx::query_scalar(
        "SELECT last_read_at FROM channel_last_read WHERE user_pubkey = $1 AND channel_id = $2",
    )
    .bind(&user.public_key)
    .bind(&channel_id)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .unwrap_or(0);

    let marker = match body.and_then(|Json(b)| b.message_id) {
        Some(message_id) => {
            let created_at: Option<i64> = sqlx::query_scalar(
                "SELECT created_at FROM messages WHERE id = $1 AND channel_id = $2",
            )
            .bind(&message_id)
            .bind(&channel_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            created_at.ok_or((StatusCode::NOT_FOUND, "Message not found".to_string()))? - 1
        }
        None => crate::auth::handlers::unix_timestamp_ms(),
    };
    sqlx::query(
        "INSERT INTO channel_last_read (user_pubkey, channel_id, last_read_at)
         VALUES ($1, $2, $3)
         ON CONFLICT(user_pubkey, channel_id) DO UPDATE SET last_read_at = excluded.last_read_at",
    )
    .bind(&user.public_key)
    .bind(&channel_id)
    .bind(marker)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(MarkReadResponse {
        previous_last_read_at,
    }))
}
