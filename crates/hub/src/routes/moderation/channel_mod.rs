use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, CHANNELS_MANAGE, MODERATION_BAN_PERMANENT, MODERATION_MUTE};
use crate::routes::chat_models::WsServerMessage;
use crate::routes::moderation_models::*;
use crate::state::AppState;

use super::models::{
    acting_visitor, require_can_moderate, require_visitor_can, ChannelBanRow, VoiceMuteRow,
};

// --- Voice Mute ---

pub async fn voice_mute(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<VoiceMuteRequest>,
) -> Result<(StatusCode, Json<VoiceMuteResponse>), (StatusCode, String)> {
    require_can_moderate(
        &state,
        &user.public_key,
        &req.target_public_key,
        MODERATION_MUTE,
    )
    .await?;

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO voice_mutes (target_public_key, muted_by, reason, created_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (target_public_key) DO UPDATE SET muted_by = excluded.muted_by, reason = excluded.reason, created_at = excluded.created_at",
    )
    .bind(&req.target_public_key)
    .bind(&user.public_key)
    .bind(&req.reason)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Access narrowed: the open socket computes it again and leaves the voice
    // room it may no longer be in. Closing the socket instead disconnected the
    // member from the whole hub (#490).
    state
        .recheck_access_of(Some(vec![req.target_public_key.clone()]))
        .await;

    Ok((
        StatusCode::CREATED,
        Json(VoiceMuteResponse {
            target_public_key: req.target_public_key,
            muted_by: user.public_key,
            reason: req.reason,
            created_at: now,
        }),
    ))
}

pub async fn voice_unmute(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(target_key): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_MUTE)?;

    sqlx::query("DELETE FROM voice_mutes WHERE target_public_key = $1")
        .bind(&target_key)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_voice_mutes(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<VoiceMuteResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_MUTE)?;

    let rows = sqlx::query_as::<_, VoiceMuteRow>(
        "SELECT target_public_key, muted_by, reason, created_at FROM voice_mutes ORDER BY created_at DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| VoiceMuteResponse {
                target_public_key: r.target_public_key,
                muted_by: r.muted_by,
                reason: r.reason,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

// --- Talk Power ---

pub async fn set_talk_power(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<SetTalkPowerRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(CHANNELS_MANAGE)?;
    crate::routes::input::require_talk_power(req.min_talk_power, "min_talk_power")?;

    let exists: Option<i64> = sqlx::query_scalar("SELECT 1::BIGINT FROM channels WHERE id = $1")
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .map_err(crate::routes::input::db_error)?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }

    sqlx::query(
        "INSERT INTO channel_settings (channel_id, min_talk_power) VALUES ($1, $2)
         ON CONFLICT(channel_id) DO UPDATE SET min_talk_power = $3",
    )
    .bind(&channel_id)
    .bind(req.min_talk_power)
    .bind(req.min_talk_power)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::OK)
}

pub async fn get_talk_power(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<TalkPowerResponse>, (StatusCode, String)> {
    let min_talk_power: i64 =
        sqlx::query_scalar("SELECT min_talk_power FROM channel_settings WHERE channel_id = $1")
            .bind(&channel_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .unwrap_or(0);

    Ok(Json(TalkPowerResponse {
        channel_id,
        min_talk_power,
    }))
}

// --- Channel-scoped bans (routes under /channels/:id/bans) ---

pub async fn channel_ban(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<ChannelBanByPubkeyRequest>,
) -> Result<(StatusCode, Json<ChannelBanByPubkeyResponse>), (StatusCode, String)> {
    require_can_moderate(
        &state,
        &user.public_key,
        &req.pubkey,
        MODERATION_BAN_PERMANENT,
    )
    .await?;

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO channel_bans (channel_id, target_public_key, banned_by, reason, created_at) VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (channel_id, target_public_key) DO UPDATE SET banned_by = excluded.banned_by, reason = excluded.reason, created_at = excluded.created_at",
    )
    .bind(&channel_id)
    .bind(&req.pubkey)
    .bind(&user.public_key)
    .bind(&req.reason)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Access narrowed: the open socket computes it again and leaves the voice
    // room it may no longer be in. Closing the socket instead disconnected the
    // member from the whole hub (#490).
    state
        .recheck_access_of(Some(vec![req.pubkey.clone()]))
        .await;
    if crate::allied::members::is_visitor(&state, &req.pubkey).await? {
        crate::allied::guest::channels_changed(&state);
    }

    Ok((
        StatusCode::CREATED,
        Json(ChannelBanByPubkeyResponse {
            channel_id,
            pubkey: req.pubkey,
            banned_by: user.public_key,
            reason: req.reason,
            banned_at: now,
        }),
    ))
}

pub async fn channel_unban(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_BAN_PERMANENT)?;

    sqlx::query("DELETE FROM channel_bans WHERE channel_id = $1 AND target_public_key = $2")
        .bind(&channel_id)
        .bind(&pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::allied::members::is_visitor(&state, &pubkey).await? {
        crate::allied::guest::channels_changed(&state);
    }

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_channel_bans(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<Vec<ChannelBanByPubkeyResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_BAN_PERMANENT)?;

    let rows = sqlx::query_as::<_, ChannelBanRow>(
        "SELECT channel_id, target_public_key, banned_by, reason, created_at
         FROM channel_bans WHERE channel_id = $1 ORDER BY created_at DESC",
    )
    .bind(&channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| ChannelBanByPubkeyResponse {
                channel_id: r.channel_id,
                pubkey: r.target_public_key,
                banned_by: r.banned_by,
                reason: r.reason,
                banned_at: r.created_at,
            })
            .collect(),
    ))
}

// --- Per-channel voice mutes ---

pub async fn channel_voice_mute(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
    Json(req): Json<ChannelVoiceMuteRequest>,
) -> Result<(StatusCode, Json<ChannelVoiceMuteResponse>), (StatusCode, String)> {
    let visitor = acting_visitor(&state, &user, &channel_id).await?;
    match &visitor {
        Some(ctx) => require_visitor_can(&state, ctx, MODERATION_MUTE, Some(&req.pubkey)).await?,
        None => {
            require_can_moderate(&state, &user.public_key, &req.pubkey, MODERATION_MUTE).await?
        }
    }

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO channel_voice_mutes (channel_id, pubkey, muted_by, muted_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (channel_id, pubkey) DO UPDATE SET muted_by = excluded.muted_by, muted_at = excluded.muted_at",
    )
    .bind(&channel_id)
    .bind(&req.pubkey)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Access narrowed: the open socket computes it again and leaves the voice
    // room it may no longer be in. Closing the socket instead disconnected the
    // member from the whole hub (#490).
    state
        .recheck_access_of(Some(vec![req.pubkey.clone()]))
        .await;

    Ok((
        StatusCode::CREATED,
        Json(ChannelVoiceMuteResponse {
            channel_id,
            pubkey: req.pubkey,
            muted_by: user.public_key,
            muted_at: now,
        }),
    ))
}

pub async fn channel_voice_unmute(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    match acting_visitor(&state, &user, &channel_id).await? {
        Some(ctx) => require_visitor_can(&state, &ctx, MODERATION_MUTE, None).await?,
        None => {
            let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
            perms.require(MODERATION_MUTE)?;
        }
    }

    sqlx::query("DELETE FROM channel_voice_mutes WHERE channel_id = $1 AND pubkey = $2")
        .bind(&channel_id)
        .bind(&pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

pub async fn list_channel_voice_mutes(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<Vec<ChannelVoiceMuteResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(MODERATION_MUTE)?;

    #[derive(sqlx::FromRow)]
    struct Row {
        channel_id: String,
        pubkey: String,
        muted_by: String,
        muted_at: i64,
    }

    let rows = sqlx::query_as::<_, Row>(
        "SELECT channel_id, pubkey, muted_by, muted_at FROM channel_voice_mutes WHERE channel_id = $1 ORDER BY muted_at DESC",
    )
    .bind(&channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| ChannelVoiceMuteResponse {
                channel_id: r.channel_id,
                pubkey: r.pubkey,
                muted_by: r.muted_by,
                muted_at: r.muted_at,
            })
            .collect(),
    ))
}

// --- Raise-hand ---

/// Tell the room who is asking for the floor. A snapshot rather than a diff,
/// so a client that missed one event is right again at the next.
async fn broadcast_hands(state: &AppState, channel_id: &str) {
    let public_keys: Vec<String> = sqlx::query_scalar(
        "SELECT pubkey FROM raise_hand_requests WHERE channel_id = $1 ORDER BY requested_at ASC",
    )
    .bind(channel_id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let _ = state.voice_event_tx.send((
        channel_id.to_string(),
        WsServerMessage::VoiceHands {
            channel_id: channel_id.to_string(),
            public_keys,
        },
    ));
}

/// POST /channels/{channel_id}/raise-hand
///
/// A **request** for the floor, and only that. It used to clear the channel's
/// `min_talk_power` on its own, so any member granted themselves the floor
/// with one call and the refusal helpfully named the call to make. Answering
/// it is `grant_talk`, which needs `moderation.mute`.
pub async fn raise_hand(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<(StatusCode, Json<RaiseHandResponse>), (StatusCode, String)> {
    acting_visitor(&state, &user, &channel_id).await?;
    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO raise_hand_requests (id, channel_id, pubkey, requested_at) VALUES ($1, $2, $3, $4)
         ON CONFLICT (channel_id, pubkey) DO UPDATE SET id = excluded.id, requested_at = excluded.requested_at",
    )
    .bind(&id)
    .bind(&channel_id)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    broadcast_hands(&state, &channel_id).await;

    Ok((
        StatusCode::CREATED,
        Json(RaiseHandResponse {
            id,
            channel_id,
            pubkey: user.public_key,
            requested_at: now,
        }),
    ))
}

/// POST /channels/{channel_id}/talk-grants/{pubkey}
///
/// Hands a member the floor in a channel whose `min_talk_power` they do not
/// meet — TeamSpeak's "talker granted", the way round it was always meant to
/// be: the member asks with `raise_hand`, someone holding `moderation.mute`
/// answers. Granting is that permission's other direction, which is why no
/// `voice.speak` exists to hold (permissions.md, "Talk power is not this").
///
/// The grant lasts one voice session. It is the removal of an in-memory entry
/// and nothing else, so leaving, disconnecting or restarting the hub takes it
/// back — there is no row to revoke and none to forget.
pub async fn grant_talk(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    match acting_visitor(&state, &user, &channel_id).await? {
        Some(ctx) => require_visitor_can(&state, &ctx, MODERATION_MUTE, Some(&pubkey)).await?,
        None => require_can_moderate(&state, &user.public_key, &pubkey, MODERATION_MUTE).await?,
    }

    // The floor is permission to speak *now*: granted to someone who is not in
    // the room it would have nowhere to live and nothing to mean.
    let present = {
        let vc = state.voice_channels.read().await;
        vc.get(&channel_id)
            .is_some_and(|participants| participants.contains_key(&pubkey))
    };
    if !present {
        return Err((
            StatusCode::CONFLICT,
            "That member is not in this voice channel.".to_string(),
        ));
    }

    state.voice_talk_blocked.write().await.remove(&pubkey);

    // The request has been answered; left queued it would sit on every
    // moderator's list for the rest of the channel's life.
    sqlx::query("DELETE FROM raise_hand_requests WHERE channel_id = $1 AND pubkey = $2")
        .bind(&channel_id)
        .bind(&pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    broadcast_hands(&state, &channel_id).await;
    let _ = state.voice_event_tx.send((
        channel_id.clone(),
        WsServerMessage::VoiceTalkGranted {
            channel_id: channel_id.clone(),
            public_key: pubkey,
        },
    ));

    Ok(StatusCode::NO_CONTENT)
}

pub async fn lower_hand(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    // Their own hand is theirs to lower; anyone else's takes the permission.
    let visitor = acting_visitor(&state, &user, &channel_id).await?;
    if pubkey != user.public_key {
        match &visitor {
            Some(ctx) => require_visitor_can(&state, ctx, MODERATION_MUTE, None).await?,
            None => permissions::user_permissions(&state.db, &user.public_key)
                .await?
                .require(MODERATION_MUTE)?,
        }
    }

    sqlx::query("DELETE FROM raise_hand_requests WHERE channel_id = $1 AND pubkey = $2")
        .bind(&channel_id)
        .bind(&pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    broadcast_hands(&state, &channel_id).await;

    Ok(StatusCode::NO_CONTENT)
}

/// Who is in a room and on its stage is for those who can see the room:
/// `voice.join` or `messages.read` here, as `VoiceWatch` asks (#475).
async fn require_room_visible(
    state: &AppState,
    public_key: &str,
    channel_id: &str,
) -> Result<permissions::UserPermissions, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, public_key, channel_id).await?;
    if perms.has(permissions::VOICE_JOIN) || perms.has(permissions::MESSAGES_READ) {
        Ok(perms)
    } else {
        Err((StatusCode::NOT_FOUND, "Channel not found".to_string()))
    }
}

pub async fn list_raise_hands(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<Vec<RaiseHandResponse>>, (StatusCode, String)> {
    // A visitor sees the room it was admitted to, as a member in it does.
    if acting_visitor(&state, &user, &channel_id).await?.is_none() {
        require_room_visible(&state, &user.public_key, &channel_id).await?;
    }
    #[derive(sqlx::FromRow)]
    struct Row {
        id: String,
        channel_id: String,
        pubkey: String,
        requested_at: i64,
    }

    let rows = sqlx::query_as::<_, Row>(
        "SELECT id, channel_id, pubkey, requested_at FROM raise_hand_requests WHERE channel_id = $1 ORDER BY requested_at ASC",
    )
    .bind(&channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| RaiseHandResponse {
                id: r.id,
                channel_id: r.channel_id,
                pubkey: r.pubkey,
                requested_at: r.requested_at,
            })
            .collect(),
    ))
}

// --- Voice stage pins ---

/// Tell the room who is on its stage. A snapshot, like `voice_hands`, so a
/// client that missed one event is right again at the next.
async fn broadcast_pins(state: &AppState, channel_id: &str) {
    let public_keys = state
        .voice_pins
        .read()
        .await
        .get(channel_id)
        .cloned()
        .unwrap_or_default();
    let _ = state.voice_event_tx.send((
        channel_id.to_string(),
        WsServerMessage::VoicePins {
            channel_id: channel_id.to_string(),
            public_keys,
        },
    ));
}

#[derive(serde::Serialize)]
pub struct VoicePinsResponse {
    /// In pin order.
    pub public_keys: Vec<String>,
    /// The caller's own `voice.stage` here, resolved channel-scoped, so a
    /// client offers the pin button only where it would be accepted.
    pub can_pin: bool,
}

/// GET /channels/{channel_id}/voice-pins — who is on the stage, in pin order.
pub async fn list_voice_pins(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<VoicePinsResponse>, (StatusCode, String)> {
    let can_pin = match acting_visitor(&state, &user, &channel_id).await? {
        Some(ctx) => ctx
            .permissions(&state.db)
            .await?
            .has(permissions::VOICE_STAGE),
        None => require_room_visible(&state, &user.public_key, &channel_id)
            .await?
            .has(permissions::VOICE_STAGE),
    };
    let public_keys = state
        .voice_pins
        .read()
        .await
        .get(&channel_id)
        .cloned()
        .unwrap_or_default();
    Ok(Json(VoicePinsResponse {
        public_keys,
        can_pin,
    }))
}

async fn require_stage(
    state: &AppState,
    user: &AuthUser,
    channel_id: &str,
) -> Result<(), (StatusCode, String)> {
    match acting_visitor(state, user, channel_id).await? {
        Some(ctx) => require_visitor_can(state, &ctx, permissions::VOICE_STAGE, None).await,
        None => permissions::channel_permissions(&state.db, &user.public_key, channel_id)
            .await?
            .require(permissions::VOICE_STAGE),
    }
}

/// POST /channels/{channel_id}/voice-pins/{pubkey}
///
/// Puts a member on the room's stage for everyone. Needs `voice.stage` in
/// this channel, and the member must be in the room: a pin is a place on a
/// live stage, not a standing property.
pub async fn pin_voice(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_stage(&state, &user, &channel_id).await?;

    let present = {
        let vc = state.voice_channels.read().await;
        vc.get(&channel_id)
            .is_some_and(|participants| participants.contains_key(&pubkey))
    };
    if !present {
        return Err((
            StatusCode::CONFLICT,
            "That member is not in this voice channel.".to_string(),
        ));
    }

    {
        let mut pins = state.voice_pins.write().await;
        let stage = pins.entry(channel_id.clone()).or_default();
        if !stage.contains(&pubkey) {
            stage.push(pubkey);
        }
    }
    broadcast_pins(&state, &channel_id).await;
    Ok(StatusCode::NO_CONTENT)
}

/// POST /channels/{channel_id}/voice-kick/{pubkey}
///
/// Takes a member out of one voice room. Needs `voice.kick` in this channel
/// and a higher role than the member. Their sockets leave the room (WebRTC
/// transport and screen share end with it) and get `voice_kicked`; nothing
/// else changes, so they stay on the hub and may rejoin at once.
pub async fn voice_kick(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let visitor = acting_visitor(&state, &user, &channel_id).await?;
    match &visitor {
        Some(ctx) => {
            require_visitor_can(&state, ctx, permissions::VOICE_KICK, Some(&pubkey)).await?
        }
        None => {
            let perms =
                permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
            perms.require(permissions::VOICE_KICK)?;
            let target = permissions::user_permissions(&state.db, &pubkey).await?;
            if target.max_priority >= perms.max_priority {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Cannot moderate a user with equal or higher priority".to_string(),
                ));
            }
        }
    }

    let present = {
        let vc = state.voice_channels.read().await;
        vc.get(&channel_id)
            .is_some_and(|participants| participants.contains_key(&pubkey))
    };
    if !present {
        return Err((
            StatusCode::CONFLICT,
            "That member is not in this voice channel.".to_string(),
        ));
    }

    state
        .send_to_user(
            &pubkey,
            WsServerMessage::VoiceKicked {
                channel_id: channel_id.clone(),
            },
        )
        .await;

    crate::apps::events::publish_hub_event_from(
        &state,
        "voice.kicked",
        Some(&user.public_key),
        Some(&pubkey),
        Some(&channel_id),
        visitor.as_ref().map(|v| v.origin_hub_pubkey.as_str()),
        serde_json::json!({}),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /channels/{channel_id}/voice-pins/{pubkey}
///
/// Takes a member off the stage. Whoever holds `voice.stage` here may unpin
/// anyone; a member may step off the stage themselves.
pub async fn unpin_voice(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, pubkey)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    if pubkey == user.public_key {
        acting_visitor(&state, &user, &channel_id).await?;
    } else {
        require_stage(&state, &user, &channel_id).await?;
    }
    let removed = {
        let mut pins = state.voice_pins.write().await;
        let removed = pins.get_mut(&channel_id).is_some_and(|stage| {
            let before = stage.len();
            stage.retain(|p| p != &pubkey);
            stage.len() != before
        });
        if pins.get(&channel_id).is_some_and(Vec::is_empty) {
            pins.remove(&channel_id);
        }
        removed
    };
    if removed {
        broadcast_pins(&state, &channel_id).await;
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Called by the shared voice teardown: whoever leaves loses their pin, and an
/// empty room loses its stage.
pub async fn unpin_on_leave(state: &AppState, channel_id: &str, public_key: &str) {
    let empty = !state
        .voice_channels
        .read()
        .await
        .get(channel_id)
        .is_some_and(|participants| !participants.is_empty());
    let changed = {
        let mut pins = state.voice_pins.write().await;
        let changed = match pins.get_mut(channel_id) {
            Some(stage) => {
                let before = stage.len();
                stage.retain(|p| p != public_key);
                stage.len() != before
            }
            None => false,
        };
        if empty || pins.get(channel_id).is_some_and(Vec::is_empty) {
            pins.remove(channel_id);
        }
        changed
    };
    if changed && !empty {
        broadcast_pins(state, channel_id).await;
    }
}
