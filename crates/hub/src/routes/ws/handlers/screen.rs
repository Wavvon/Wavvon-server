use std::sync::Arc;

use axum::extract::ws::Message;
use futures_util::SinkExt;

use crate::routes::chat_models::{HubStreamInfo, WsClientMessage, WsServerMessage};
use crate::state::{ActiveShare, AppState};

use crate::routes::ws::conn_state::{ConnState, DispatchResult};

use super::{send_error, WsTx};

pub(in crate::routes::ws) async fn handle_subscribe(
    cs: &mut ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let channel_id = match msg {
        WsClientMessage::Subscribe { channel_id } => channel_id,
        _ => return DispatchResult::Continue,
    };

    // Read-gating (§3.5): mirror the auto-subscribe gate in
    // ws/connection.rs -- a channel the caller can't effectively
    // MESSAGES_READ must never be inserted into `subscribed`, or its live
    // messages/edits/typing/reactions/pins would leak over this connection.
    // An ally's channel is unknown to the permission tables here, and its own
    // grants decided already.
    if state.allied.knows(&channel_id).await {
        if cs.allied.readable.contains(&channel_id) {
            cs.subscribed.insert(channel_id);
        }
        return DispatchResult::Continue;
    }
    let can_read =
        match crate::permissions::channel_permissions(&state.db, &cs.public_key, &channel_id).await
        {
            Ok(perms) => perms.has(crate::permissions::MESSAGES_READ),
            Err(_) => false,
        };
    if !can_read {
        return send_error(
            ws_tx,
            "subscribe",
            "You do not have access to this channel.".to_string(),
        )
        .await;
    }

    let newly_subscribed = cs.subscribed.insert(channel_id.clone());
    if !newly_subscribed {
        return DispatchResult::Continue;
    }

    let shares = state.screen_shares.read().await;
    for ((ch_id, _sharer), active) in shares.iter() {
        if ch_id != &channel_id {
            continue;
        }
        for (stream_id, meta) in &active.streams {
            if !crate::state::may_see_stream(state, &channel_id, meta, &cs.public_key).await {
                continue;
            }
            let started = WsServerMessage::ScreenShareStarted {
                channel_id: channel_id.clone(),
                stream_id: stream_id.clone(),
                sharer_pubkey: meta.sharer_pubkey.clone(),
                kind: meta.kind.clone(),
                mime: meta.mime.clone(),
                has_audio: meta.has_audio,
            };
            let json = serde_json::to_string(&started).unwrap();
            if ws_tx.send(Message::Text(json.into())).await.is_err() {
                return DispatchResult::Break;
            }
            cs.notified_streams
                .insert((channel_id.clone(), stream_id.clone()));
        }
    }
    DispatchResult::Continue
}

pub(in crate::routes::ws) fn handle_unsubscribe(
    cs: &mut ConnState,
    msg: WsClientMessage,
) -> DispatchResult {
    let channel_id = match msg {
        WsClientMessage::Unsubscribe { channel_id } => channel_id,
        _ => return DispatchResult::Continue,
    };
    cs.subscribed.remove(&channel_id);
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_screen_share_start(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, stream_id, kind, mime, has_audio, width, height, fps, kbps, audience) =
        match msg {
            WsClientMessage::ScreenShareStart {
                channel_id,
                stream_id,
                kind,
                mime,
                has_audio,
                width,
                height,
                fps,
                kbps,
                audience,
            } => (
                channel_id, stream_id, kind, mime, has_audio, width, height, fps, kbps, audience,
            ),
            _ => return DispatchResult::Continue,
        };

    let limits = crate::routes::hub::read_stream_limits(&state.db).await;
    if let Some(what) = limits.exceeded_by(width, height, fps, kbps) {
        return send_error(
            ws_tx,
            "screen_share_start",
            format!("This hub caps a stream's {what}; choose a lower setting."),
        )
        .await;
    }

    // Channel-scoped VOICE_JOIN: a screen share is something you do once
    // present in the call, so it follows admission to the call and not
    // admission to the text (permissions.md §3, Voice). This used to sit
    // inside an `if cs.is_bot` branch and so applied to nobody else — the
    // one check on this path was reachable only by the callers the hub had
    // labelled. There is no label now, and the rule was never about one.
    // On top of that, `voice.screen_share` (#277): talking and streaming are
    // separate grants, so a hub can let everyone in and only some share.
    match cs.channel_permissions(state, &channel_id).await {
        Ok(perms)
            if perms.has(crate::permissions::VOICE_JOIN)
                && perms.has(crate::permissions::VOICE_SCREEN_SHARE) => {}
        _ => {
            return send_error(
                ws_tx,
                "screen_share_start",
                "You cannot share into this channel.".to_string(),
            )
            .await;
        }
    }

    {
        let mut shares = state.screen_shares.write().await;
        let active = shares
            .entry((channel_id.clone(), cs.public_key.clone()))
            .or_insert_with(|| ActiveShare {
                streams: std::collections::HashMap::new(),
            });
        active.streams.insert(
            stream_id.clone(),
            crate::state::ScreenStreamMeta {
                kind: kind.clone(),
                mime: mime.clone(),
                has_audio,
                sharer_pubkey: cs.public_key.clone(),
                session_id: cs.session_id.clone(),
                started_at: std::time::Instant::now(),
                max_kbps: match (kbps, limits.max_kbps) {
                    (Some(d), Some(m)) => Some(d.min(m)),
                    (d, m) => d.or(m),
                },
                room_only: audience.as_deref() == Some("room"),
            },
        );
    }

    let ev = crate::routes::chat_models::ChatEvent::ScreenShareStarted {
        channel_id: channel_id.clone(),
        stream_id: stream_id.clone(),
        sharer_pubkey: cs.public_key.clone(),
        kind: kind.clone(),
        mime: mime.clone(),
        has_audio,
    };
    let ws_msg = WsServerMessage::ScreenShareStarted {
        channel_id,
        stream_id,
        sharer_pubkey: cs.public_key.clone(),
        kind,
        mime,
        has_audio,
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_screen_share_stop(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, stream_id) = match msg {
        WsClientMessage::ScreenShareStop {
            channel_id,
            stream_id,
        } => (channel_id, stream_id),
        _ => return DispatchResult::Continue,
    };

    {
        let mut shares = state.screen_shares.write().await;
        let key = (channel_id.clone(), cs.public_key.clone());
        if let Some(active) = shares.get_mut(&key) {
            active.streams.remove(&stream_id);
            if active.streams.is_empty() {
                shares.remove(&key);
            }
        }
    }
    announce_stopped(state, channel_id, stream_id, cs.public_key.clone());
    DispatchResult::Continue
}

/// Tells everyone who can see the channel that a stream ended. The stream
/// must already be gone from `screen_shares`; its WebRTC peers close at the
/// relay's next sweep.
pub(in crate::routes::ws) fn announce_stopped(
    state: &AppState,
    channel_id: String,
    stream_id: String,
    sharer_pubkey: String,
) {
    let ev = crate::routes::chat_models::ChatEvent::ScreenShareStopped {
        channel_id: channel_id.clone(),
        stream_id: stream_id.clone(),
        sharer_pubkey: sharer_pubkey.clone(),
    };
    let ws_msg = WsServerMessage::ScreenShareStopped {
        channel_id,
        stream_id,
        sharer_pubkey,
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
}

/// What is being shared in the allies' voice rooms this member sees.
pub(in crate::routes::ws) async fn allied_streams(
    cs: &ConnState,
    state: &AppState,
) -> Vec<HubStreamInfo> {
    state
        .allied
        .rooms()
        .await
        .into_iter()
        .filter(|(id, _)| cs.allied.open.contains(id))
        .flat_map(|(_, room)| room.streams)
        .collect()
}

pub(in crate::routes::ws) async fn handle_stream_list(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
) -> DispatchResult {
    let shares = state.screen_shares.read().await;
    let mut stream_list: Vec<HubStreamInfo> = Vec::new();
    for ((ch_id, _sharer), active) in shares.iter() {
        if !cs.sees_streams(ch_id) {
            continue;
        }
        for (sid, meta) in &active.streams {
            if !crate::state::may_see_stream(state, ch_id, meta, &cs.public_key).await {
                continue;
            }
            stream_list.push(HubStreamInfo {
                channel_id: ch_id.clone(),
                stream_id: sid.clone(),
                sharer_pubkey: meta.sharer_pubkey.clone(),
                kind: meta.kind.clone(),
                mime: meta.mime.clone(),
                has_audio: meta.has_audio,
            });
        }
    }
    stream_list.extend(allied_streams(cs, state).await);
    let msg = WsServerMessage::HubStreams {
        streams: stream_list,
    };
    let _ = ws_tx
        .send(Message::Text(serde_json::to_string(&msg).unwrap().into()))
        .await;
    DispatchResult::Continue
}
