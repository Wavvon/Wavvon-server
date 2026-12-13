//! Signalling for screen-share streams over WebRTC (screen-share-sfu.md):
//! the checks that decide who may publish or view a stream, then the offer
//! handed to the run loop in `crate::voice_rtc`.

use std::sync::Arc;

use axum::extract::ws::Message;
use futures_util::SinkExt;

use crate::routes::chat_models::{WsClientMessage, WsServerMessage};
use crate::routes::ws::conn_state::{ConnState, DispatchResult};
use crate::state::AppState;
use crate::stream_rtc;

use super::WsTx;

pub(in crate::routes::ws) async fn handle_stream_rtc(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let Some(rtc) = state.voice_rtc.get() else {
        return DispatchResult::Continue;
    };
    let (stream_id, outcome) = match msg {
        WsClientMessage::StreamViewClose { stream_id } => {
            rtc.close_view(stream_id, cs.session_id.clone());
            return DispatchResult::Continue;
        }
        WsClientMessage::StreamPublishOffer { stream_id, sdp } => {
            let outcome =
                match publishable(cs, state, &stream_id).await {
                    Ok(target) => rtc.publish(target, sdp).await.map(|sdp| {
                        WsServerMessage::StreamPublishAnswer {
                            stream_id: stream_id.clone(),
                            sdp,
                        }
                    }),
                    Err(e) => Err(e),
                };
            (stream_id, outcome)
        }
        WsClientMessage::StreamViewOffer { stream_id, sdp } => {
            let outcome = match viewable(cs, state, &stream_id).await {
                Ok(()) => rtc
                    .view(
                        stream_id.clone(),
                        cs.public_key.clone(),
                        cs.session_id.clone(),
                        sdp,
                    )
                    .await
                    .map(|sdp| WsServerMessage::StreamViewAnswer {
                        stream_id: stream_id.clone(),
                        sdp,
                    }),
                Err(e) => Err(e),
            };
            (stream_id, outcome)
        }
        _ => return DispatchResult::Continue,
    };
    let reply =
        outcome.unwrap_or_else(|message| WsServerMessage::StreamRtcError { stream_id, message });
    match ws_tx
        .send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
        .await
    {
        Ok(()) => DispatchResult::Continue,
        Err(_) => DispatchResult::Break,
    }
}

/// Only the session that started a stream sends its media.
async fn publishable(
    cs: &ConnState,
    state: &AppState,
    stream_id: &str,
) -> Result<stream_rtc::StreamTarget, String> {
    let target = stream_rtc::find_stream(state, stream_id)
        .await
        .ok_or_else(|| "No active stream with that ID.".to_string())?;
    let session = stream_rtc::stream_session(state, stream_id).await;
    if target.sharer_pubkey != cs.public_key || session.as_deref() != Some(cs.session_id.as_str()) {
        return Err("Only the session that started this stream can send it.".to_string());
    }
    Ok(target)
}

/// Watching needs the access the source channel gives to the room itself,
/// reading it or joining its voice (#282), and a room-only stream is for the
/// room. An unknown stream answers the same as a forbidden one.
async fn viewable(cs: &ConnState, state: &AppState, stream_id: &str) -> Result<(), String> {
    let refused = || "No active stream with that ID, or no access to it.".to_string();
    let target = stream_rtc::find_stream(state, stream_id)
        .await
        .ok_or_else(refused)?;
    let can_view = cs.subscribed.contains(&target.channel_id)
        || crate::permissions::channel_permissions(&state.db, &cs.public_key, &target.channel_id)
            .await
            .map(|p| {
                p.has(crate::permissions::MESSAGES_READ) || p.has(crate::permissions::VOICE_JOIN)
            })
            .unwrap_or(false);
    if !can_view {
        return Err(refused());
    }
    let shares = state.screen_shares.read().await;
    let visible = match shares
        .get(&(target.channel_id.clone(), target.sharer_pubkey.clone()))
        .and_then(|active| active.streams.get(stream_id))
    {
        Some(meta) => {
            crate::state::may_see_stream(state, &target.channel_id, meta, &cs.public_key).await
        }
        None => false,
    };
    if visible {
        Ok(())
    } else {
        Err(refused())
    }
}
