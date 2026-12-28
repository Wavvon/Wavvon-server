//! The owner's end of a link: publishes to an allied hub what happens in the
//! channels shared with it.

use std::collections::{BTreeMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::ws::{Message, WebSocket, WebSocketUpgrade};
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use futures_util::stream::SplitSink;
use futures_util::{SinkExt, StreamExt};
use tokio::sync::broadcast::error::RecvError;

use super::{Grant, GuestFrame, LinkedChannel, OwnerFrame, Room};
use crate::auth::middleware::PeerHub;
use crate::permissions;
use crate::routes::alliance_models::SharedChannelResponse;
use crate::routes::chat_models::{ChatEvent, HubStreamInfo, WsServerMessage};
use crate::state::AppState;

const PING_EVERY: Duration = Duration::from_secs(20);
const DEAD_AFTER: Duration = Duration::from_secs(65);
/// Changes come in bursts (a drag reorders, a role edit writes several rows).
const SETTLE: Duration = Duration::from_millis(150);
const MAX_FRAME: usize = 8 * 1024 * 1024;

/// GET /federation/link
pub async fn link(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    let allied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE hub_public_key = $1)",
    )
    .bind(&peer.public_key)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if !allied {
        return Err((StatusCode::FORBIDDEN, "not_allied".to_string()));
    }
    Ok(ws
        .max_message_size(MAX_FRAME)
        .max_frame_size(MAX_FRAME)
        .on_upgrade(move |socket| serve(socket, state, peer.public_key)))
}

/// What is shared with `peer` now, by alliance.
async fn shared_with(
    state: &AppState,
    peer: &str,
) -> anyhow::Result<BTreeMap<String, Vec<LinkedChannel>>> {
    let alliances: Vec<String> = sqlx::query_scalar(
        "SELECT alliance_id FROM alliance_members WHERE hub_public_key = $1 ORDER BY alliance_id",
    )
    .bind(peer)
    .fetch_all(&state.db)
    .await?;
    let hub_key = state.hub_identity.public_key_hex();
    let hub_name = crate::routes::hub::current_hub_name(state).await;
    let banned = super::members::banned_from(state, peer).await?;
    let mut out = BTreeMap::new();
    for alliance_id in alliances {
        let mut channels = Vec::new();
        for c in
            crate::routes::alliances::effective_shared_channels(&state.db, &alliance_id).await?
        {
            let chain = permissions::ancestor_chain(&state.db, &c.id)
                .await
                .map_err(|(_, e)| anyhow::anyhow!(e))?;
            let grants: Vec<(String, String, String, bool)> = sqlx::query_as(
                "SELECT channel_id, role_id, permission, allow
                 FROM channel_alliance_overwrites
                 WHERE alliance_id = $1 AND channel_id = ANY($2)
                 ORDER BY channel_id, role_id, permission",
            )
            .bind(&alliance_id)
            .bind(&chain)
            .fetch_all(&state.db)
            .await?;
            let mut barred = banned.hub.clone();
            barred.extend(banned.channels.get(&c.id).into_iter().flatten().cloned());
            barred.sort();
            barred.dedup();
            channels.push(LinkedChannel {
                barred,
                info: SharedChannelResponse {
                    channel_id: c.id,
                    channel_name: c.name,
                    hub_public_key: hub_key.clone(),
                    hub_name: hub_name.clone(),
                    channel_type: c.channel_type,
                    parent_id: c.parent_id,
                    is_category: c.is_category,
                    look: c.look,
                    unreachable: false,
                    accessible: true,
                    banned: false,
                    shown: true,
                },
                chain,
                grants: grants
                    .into_iter()
                    .map(|(channel_id, role_id, permission, allow)| Grant {
                        channel_id,
                        role_id,
                        permission,
                        allow,
                    })
                    .collect(),
            });
        }
        out.insert(alliance_id, channels);
    }
    Ok(out)
}

async fn members_of(
    state: &AppState,
    alliances: impl Iterator<Item = &String>,
) -> BTreeMap<String, Vec<String>> {
    let ids: Vec<String> = alliances.cloned().collect();
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT alliance_id, hub_public_key FROM alliance_members
         WHERE alliance_id = ANY($1) ORDER BY alliance_id, hub_public_key",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (alliance_id, hub) in rows {
        out.entry(alliance_id).or_default().push(hub);
    }
    out
}

/// The channels some visitor of `peer` may read: the only ones published.
fn published(shared: &BTreeMap<String, Vec<LinkedChannel>>) -> HashSet<String> {
    shared
        .values()
        .flatten()
        .filter(|c| {
            !c.info.is_category
                && c.grants
                    .iter()
                    .any(|g| g.allow && g.permission == permissions::MESSAGES_READ)
        })
        .map(|c| c.info.channel_id.clone())
        .collect()
}

/// The voice rooms a visitor may see into.
fn rooms_in(shared: &BTreeMap<String, Vec<LinkedChannel>>) -> HashSet<String> {
    shared
        .values()
        .flatten()
        .filter(|c| {
            c.info.channel_type == "voice"
                && c.grants.iter().any(|g| {
                    g.allow
                        && (g.permission == permissions::MESSAGES_READ
                            || g.permission == permissions::VOICE_JOIN)
                })
        })
        .map(|c| c.info.channel_id.clone())
        .collect()
}

async fn room(state: &AppState, channel_id: &str) -> OwnerFrame {
    let mut participants = crate::routes::ws::get_voice_participants(state, channel_id, None).await;
    participants.sort_by(|a, b| a.public_key.cmp(&b.public_key));
    for p in &mut participants {
        // For the people in the room, who get them from this hub.
        (p.device_record, p.device_chain, p.sender_id) = (None, None, None);
    }
    let mut streams: Vec<HubStreamInfo> = state
        .screen_shares
        .read()
        .await
        .iter()
        .filter(|((ch, _), _)| ch == channel_id)
        .flat_map(|(_, share)| share.streams.iter())
        .filter(|(_, m)| !m.room_only)
        .map(|(stream_id, m)| HubStreamInfo {
            channel_id: channel_id.to_string(),
            stream_id: stream_id.clone(),
            sharer_pubkey: m.sharer_pubkey.clone(),
            kind: m.kind.clone(),
            mime: m.mime.clone(),
            has_audio: m.has_audio,
        })
        .collect();
    streams.sort_by(|a, b| a.stream_id.cmp(&b.stream_id));
    OwnerFrame::Room {
        channel_id: channel_id.to_string(),
        room: Room {
            participants,
            streams,
        },
    }
}

/// Whether an event goes to every reader of its channel. Whatever is addressed
/// to one person, or belongs to being inside a voice room, stays here; a new
/// variant has to be added to be published.
fn for_every_reader(event: &ChatEvent) -> bool {
    match event {
        ChatEvent::New { message, .. } => message.visible_to_pubkey.is_none(),
        ChatEvent::Edited { .. }
        | ChatEvent::Deleted { .. }
        | ChatEvent::ReactionsUpdated { .. }
        | ChatEvent::Typing { .. }
        | ChatEvent::Forum { .. }
        | ChatEvent::Poll { .. }
        | ChatEvent::MessagePinned { .. }
        | ChatEvent::MessageUnpinned { .. }
        | ChatEvent::Soundboard { .. }
        | ChatEvent::ChannelMembers { .. } => true,
        _ => false,
    }
}

/// `false` when the link is gone.
async fn send(tx: &mut SplitSink<WebSocket, Message>, frame: &OwnerFrame) -> bool {
    match serde_json::to_string(frame) {
        Ok(json) => tx.send(Message::Text(json.into())).await.is_ok(),
        Err(_) => true,
    }
}

async fn serve(socket: WebSocket, state: Arc<AppState>, peer: String) {
    let (mut tx, mut rx) = socket.split();
    // Subscribed before the first snapshot, so nothing falls between them.
    let mut chat = state.chat_tx.subscribe();
    let mut voice = state.voice_event_tx.subscribe();
    let mut notify = state.allied.notify.subscribe();
    let mut changed = state.allied.watch();
    let mut sent = None;
    let mut open: HashSet<String> = HashSet::new();
    let mut rooms: HashSet<String> = HashSet::new();
    let mut watching: HashSet<String> = HashSet::new();
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut seen = std::time::Instant::now();
    let mut refresh = Some(Box::pin(tokio::time::sleep(Duration::ZERO)));

    tracing::info!("allied hub linked: {}", &peer[..16.min(peer.len())]);
    loop {
        let frames = tokio::select! {
            _ = async { refresh.as_mut().unwrap().await }, if refresh.is_some() => {
                refresh = None;
                let shared = match shared_with(&state, &peer).await {
                    Ok(s) => s,
                    Err(e) => {
                        tracing::warn!("could not read what is shared with an ally: {e:#}");
                        refresh = Some(Box::pin(tokio::time::sleep(Duration::from_secs(5))));
                        continue;
                    }
                };
                // Out of every alliance with this hub: it has no business here.
                if shared.is_empty() { break; }
                open = published(&shared);
                let before = std::mem::replace(&mut rooms, rooms_in(&shared));
                let members = members_of(&state, shared.keys()).await;
                let hub_name = crate::routes::hub::current_hub_name(&state).await;
                let now = Some((hub_name.clone(), shared.clone(), members.clone()));
                if sent == now { continue; }
                sent = now;
                let mut frames = vec![OwnerFrame::Channels {
                    hub_name,
                    alliances: shared,
                    members,
                }];
                for channel_id in rooms.difference(&before) {
                    frames.push(room(&state, channel_id).await);
                }
                frames
            }
            r = changed.changed() => {
                if r.is_err() { break; }
                refresh.get_or_insert_with(|| Box::pin(tokio::time::sleep(SETTLE)));
                continue;
            }
            r = chat.recv() => match r {
                Ok((event, json)) => {
                    if matches!(event, ChatEvent::ChannelsUpdated | ChatEvent::HubUpdated | ChatEvent::RolesUpdated) {
                        refresh.get_or_insert_with(|| Box::pin(tokio::time::sleep(SETTLE)));
                        continue;
                    }
                    let id = event.channel_id();
                    if matches!(event, ChatEvent::ScreenShareStarted { .. } | ChatEvent::ScreenShareStopped { .. }) && rooms.contains(id) {
                        let now = room(&state, id).await;
                        if send(&mut tx, &now).await { continue } else { break }
                    }
                    if !open.contains(id) || !for_every_reader(&event) {
                        continue;
                    }
                    let Ok(value) = serde_json::from_str(&json) else { continue };
                    vec![OwnerFrame::Event {
                        channel_id: event.channel_id().to_string(),
                        actor: match &event {
                            ChatEvent::Typing { public_key, .. } => Some(public_key.clone()),
                            _ => None,
                        },
                        event: value,
                    }]
                }
                Err(RecvError::Lagged(n)) => {
                    tracing::warn!("a link to an allied hub lagged, missed {n} events");
                    vec![OwnerFrame::Resync]
                }
                Err(RecvError::Closed) => break,
            },
            r = voice.recv() => match r {
                Ok((channel_id, msg)) => match msg {
                    WsServerMessage::VoiceParticipantJoined { .. }
                    | WsServerMessage::VoiceParticipantLeft { .. }
                    | WsServerMessage::VoiceParticipantSelfState { .. }
                        if rooms.contains(&channel_id) =>
                    {
                        vec![room(&state, &channel_id).await]
                    }
                    WsServerMessage::VoiceParticipantSpeaking { .. }
                        if rooms.contains(&channel_id) && watching.contains(&channel_id) =>
                    {
                        let Ok(event) = serde_json::to_value(&msg) else { continue };
                        vec![OwnerFrame::Event { channel_id, actor: None, event }]
                    }
                    _ => continue,
                },
                Err(RecvError::Lagged(_)) => {
                    let mut now = Vec::new();
                    for channel_id in &rooms {
                        now.push(room(&state, channel_id).await);
                    }
                    now
                }
                Err(RecvError::Closed) => break,
            },
            r = notify.recv() => match r {
                Ok((hub, frame)) if hub == peer => vec![frame],
                Ok(_) | Err(RecvError::Lagged(_)) => continue,
                Err(RecvError::Closed) => break,
            },
            _ = ping.tick() => {
                if seen.elapsed() > DEAD_AFTER || tx.send(Message::Ping(Vec::new().into())).await.is_err() {
                    break;
                }
                // Nothing announces a ban that runs out.
                if sent.as_ref().is_some_and(|(_, shared, _)| {
                    shared.values().flatten().any(|c| !c.barred.is_empty())
                }) {
                    refresh.get_or_insert_with(|| Box::pin(tokio::time::sleep(SETTLE)));
                }
                continue;
            }
            m = rx.next() => {
                match m {
                    Some(Ok(Message::Text(text))) => match serde_json::from_str::<GuestFrame>(&text) {
                        Ok(GuestFrame::Watching { channels }) => watching = channels.into_iter().collect(),
                        Ok(frame) => {
                            // Which of them are banned goes out with the channels.
                            if matches!(frame, GuestFrame::People { .. }) {
                                refresh.get_or_insert_with(|| Box::pin(tokio::time::sleep(SETTLE)));
                            }
                            super::members::receive(&state, &peer, frame).await;
                        }
                        Err(e) => tracing::warn!("unreadable frame from an allied hub: {e}"),
                    },
                    Some(Ok(Message::Close(_))) | Some(Err(_)) | None => break,
                    Some(Ok(_)) => {}
                }
                seen = std::time::Instant::now();
                continue;
            }
        };
        let mut up = true;
        for frame in &frames {
            up = up && send(&mut tx, frame).await;
        }
        if !up {
            break;
        }
    }
    super::members::guest_gone(&state, &peer).await;
    tracing::info!("allied hub unlinked: {}", &peer[..16.min(peer.len())]);
}
