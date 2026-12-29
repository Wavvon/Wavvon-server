//! This hub's link to each allied hub: what the ally publishes is handed to the
//! local sockets allowed to read it, and the ally learns who may read.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use base64::Engine;
use futures_util::{SinkExt, StreamExt};
use serde_json::Value;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::{Role, WebSocketConfig};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use super::{Ally, GuestFrame, LinkedChannel, LinkedPerson, OwnerFrame, Remote, Room};
use crate::permissions;
use crate::routes::chat_models::{AlliedKind, ChatEvent, WsServerMessage};
use crate::state::AppState;

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// The owner pings every 20 s, so this much silence is a dead link.
const DEAD_AFTER: Duration = Duration::from_secs(65);
const RETRY_FIRST: Duration = Duration::from_secs(1);
const RETRY_MOST: Duration = Duration::from_secs(30);
const MAX_FRAME: usize = 8 * 1024 * 1024;
/// Bytes of people put in one frame, well under what a frame may hold.
const PEOPLE_FRAME: usize = 1024 * 1024;

/// What an ally may tell the readers of its channels. Anything else would let
/// it speak as this hub ("you were moved to another room", "roles changed").
const PUBLISHABLE: &[&str] = &[
    "message",
    "message_edited",
    "message_deleted",
    "reactions_updated",
    "typing",
    "forum_event",
    "poll_deleted",
    "poll_vote_updated",
    "message_pinned",
    "message_unpinned",
    "soundboard_played",
    "voice_participant_speaking",
    "channel_members_changed",
];

/// Keeps one link per allied hub, opening and closing them as alliances change.
pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut changed = state.allied.watch();
        let mut links: HashMap<String, (String, tokio::task::JoinHandle<()>)> = HashMap::new();
        loop {
            let allies: Result<Vec<(String, String)>, _> = sqlx::query_as(
                "SELECT DISTINCT ON (hub_public_key) hub_public_key, hub_url
                 FROM alliance_members WHERE hub_public_key != $1
                 ORDER BY hub_public_key, joined_at DESC",
            )
            .bind(state.hub_identity.public_key_hex())
            .fetch_all(&state.db)
            .await;
            match allies {
                Ok(allies) => {
                    let now: HashMap<String, String> = allies.into_iter().collect();
                    let gone: Vec<String> = links
                        .iter()
                        .filter(|(key, (url, _))| now.get(*key) != Some(url))
                        .map(|(key, _)| key.clone())
                        .collect();
                    for key in gone {
                        if let Some((_, task)) = links.remove(&key) {
                            task.abort();
                        }
                        empty_rooms(&state, &key).await;
                        let mut allies = state.allied.allies.write().await;
                        if now.contains_key(&key) {
                            // Only its address changed. Forgetting the channels
                            // here would hide who left them from the readers.
                            if let Some(ally) = allies.get_mut(&key) {
                                (ally.up, ally.out) = (false, None);
                            }
                        } else {
                            allies.remove(&key);
                        }
                        drop(allies);
                        channels_changed(&state);
                    }
                    for (key, url) in now {
                        links.entry(key.clone()).or_insert_with(|| {
                            let task = tokio::spawn(hold(state.clone(), key, url.clone()));
                            (url, task)
                        });
                    }
                }
                Err(e) => tracing::warn!("could not read the allied hubs: {e}"),
            }
            if changed.changed().await.is_err() {
                return;
            }
        }
    });
}

pub(crate) fn channels_changed(state: &AppState) {
    broadcast(
        state,
        ChatEvent::ChannelsUpdated,
        &WsServerMessage::ChannelsUpdated,
    );
    state.allied.touch();
}

fn broadcast(state: &AppState, event: ChatEvent, msg: &WsServerMessage) {
    if let Ok(json) = serde_json::to_string(msg) {
        let _ = state.chat_tx.send((event, Arc::from(json)));
    }
}

/// Keeps the link to one ally up for as long as it is an ally.
async fn hold(state: Arc<AppState>, key: String, url: String) {
    remember_last(&state, &key, &url).await;
    let mut wait = RETRY_FIRST;
    loop {
        let began = std::time::Instant::now();
        if let Err(e) = run(&state, &key, &url).await {
            tracing::debug!("no link to allied hub {url}: {e:#}");
        }
        let was_up = {
            let mut allies = state.allied.allies.write().await;
            let ally = allies.entry(key.clone()).or_default();
            ally.out = None;
            std::mem::take(&mut ally.up)
        };
        if was_up {
            empty_rooms(&state, &key).await;
            channels_changed(&state);
        }
        if began.elapsed() > RETRY_MOST {
            wait = RETRY_FIRST;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(RETRY_MOST);
    }
}

/// The channels an ally last shared, so they are listed as unreachable rather
/// than missing while it is down.
async fn remember_last(state: &AppState, key: &str, url: &str) {
    let rows: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT c.alliance_id, c.channels, m.hub_name FROM alliance_peer_channels c
         JOIN alliance_members m
           ON m.alliance_id = c.alliance_id AND m.hub_public_key = c.hub_public_key
         WHERE c.hub_public_key = $1",
    )
    .bind(key)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let mut channels = Vec::new();
    for (alliance_id, json, hub_name) in rows {
        let last: Vec<LinkedChannel> = serde_json::from_str(&json).unwrap_or_default();
        channels.extend(last.into_iter().map(|channel| {
            Arc::new(Remote {
                alliance_id: alliance_id.clone(),
                hub_key: key.to_string(),
                hub_url: url.to_string(),
                hub_name: hub_name.clone(),
                channel,
            })
        }));
    }
    state.allied.allies.write().await.insert(
        key.to_string(),
        Ally {
            channels,
            ..Ally::default()
        },
    );
}

/// Opens the socket with the client every other federation call uses, so one
/// set of TLS rules decides which hubs can be reached.
async fn connect(
    state: &AppState,
    url: &str,
) -> anyhow::Result<WebSocketStream<reqwest::Upgraded>> {
    let base = url.trim_end_matches('/');
    let token = crate::federation::peer_token(state, base)
        .await
        .ok_or_else(|| anyhow::anyhow!("cannot authenticate"))?;
    let nonce = base64::engine::general_purpose::STANDARD.encode(uuid::Uuid::new_v4().as_bytes());
    let resp = state
        .link_client
        .get(format!("{base}/federation/link"))
        .bearer_auth(&token)
        .header("connection", "Upgrade")
        .header("upgrade", "websocket")
        .header("sec-websocket-version", "13")
        .header("sec-websocket-key", nonce)
        .send()
        .await?;
    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        crate::federation::forget_peer_token(state, base, &token).await;
    }
    if resp.status() != reqwest::StatusCode::SWITCHING_PROTOCOLS {
        anyhow::bail!("answered {}", resp.status());
    }
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    Ok(WebSocketStream::from_raw_socket(resp.upgrade().await?, Role::Client, Some(config)).await)
}

async fn run(state: &Arc<AppState>, key: &str, url: &str) -> anyhow::Result<()> {
    let ws = tokio::time::timeout(CONNECT_TIMEOUT, connect(state, url)).await??;
    let (mut tx, mut rx) = ws.split();
    let (out, mut out_rx) = mpsc::channel::<GuestFrame>(256);
    let mut chat = state.chat_tx.subscribe();
    let mut changed = state.allied.watch();
    let mut sent: HashMap<String, LinkedPerson> = HashMap::new();
    // The people are read again when due, not at every event of a burst.
    let mut people_due: Option<std::pin::Pin<Box<tokio::time::Sleep>>> = None;
    let mut first_list = true;
    let soon = || Some(Box::pin(tokio::time::sleep(Duration::from_millis(300))));

    loop {
        tokio::select! {
            m = tokio::time::timeout(DEAD_AFTER, rx.next()) => {
                let Ok(m) = m else { anyhow::bail!("went silent") };
                match m {
                    Some(Ok(Message::Text(text))) => {
                        let frame: OwnerFrame = match serde_json::from_str(&text) {
                            Ok(f) => f,
                            Err(e) => {
                                tracing::warn!("unreadable frame from allied hub {url}: {e}");
                                continue;
                            }
                        };
                        match frame {
                            OwnerFrame::Channels { hub_name, alliances, members } => {
                                take_channels(state, key, url, &hub_name, alliances, &out).await?;
                                learn_members(state, members, first_list).await;
                                if first_list {
                                    resync(state, key).await;
                                    state.allied.send_watching(key).await;
                                }
                                first_list = false;
                                people_due = soon();
                            }
                            OwnerFrame::Event { channel_id, actor, event } => {
                                deliver(state, key, &channel_id, actor, event).await;
                            }
                            OwnerFrame::Notify {
                                channel_id, member, message_id, sender, created_at, kind,
                            } => {
                                super::members::notified(
                                    state, key, &channel_id, &member, &message_id, &sender, created_at, &kind,
                                ).await;
                            }
                            OwnerFrame::Room { channel_id, room } => {
                                take_room(state, key, channel_id, room).await;
                            }
                            OwnerFrame::Resync => resync(state, key).await,
                        }
                    }
                    Some(Ok(Message::Close(_))) | None => anyhow::bail!("closed"),
                    Some(Err(e)) => return Err(e.into()),
                    // A ping is answered by the library on the next write.
                    Some(Ok(Message::Ping(_))) => tx.flush().await?,
                    Some(Ok(_)) => {}
                }
            }
            Some(frame) = out_rx.recv() => send(&mut tx, &frame).await?,
            r = changed.changed() => { r?; people_due = people_due.or_else(soon); }
            r = chat.recv() => {
                let moved = matches!(
                    r,
                    Ok((
                        ChatEvent::MemberOnline { .. }
                            | ChatEvent::MemberOffline { .. }
                            | ChatEvent::MemberUpdated { .. }
                            | ChatEvent::MemberStatus { .. }
                            | ChatEvent::RolesUpdated
                            | ChatEvent::HubUpdated,
                        _
                    )) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_))
                );
                if moved { people_due = people_due.or_else(soon); }
            }
            _ = async { people_due.as_mut().unwrap().await }, if people_due.is_some() => {
                people_due = None;
                let now = match readers(state, key).await {
                    Ok(p) => p,
                    Err(e) => {
                        tracing::warn!("could not list who may read an ally's channels: {e:#}");
                        continue;
                    }
                };
                let first = sent.is_empty();
                let mut batch = Vec::new();
                let mut size = 0;
                let mut reset = first;
                let mut unfinished = first;
                for p in now.values().filter(|p| sent.get(&p.public_key) != Some(*p)) {
                    size += 256 + p.avatar.as_ref().map_or(0, String::len)
                        + p.crest.as_ref().map_or(0, |_| 512);
                    batch.push(p.clone());
                    if size > PEOPLE_FRAME {
                        send(&mut tx, &GuestFrame::People { reset, people: std::mem::take(&mut batch), last: false }).await?;
                        (size, reset, unfinished) = (0, false, true);
                    }
                }
                if unfinished || !batch.is_empty() {
                    send(&mut tx, &GuestFrame::People { reset, people: batch, last: true }).await?;
                }
                for public_key in sent.keys().filter(|k| !now.contains_key(*k)) {
                    send(&mut tx, &GuestFrame::PersonGone { public_key: public_key.clone() }).await?;
                }
                sent = now;
            }
        }
    }
}

async fn send<S>(tx: &mut S, frame: &GuestFrame) -> anyhow::Result<()>
where
    S: futures_util::Sink<Message, Error = tokio_tungstenite::tungstenite::Error> + Unpin,
{
    tx.send(Message::Text(serde_json::to_string(frame)?.into()))
        .await?;
    Ok(())
}

async fn take_channels(
    state: &AppState,
    key: &str,
    url: &str,
    hub_name: &str,
    alliances: BTreeMap<String, Vec<LinkedChannel>>,
    out: &mpsc::Sender<GuestFrame>,
) -> anyhow::Result<()> {
    // Only alliances both hubs are in: an ally cannot add channels to another.
    let common: HashSet<String> =
        sqlx::query_scalar("SELECT alliance_id FROM alliance_members WHERE hub_public_key = $1")
            .bind(key)
            .fetch_all(&state.db)
            .await?
            .into_iter()
            .collect();
    let hub_name: String = hub_name
        .chars()
        .filter(|c| !c.is_control())
        .take(100)
        .collect();
    let now = crate::auth::handlers::unix_timestamp();
    let mut channels = Vec::new();
    sqlx::query("DELETE FROM alliance_peer_channels WHERE hub_public_key = $1")
        .bind(key)
        .execute(&state.db)
        .await?;
    for (alliance_id, list) in alliances {
        if !common.contains(&alliance_id) {
            continue;
        }
        let mut kept = Vec::new();
        for channel in list {
            // An id this hub uses itself would shadow its own channel.
            let ours: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)")
                    .bind(&channel.info.channel_id)
                    .fetch_one(&state.db)
                    .await?;
            if !ours {
                kept.push(channel);
            }
        }
        sqlx::query(
            "INSERT INTO alliance_peer_channels (alliance_id, hub_public_key, channels, fetched_at)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(&alliance_id)
        .bind(key)
        .bind(serde_json::to_string(&kept)?)
        .bind(now)
        .execute(&state.db)
        .await?;
        channels.extend(kept.into_iter().map(|channel| {
            Arc::new(Remote {
                alliance_id: alliance_id.clone(),
                hub_key: key.to_string(),
                hub_url: url.trim_end_matches('/').to_string(),
                hub_name: hub_name.clone(),
                channel,
            })
        }));
    }
    if !hub_name.trim().is_empty() {
        sqlx::query(
            "UPDATE alliance_members SET hub_name = $1 WHERE hub_public_key = $2 AND hub_name != $1",
        )
        .bind(&hub_name)
        .bind(key)
        .execute(&state.db)
        .await?;
    }
    let closed: Vec<String> = {
        let mut allies = state.allied.allies.write().await;
        let ally = allies.entry(key.to_string()).or_default();
        ally.up = true;
        ally.channels = channels;
        ally.out = Some(out.clone());
        ally.rooms
            .keys()
            .filter(|id| {
                !ally
                    .channels
                    .iter()
                    .any(|r| r.channel.info.channel_id == **id)
            })
            .cloned()
            .collect()
    };
    for channel_id in closed {
        change_room(state, key, channel_id, Room::default()).await;
    }
    channels_changed(state);
    Ok(())
}

/// Learns of hubs that joined an alliance through an ally, which no one else
/// announces here.
async fn learn_members(state: &Arc<AppState>, members: BTreeMap<String, Vec<String>>, all: bool) {
    for (alliance_id, hubs) in members {
        let known: Vec<String> = sqlx::query_scalar(
            "SELECT hub_public_key FROM alliance_members WHERE alliance_id = $1",
        )
        .bind(&alliance_id)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        if known.is_empty() || (!all && hubs.iter().all(|h| known.contains(h))) {
            continue;
        }
        let state = state.clone();
        tokio::spawn(async move {
            crate::routes::alliances::reconcile_members(&state, &alliance_id).await;
            state.allied.touch();
        });
    }
}

async fn take_room(state: &AppState, key: &str, channel_id: String, room: Room) {
    if owned(state, key, &channel_id).await.is_some() {
        change_room(state, key, channel_id, room).await;
    }
}

/// The link is down: nobody can be shown in there, and it is told again whole
/// when it is back.
async fn empty_rooms(state: &AppState, key: &str) {
    let ids: Vec<String> = match state.allied.allies.read().await.get(key) {
        Some(ally) => ally.rooms.keys().cloned().collect(),
        None => return,
    };
    for channel_id in ids {
        change_room(state, key, channel_id, Room::default()).await;
    }
}

/// Keeps a room and tells the clients what differs, in the events they get for
/// a room of this hub.
async fn change_room(state: &AppState, key: &str, channel_id: String, room: Room) {
    let before = {
        let mut allies = state.allied.allies.write().await;
        let Some(ally) = allies.get_mut(key) else {
            return;
        };
        if room == Room::default() {
            ally.rooms.remove(&channel_id)
        } else {
            ally.rooms.insert(channel_id.clone(), room.clone())
        }
    }
    .unwrap_or_default();
    let mut news = Vec::new();
    for p in &before.participants {
        if !room
            .participants
            .iter()
            .any(|n| n.public_key == p.public_key)
        {
            news.push(WsServerMessage::VoiceParticipantLeft {
                channel_id: channel_id.clone(),
                public_key: p.public_key.clone(),
            });
        }
    }
    for p in &room.participants {
        if !before
            .participants
            .iter()
            .any(|o| o.public_key == p.public_key)
        {
            news.push(WsServerMessage::VoiceParticipantJoined {
                channel_id: channel_id.clone(),
                participant: p.clone(),
            });
        }
    }
    // Drawn only where the room is open, like who speaks.
    let mut states = Vec::new();
    for p in &room.participants {
        let was = before
            .participants
            .iter()
            .find(|o| o.public_key == p.public_key);
        if was.is_some_and(|o| (o.muted, o.deafened, o.camera) != (p.muted, p.deafened, p.camera)) {
            states.push(WsServerMessage::VoiceParticipantSelfState {
                channel_id: channel_id.clone(),
                public_key: p.public_key.clone(),
                muted: p.muted,
                deafened: p.deafened,
                camera: p.camera,
            });
        }
    }
    for s in before.streams.iter().filter(|s| !room.streams.contains(s)) {
        news.push(WsServerMessage::ScreenShareStopped {
            channel_id: channel_id.clone(),
            stream_id: s.stream_id.clone(),
            sharer_pubkey: s.sharer_pubkey.clone(),
        });
    }
    for s in room.streams.iter().filter(|s| !before.streams.contains(s)) {
        news.push(s.started());
    }
    let news = news.into_iter().map(|m| (AlliedKind::Room, m));
    let states = states.into_iter().map(|m| (AlliedKind::Speaking, m));
    for (kind, msg) in news.chain(states) {
        let event = ChatEvent::Allied {
            channel_id: channel_id.clone(),
            actor: None,
            kind,
        };
        broadcast(state, event, &msg);
    }
}

/// Hands an ally's event to the sockets subscribed to that channel.
async fn deliver(
    state: &AppState,
    key: &str,
    channel_id: &str,
    actor: Option<String>,
    mut event: Value,
) {
    let Some(remote) = owned(state, key, channel_id).await else {
        return;
    };
    let kind = event
        .get("type")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if !PUBLISHABLE.contains(&kind.as_str())
        || event.get("channel_id").and_then(Value::as_str) != Some(channel_id)
    {
        tracing::warn!("allied hub sent {kind:?}, which it may not publish");
        return;
    }
    super::via_this_hub(&mut event, &remote);
    let _ = state.chat_tx.send((
        ChatEvent::Allied {
            channel_id: channel_id.to_string(),
            actor,
            kind: if kind.starts_with("voice_") {
                AlliedKind::Speaking
            } else {
                AlliedKind::Channel
            },
        },
        Arc::from(event.to_string()),
    ));
}

/// The channel `channel_id` as shared by the hub `key`, and by no other.
pub(super) async fn owned(state: &AppState, key: &str, channel_id: &str) -> Option<Arc<Remote>> {
    state
        .allied
        .remotes(channel_id)
        .await
        .into_iter()
        .find(|r| r.hub_key == key)
}

/// Tells whoever shows one of this ally's channels to read it again: events
/// were missed while the link was down.
async fn resync(state: &AppState, key: &str) {
    let ids: HashSet<String> = state
        .allied
        .all_remotes()
        .await
        .into_iter()
        .filter(|r| r.hub_key == key && !r.channel.info.is_category)
        .map(|r| r.channel.info.channel_id.clone())
        .collect();
    for channel_id in ids {
        broadcast(
            state,
            ChatEvent::Allied {
                channel_id: channel_id.clone(),
                actor: None,
                kind: AlliedKind::Channel,
            },
            &WsServerMessage::ChannelResync { channel_id },
        );
    }
}

type MemberRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
);

/// This hub's members who may read something the hub `key` shares.
pub(crate) async fn readers(
    state: &AppState,
    key: &str,
) -> anyhow::Result<HashMap<String, LinkedPerson>> {
    let mut shared: BTreeMap<String, Vec<Arc<Remote>>> = BTreeMap::new();
    for r in state.allied.all_remotes().await {
        if r.hub_key == key && !r.channel.info.is_category {
            shared.entry(r.alliance_id.clone()).or_default().push(r);
        }
    }
    if shared.is_empty() {
        return Ok(HashMap::new());
    }
    let ids: Vec<String> = shared.keys().cloned().collect();
    let mut held: HashMap<(String, String), Vec<String>> = HashMap::new();
    let holders: Vec<(String, String, String)> = sqlx::query_as(
        "SELECT r.alliance_id, h.user_public_key, h.role_id FROM alliance_role_holders h
         JOIN alliance_roles r ON r.id = h.role_id
         WHERE r.alliance_id = ANY($1) AND NOT r.deleted ORDER BY h.role_id",
    )
    .bind(&ids)
    .fetch_all(&state.db)
    .await?;
    for (alliance_id, member, role) in holders {
        held.entry((alliance_id, member)).or_default().push(role);
    }
    let members: Vec<MemberRow> = sqlx::query_as(
        "SELECT public_key, display_name, avatar, presence_status, presence_custom, name_color,
                (SELECT r.color FROM roles r
                 JOIN member_roles mr ON mr.role_id = r.id
                 WHERE mr.user_public_key = u.public_key AND r.color IS NOT NULL
                 ORDER BY r.priority DESC LIMIT 1)
         FROM users u
         WHERE is_member
           AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.target_public_key = u.public_key)",
    )
    .fetch_all(&state.db)
    .await?;
    let connected: HashSet<String> = state.online_users.read().await.keys().cloned().collect();

    let mode = crate::routes::users::name_color_mode(&state.db).await;
    let keys: Vec<String> = members.iter().map(|m| m.0.clone()).collect();
    let mut crests = crate::routes::crest::worn_crests(state, &keys).await;
    // Most members hold no alliance role, so the same answer serves them all.
    let mut answers: HashMap<(String, Vec<String>), bool> = HashMap::new();
    let mut out = HashMap::new();
    for (public_key, display_name, avatar, status, status_custom, own_color, role_color) in members
    {
        let mut alliances = BTreeMap::new();
        for (alliance_id, remotes) in &shared {
            let roles = held
                .get(&(alliance_id.clone(), public_key.clone()))
                .cloned()
                .unwrap_or_default();
            let reads = *answers
                .entry((alliance_id.clone(), roles.clone()))
                .or_insert_with(|| {
                    remotes
                        .iter()
                        .any(|r| r.fold(&roles).has(permissions::MESSAGES_READ))
                });
            if reads {
                alliances.insert(alliance_id.clone(), roles);
            }
        }
        if alliances.is_empty() {
            continue;
        }
        let online = crate::routes::users::reported_online(
            connected.contains(&public_key),
            status.as_deref(),
        );
        out.insert(
            public_key.clone(),
            LinkedPerson {
                crest: crests.remove(&public_key),
                public_key,
                display_name,
                avatar,
                online,
                invisible: status.as_deref() == Some("invisible"),
                status: status.filter(|_| online),
                status_custom: status_custom.filter(|_| online),
                name_color: crate::routes::users::resolve_name_color(
                    &mode,
                    role_color.as_deref(),
                    own_color.as_deref(),
                ),
                alliances,
            },
        );
    }
    Ok(out)
}
