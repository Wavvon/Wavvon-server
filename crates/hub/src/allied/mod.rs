//! Channels of allied hubs, used from this one as if they were its own
//! (alliance-channels.md).
//!
//! - [`guest`]: this hub's link to each ally, on which the ally publishes what
//!   happens in the channels it shares.
//! - [`owner`]: the other end, for the channels this hub shares.
//! - [`forward`]: a member's request about an ally's channel, passed on to it.
//! - [`members`]: who can read a channel, over every hub of the alliance.

pub mod forward;
pub mod guest;
pub mod members;
pub mod owner;

use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::AtomicBool;
use std::sync::Arc;

use axum::http::StatusCode;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::{broadcast, watch, RwLock};

use crate::permissions::{self, OverwriteRow, UserPermissions};
use crate::routes::alliance_models::SharedChannelResponse;
use crate::routes::chat_models::{HubStreamInfo, VoiceParticipantInfo};
use crate::state::AppState;

type ApiErr = (StatusCode, String);

/// One alliance permission row, as its owner stores it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Grant {
    pub channel_id: String,
    pub role_id: String,
    pub permission: String,
    pub allow: bool,
}

/// A shared channel with what is needed to fold a visitor's permissions in it.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LinkedChannel {
    pub info: SharedChannelResponse,
    /// The channel and its ancestors, root first.
    pub chain: Vec<String>,
    /// Members of the hub this is sent to whom the owner has banned.
    #[serde(default)]
    pub barred: Vec<String>,
    pub grants: Vec<Grant>,
}

/// A member of the guest hub, as that hub presents them.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LinkedPerson {
    pub public_key: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
    pub online: bool,
    /// Shown offline by choice, so not in a voice room either.
    #[serde(default)]
    pub invisible: bool,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub status_custom: Option<String>,
    /// The color of their name on their own hub.
    #[serde(default)]
    pub name_color: Option<String>,
    /// The crest they wear on their own hub.
    #[serde(default)]
    pub crest: Option<crate::routes::crest::WornCrest>,
    /// Alliance id to the alliance roles they hold in it.
    pub alliances: BTreeMap<String, Vec<String>>,
}

/// Who is in a voice room and what is being shared there.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct Room {
    pub participants: Vec<VoiceParticipantInfo>,
    pub streams: Vec<HubStreamInfo>,
}

/// What the owner of the channels sends.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum OwnerFrame {
    /// Every channel shared with this hub, by alliance. Replaces the last one.
    Channels {
        hub_name: String,
        alliances: BTreeMap<String, Vec<LinkedChannel>>,
        /// The hubs in each alliance, so a new one is learned of at once.
        members: BTreeMap<String, Vec<String>>,
    },
    /// Something that happened in a channel: the envelope this hub's own
    /// clients got. `actor` is who caused it, where they must not hear it back.
    Event {
        channel_id: String,
        #[serde(default)]
        actor: Option<String>,
        event: Value,
    },
    /// A message mentions or answers one of the guest hub's members.
    Notify {
        channel_id: String,
        member: String,
        message_id: String,
        sender: String,
        created_at: i64,
        kind: String,
    },
    /// A voice room as it is now, sent whole whenever it changes.
    Room {
        channel_id: String,
        #[serde(flatten)]
        room: Room,
    },
    /// Events were lost: whatever shows a channel has to read it again.
    Resync,
}

/// What the guest hub sends.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuestFrame {
    /// Members who can read something shared here. `reset` starts a new list;
    /// a long one comes in several frames, and only `last` completes it.
    People {
        reset: bool,
        people: Vec<LinkedPerson>,
        last: bool,
    },
    /// Someone no longer on the list.
    PersonGone { public_key: String },
    /// The voice rooms someone there has open without being in them: only
    /// these get the speaking events. Replaces the last list.
    Watching { channels: Vec<String> },
    Typing {
        alliance_id: String,
        channel_id: String,
        member: String,
        roles: Vec<String>,
        typing: bool,
    },
    /// Someone there played a soundboard clip in a voice room here. The clip
    /// is their hub's, so its name comes with it.
    Soundboard {
        alliance_id: String,
        channel_id: String,
        member: String,
        roles: Vec<String>,
        clip_id: String,
        clip_name: String,
        emoji: Option<String>,
    },
}

/// An ally's channel as this hub knows it.
#[derive(Clone, Debug)]
pub struct Remote {
    pub alliance_id: String,
    pub hub_key: String,
    pub hub_url: String,
    pub hub_name: String,
    pub channel: LinkedChannel,
}

impl Remote {
    fn listed(&self, up: bool) -> SharedChannelResponse {
        SharedChannelResponse {
            hub_name: self.hub_name.clone(),
            hub_public_key: self.hub_key.clone(),
            unreachable: !up,
            ..self.channel.info.clone()
        }
    }

    fn bars(&self, member: &str) -> bool {
        self.channel.barred.iter().any(|b| b == member)
    }

    /// What `member`, holding `roles`, may do here: nothing once banned.
    fn fold_for(&self, member: &str, roles: &[String]) -> UserPermissions {
        if self.bars(member) {
            return UserPermissions::none();
        }
        self.fold(roles)
    }

    /// The permissions `roles` give a visitor here, folded as the owner does.
    fn fold(&self, roles: &[String]) -> UserPermissions {
        let base = permissions::alliance_base_role_id(&self.alliance_id);
        let rows: Vec<OverwriteRow> = self
            .channel
            .grants
            .iter()
            .filter(|g| g.role_id == base || roles.contains(&g.role_id))
            .map(|g| OverwriteRow {
                channel_id: g.channel_id.clone(),
                role_id: g.role_id.clone(),
                permission: g.permission.clone(),
                allow: g.allow,
            })
            .collect();
        let mut effective =
            permissions::fold_overwrites(&Default::default(), &self.channel.chain, &rows);
        effective.retain(|p| permissions::alliance_grantable(p));
        UserPermissions {
            effective,
            ..UserPermissions::none()
        }
    }
}

/// One allied hub's channels and whether its link is up.
#[derive(Default)]
struct Ally {
    up: bool,
    channels: Vec<Arc<Remote>>,
    rooms: HashMap<String, Room>,
    /// To the task holding the link.
    out: Option<tokio::sync::mpsc::Sender<GuestFrame>>,
}

pub struct Allied {
    /// By the ally's public key.
    allies: RwLock<HashMap<String, Ally>>,
    /// On the owner's side: the people each guest hub presents.
    guests: RwLock<HashMap<String, HashMap<String, LinkedPerson>>>,
    /// Which of this hub's sessions has which ally's voice room open.
    watching: std::sync::Mutex<HashMap<String, String>>,
    /// Moves whenever shares, permissions, roles or members may have changed.
    changed: watch::Sender<u64>,
    /// Frames for one linked hub, by its key.
    notify: broadcast::Sender<(String, OwnerFrame)>,
    /// A change of the member lists is waiting to be announced.
    announcing: AtomicBool,
}

impl Default for Allied {
    fn default() -> Self {
        Self {
            allies: RwLock::default(),
            guests: RwLock::default(),
            changed: watch::channel(0).0,
            notify: broadcast::channel(256).0,
            watching: Default::default(),
            announcing: AtomicBool::new(false),
        }
    }
}

impl Allied {
    /// Something an alliance depends on may have changed: links send again what
    /// differs, sockets work out again what they may read.
    pub fn touch(&self) {
        self.changed.send_modify(|v| *v += 1);
    }

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    /// Whether no ally shares anything here.
    pub async fn is_empty(&self) -> bool {
        self.allies
            .read()
            .await
            .values()
            .all(|a| a.channels.is_empty())
    }

    /// Whether `channel_id` is an ally's channel.
    pub async fn knows(&self, channel_id: &str) -> bool {
        self.allies.read().await.values().any(|a| {
            a.channels
                .iter()
                .any(|r| r.channel.info.channel_id == channel_id)
        })
    }

    /// The channels allies share into `alliance_id`, and whether their hub is
    /// linked now.
    pub async fn shared_into(&self, alliance_id: &str) -> Vec<SharedChannelResponse> {
        self.shared_with(alliance_id)
            .await
            .into_iter()
            .map(|(r, up)| r.listed(up))
            .collect()
    }

    async fn shared_with(&self, alliance_id: &str) -> Vec<(Arc<Remote>, bool)> {
        let allies = self.allies.read().await;
        let mut hubs: Vec<_> = allies.iter().collect();
        hubs.sort_by_key(|(key, _)| key.as_str());
        hubs.into_iter()
            .flat_map(|(_, ally)| ally.channels.iter().map(|r| (r.clone(), ally.up)))
            .filter(|(r, _)| r.alliance_id == alliance_id)
            .collect()
    }

    async fn remotes(&self, channel_id: &str) -> Vec<Arc<Remote>> {
        self.allies
            .read()
            .await
            .values()
            .flat_map(|a| a.channels.iter())
            .filter(|r| r.channel.info.channel_id == channel_id)
            .cloned()
            .collect()
    }

    pub async fn in_alliance(&self, alliance_id: &str, channel_id: &str) -> Option<Arc<Remote>> {
        self.remotes(channel_id)
            .await
            .into_iter()
            .find(|r| r.alliance_id == alliance_id)
    }

    async fn all_remotes(&self) -> Vec<Arc<Remote>> {
        self.allies
            .read()
            .await
            .values()
            .flat_map(|a| a.channels.iter().cloned())
            .collect()
    }

    /// The voice rooms of allies with someone in them or sharing.
    pub async fn rooms(&self) -> Vec<(String, Room)> {
        self.allies
            .read()
            .await
            .values()
            .flat_map(|a| a.rooms.iter().map(|(id, r)| (id.clone(), r.clone())))
            .collect()
    }

    /// `session` opened an ally's voice room (`None`: closed the one it had).
    pub async fn watch_room(&self, session: &str, channel_id: Option<&str>) {
        let before = {
            let mut watching = self.watching.lock().unwrap_or_else(|e| e.into_inner());
            match channel_id {
                Some(c) => watching.insert(session.to_string(), c.to_string()),
                None => watching.remove(session),
            }
        };
        let mut hubs = std::collections::HashSet::new();
        for c in before.as_deref().into_iter().chain(channel_id) {
            hubs.extend(self.remotes(c).await.into_iter().map(|r| r.hub_key.clone()));
        }
        for hub in hubs {
            self.send_watching(&hub).await;
        }
    }

    async fn send_watching(&self, hub_key: &str) {
        let open: std::collections::HashSet<String> = {
            let watching = self.watching.lock().unwrap_or_else(|e| e.into_inner());
            watching.values().cloned().collect()
        };
        let mut channels = Vec::new();
        for c in open {
            if self.remotes(&c).await.iter().any(|r| r.hub_key == hub_key) {
                channels.push(c);
            }
        }
        self.send_to(hub_key, GuestFrame::Watching { channels })
            .await;
    }

    async fn send_to(&self, hub_key: &str, frame: GuestFrame) {
        let out = self
            .allies
            .read()
            .await
            .get(hub_key)
            .and_then(|a| a.out.clone());
        if let Some(out) = out {
            let _ = out.try_send(frame);
        }
    }
}

/// How `member` reaches an ally's channel: through which alliance, and what
/// they may do there. A channel shared into two alliances is reached through
/// the one that allows more.
pub struct Access {
    pub remote: Arc<Remote>,
    pub roles: Vec<String>,
    pub permissions: UserPermissions,
}

/// `None` when no ally shares `channel_id`.
pub async fn access(
    state: &AppState,
    member: &str,
    channel_id: &str,
) -> Result<Option<Access>, ApiErr> {
    let mut best: Option<Access> = None;
    for remote in state.allied.remotes(channel_id).await {
        let roles =
            crate::routes::alliances::vouch_roles(&state.db, &remote.alliance_id, member).await?;
        let permissions = remote.fold_for(member, &roles);
        if best
            .as_ref()
            .is_none_or(|b| permissions.effective.len() > b.permissions.effective.len())
        {
            best = Some(Access {
                remote,
                roles,
                permissions,
            });
        }
    }
    Ok(best)
}

/// The allies' channels in `alliance_id`, as `member` finds them.
pub async fn listed_for(
    state: &AppState,
    member: &str,
    alliance_id: &str,
) -> Result<Vec<SharedChannelResponse>, ApiErr> {
    let roles = crate::routes::alliances::vouch_roles(&state.db, alliance_id, member).await?;
    let shown = crate::routes::channel_visibility::Visibility::load(&state.db, member)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(state
        .allied
        .shared_with(alliance_id)
        .await
        .into_iter()
        .map(|(r, up)| {
            let p = r.fold_for(member, &roles);
            SharedChannelResponse {
                banned: r.bars(member),
                accessible: p.has(permissions::MESSAGES_READ) || p.has(permissions::VOICE_JOIN),
                shown: shown.shown(&r.channel.info.channel_id),
                ..r.listed(up)
            }
        })
        .collect())
}

/// The allies' channels a member reaches.
#[derive(Default)]
pub struct Reach {
    /// Those they may read.
    pub readable: std::collections::HashSet<String>,
    /// Those they may read or join: what they are shown.
    pub open: std::collections::HashSet<String>,
}

pub async fn reach(state: &AppState, member: &str) -> Reach {
    let mut roles: HashMap<String, Vec<String>> = HashMap::new();
    let mut out = Reach::default();
    for r in state.allied.all_remotes().await {
        if r.channel.info.is_category {
            continue;
        }
        if !roles.contains_key(&r.alliance_id) {
            let held = crate::routes::alliances::vouch_roles(&state.db, &r.alliance_id, member)
                .await
                .unwrap_or_default();
            roles.insert(r.alliance_id.clone(), held);
        }
        let may = r.fold_for(member, &roles[&r.alliance_id]);
        if may.has(permissions::MESSAGES_READ) {
            out.readable.insert(r.channel.info.channel_id.clone());
        }
        if may.has(permissions::MESSAGES_READ) || may.has(permissions::VOICE_JOIN) {
            out.open.insert(r.channel.info.channel_id.clone());
        }
    }
    out
}

/// The allies' channels `member` may read.
pub async fn readable(state: &AppState, member: &str) -> std::collections::HashSet<String> {
    reach(state, member).await.readable
}

/// A member started or stopped typing in an ally's channel.
pub async fn typing(state: &AppState, member: &str, channel_id: &str, typing: bool) {
    let Ok(Some(a)) = access(state, member, channel_id).await else {
        return;
    };
    let frame = GuestFrame::Typing {
        alliance_id: a.remote.alliance_id.clone(),
        channel_id: channel_id.to_string(),
        member: member.to_string(),
        roles: a.roles,
        typing,
    };
    state.allied.send_to(&a.remote.hub_key, frame).await;
}

/// A member played a clip of this hub in an ally's voice room.
pub async fn soundboard(
    state: &AppState,
    member: &str,
    channel_id: &str,
    clip_id: String,
    clip_name: String,
    emoji: Option<String>,
) -> Result<(), ApiErr> {
    let a = access(state, member, channel_id)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "Channel not found".to_string()))?;
    a.permissions
        .require(crate::permissions::VOICE_SOUNDBOARD_USE)?;
    let frame = GuestFrame::Soundboard {
        alliance_id: a.remote.alliance_id.clone(),
        channel_id: channel_id.to_string(),
        member: member.to_string(),
        roles: a.roles,
        clip_id,
        clip_name,
        emoji,
    };
    state.allied.send_to(&a.remote.hub_key, frame).await;
    Ok(())
}

/// Files and stickers of an ally's channel are read through this hub, so a
/// client never contacts a hub it did not choose.
pub(crate) fn via_this_hub(v: &mut Value, r: &Remote) {
    match v {
        Value::Array(items) => items.iter_mut().for_each(|i| via_this_hub(i, r)),
        Value::Object(map) => {
            let ours = map.get("url").and_then(Value::as_str).and_then(|url| {
                ["/uploads/", "/stickers/"]
                    .iter()
                    .any(|p| url.starts_with(p))
                    .then(|| url.to_string())
            });
            if let Some(url) = ours {
                // A sticker with no origin is the owner's own: naming it keeps a
                // reader who saves it from taking this hub for one that holds it.
                if url.starts_with("/stickers/")
                    && map.get("origin_hub_url").is_none_or(Value::is_null)
                {
                    map.insert("origin_hub_url".into(), r.hub_url.clone().into());
                    map.insert("origin_hub_name".into(), r.hub_name.clone().into());
                }
                map.insert(
                    "url".into(),
                    format!("/alliances/{}{url}", r.alliance_id).into(),
                );
            }
            map.values_mut().for_each(|i| via_this_hub(i, r));
        }
        _ => {}
    }
}

/// `path` asked of every ally with something `member` may read, once per
/// alliance and all at once. One that does not answer is left out.
pub(crate) async fn ask_all(state: &AppState, member: &str, path: &str) -> Vec<Value> {
    let mut asked = std::collections::HashSet::new();
    let mut calls = Vec::new();
    for channel_id in readable(state, member).await {
        let Ok(Some(a)) = access(state, member, &channel_id).await else {
            continue;
        };
        if asked.insert((a.remote.hub_key.clone(), a.remote.alliance_id.clone())) {
            calls.push(async move {
                let wait = std::time::Duration::from_secs(5);
                tokio::time::timeout(wait, forward::read(state, &a, member, path))
                    .await
                    .ok()
                    .flatten()
            });
        }
    }
    futures_util::future::join_all(calls)
        .await
        .into_iter()
        .flatten()
        .collect()
}

/// Unread counts of the allies' channels `member` may read. The messages are
/// counted by their owner; who was mentioned is kept here, and counted from
/// where the owner says they read: a member of both hubs may have done it there.
pub async fn unread(
    state: &AppState,
    member: &str,
) -> Result<Vec<crate::routes::channels::UnreadCount>, ApiErr> {
    let db_err = |e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    let answers = ask_all(state, member, "/channels/unread").await;
    let mut seen = std::collections::HashSet::new();
    let mut counts: Vec<_> = answers
        .into_iter()
        .filter_map(|v| serde_json::from_value::<Vec<crate::routes::channels::UnreadCount>>(v).ok())
        .flatten()
        .filter(|c| seen.insert(c.channel_id.clone()))
        .collect();
    let (channels, marks): (Vec<_>, Vec<_>) = counts
        .iter()
        .map(|c| (c.channel_id.clone(), c.last_read_at))
        .unzip();
    sqlx::query(
        "INSERT INTO channel_last_read (user_pubkey, channel_id, last_read_at)
         SELECT $1, c, m FROM UNNEST($2::TEXT[], $3::BIGINT[]) AS t(c, m)
         ON CONFLICT (user_pubkey, channel_id) DO UPDATE SET last_read_at = excluded.last_read_at
          WHERE channel_last_read.last_read_at <> excluded.last_read_at",
    )
    .bind(member)
    .bind(&channels)
    .bind(&marks)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    let mentions = crate::routes::notifications::unread_counts(&state.db, member)
        .await
        .map_err(db_err)?;
    for c in &mut counts {
        c.mention_count = mentions.get(&c.channel_id).copied().unwrap_or(0);
    }
    Ok(counts)
}
