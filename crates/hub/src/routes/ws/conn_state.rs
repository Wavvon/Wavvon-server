use std::collections::{HashMap, HashSet};
use std::time::Instant;

use axum::http::StatusCode;

use crate::permissions::UserPermissions;
use crate::routes::chat_models::{AlliedKind, ChatEvent};
use crate::state::AppState;

/// All per-connection mutable locals that handler functions need to read or
/// mutate. Owned by the `handle_socket` loop and passed by `&mut` reference
/// into each dispatch function.
pub(super) struct ConnState {
    /// The identity (public key) for this connection.
    pub public_key: String,
    /// Whether this identity has an app registration (`app_profiles`), which
    /// is what the event stream, the resume replay and the mini-app relay key
    /// off. A property with a row behind it, not a kind of account.
    pub is_app: bool,
    /// Whether this connection is a mini-app-scoped session (mini-apps.md
    /// "Scoped session token") — bound to one channel, no voice access
    /// (voice-transport-v2.md: same block the deleted `/voice/ws` enforced).
    pub is_mini_app: bool,
    /// Set only for an `alliance_voice` visitor (alliances.md): the single
    /// shared channel their grant admitted them to. `Some` *is* the marker for
    /// "this connection is a visitor" — there is no separate bool, so the two
    /// can never disagree about whether to confine.
    pub alliance_voice_channel: Option<String>,
    /// Unique id for this WS session (UUID v4). Stored here so handler
    /// functions (e.g. screen share start) can tag resources they create
    /// without an extra parameter, enabling session-scoped cleanup on
    /// disconnect.
    pub session_id: String,
    /// Voice channel the client is currently in, if any.
    pub voice_channel: Option<String>,
    /// Voice room whose speaking events this connection receives without
    /// being in it (`voice_watch`). Never grants anything `voice_channel`
    /// does: zones, positions and whispers all read the latter.
    pub watched_voice_channel: Option<String>,
    /// When this connection last had a `voice_position_update` accepted;
    /// each one takes the zone write lock and fans out to the zone.
    pub last_position_update: Option<Instant>,
    /// `set_status` changes this connection may still make, and when that
    /// was last topped up.
    pub status_allowance: Option<(f64, Instant)>,
    /// Channels whose events this connection currently receives.
    pub subscribed: HashSet<String>,
    /// The channels of allied hubs this member reaches. The readable ones are
    /// in `subscribed` too.
    pub allied: crate::allied::Reach,
    /// Streams for which `screen_share_started` has already been sent to this
    /// client.  Keyed by (channel_id, stream_id), so an announcement that
    /// reaches it twice (at connect and from the broadcast) is sent once.
    pub notified_streams: HashSet<(String, String)>,
    /// Rate-limit map for component interactions.
    /// Key: (user_pubkey, custom_id).  Value: last interaction instant.
    pub component_rate_limit: HashMap<(String, String), Instant>,
    /// DM conversation IDs this connection is a member of (loaded once at connect).
    pub my_conversations: HashSet<String>,
    /// Live events buffered while a replay is in progress.
    pub replay_buffer: Vec<String>,
    /// True while a `Resume` replay is executing.
    pub is_replaying: bool,
}

impl ConnState {
    pub fn new(
        public_key: String,
        is_app: bool,
        is_mini_app: bool,
        alliance_voice_channel: Option<String>,
        session_id: String,
        subscribed: HashSet<String>,
        my_conversations: HashSet<String>,
    ) -> Self {
        Self {
            public_key,
            is_app,
            is_mini_app,
            alliance_voice_channel,
            session_id,
            voice_channel: None,
            watched_voice_channel: None,
            last_position_update: None,
            status_allowance: None,
            subscribed,
            allied: Default::default(),
            notified_streams: HashSet::new(),
            component_rate_limit: HashMap::new(),
            my_conversations,
            replay_buffer: Vec::new(),
            is_replaying: false,
        }
    }

    /// What this connection may do in `channel_id`. A visitor holds no role
    /// here: what the channel grants the alliance's roles, from the visit's own
    /// record, is the whole answer, and only in the room they came for.
    pub async fn channel_permissions(
        &self,
        state: &AppState,
        channel_id: &str,
    ) -> Result<UserPermissions, (StatusCode, String)> {
        if self.alliance_voice_channel.is_none() {
            return crate::permissions::channel_permissions(
                &state.db,
                &self.public_key,
                channel_id,
            )
            .await;
        }
        let visit = if self.alliance_voice_channel.as_deref() == Some(channel_id) {
            crate::routes::alliances::visitor_context(&state.db, &self.public_key, channel_id).await
        } else {
            None
        };
        match visit {
            Some(v) => v.permissions(&state.db).await,
            None => Ok(UserPermissions::none()),
        }
    }

    /// Whether a channel event is for this connection.
    pub fn hears(&self, event: &ChatEvent) -> bool {
        let channel = event.channel_id();
        if self.alliance_voice_channel.is_some() {
            // A visitor's own hub brings them the channel; here they are in
            // the voice room.
            return self.alliance_voice_channel.as_deref() == Some(channel)
                && matches!(
                    event,
                    ChatEvent::ScreenShareStarted { .. }
                        | ChatEvent::ScreenShareStopped { .. }
                        | ChatEvent::Video { .. }
                        | ChatEvent::WhisperSignal { .. }
                        | ChatEvent::Soundboard { .. }
                );
        }
        match event {
            ChatEvent::Allied {
                kind: AlliedKind::Room,
                ..
            } => self.allied.open.contains(channel),
            ChatEvent::Allied {
                kind: AlliedKind::Speaking,
                ..
            } => {
                self.watched_voice_channel.as_deref() == Some(channel)
                    && self.allied.open.contains(channel)
            }
            _ => self.subscribed.contains(channel),
        }
    }

    /// Whether streams of `channel_id` are announced to this connection.
    pub fn sees_streams(&self, channel_id: &str) -> bool {
        self.subscribed.contains(channel_id)
            || self.alliance_voice_channel.as_deref() == Some(channel_id)
    }
}

/// Return value from every `handle_*` dispatch function.
/// `Break` means the connection should be torn down.
#[must_use]
pub(super) enum DispatchResult {
    Continue,
    Break,
}
