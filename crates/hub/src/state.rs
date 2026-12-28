use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use sqlx::PgPool;
use tokio::sync::{broadcast, mpsc, RwLock};
use wavvon_identity::Identity;

use crate::federation::client::FederationClient;
use crate::routes::chat_models::{ChatEvent, WsServerMessage};

#[derive(Clone, Debug, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DmEvent {
    Message {
        conversation_id: String,
        message_id: String,
        sender: String,
        sender_name: Option<String>,
        content: String,
        timestamp: i64,
        /// The session it was sent from (`session_tag`), the only one of the
        /// sender's that is not told. `None` for a copy from another hub.
        #[serde(skip)]
        from_session: Option<String>,
    },
    /// No home hub of the recipient took the message. For its sender only.
    DeliveryFailed {
        conversation_id: String,
        message_id: String,
        sender: String,
    },
    Typing {
        conversation_id: String,
        sender: String,
        sender_name: Option<String>,
        typing: bool,
    },
    MemberChanged {
        conversation_id: String,
        actor: String,
        added: Vec<String>,
        removed: Vec<String>,
    },
    /// A master's device set changed (device-keys routes, the idle worker).
    /// Not tied to a conversation: `audience` names the local roster pubkeys
    /// that share one with the master, plus the master's own devices.
    DevicesChanged {
        master: String,
        audience: Vec<String>,
    },
}

impl DmEvent {
    pub fn conversation_id(&self) -> &str {
        match self {
            DmEvent::Message {
                conversation_id, ..
            }
            | DmEvent::DeliveryFailed {
                conversation_id, ..
            }
            | DmEvent::Typing {
                conversation_id, ..
            }
            | DmEvent::MemberChanged {
                conversation_id, ..
            } => conversation_id,
            DmEvent::DevicesChanged { .. } => "",
        }
    }
    pub fn sender(&self) -> &str {
        match self {
            DmEvent::Message { sender, .. }
            | DmEvent::DeliveryFailed { sender, .. }
            | DmEvent::Typing { sender, .. } => sender,
            DmEvent::MemberChanged { actor, .. } => actor,
            DmEvent::DevicesChanged { master, .. } => master,
        }
    }
    /// Whether a connection must not get this event. A message goes to the
    /// sender's other devices too, never back to the session that sent it.
    pub fn hidden_from(&self, public_key: &str, session: &str) -> bool {
        match self {
            DmEvent::Message {
                sender,
                from_session,
                ..
            } => sender == public_key && from_session.as_deref() == Some(session),
            DmEvent::Typing { sender, .. } => sender == public_key,
            DmEvent::DeliveryFailed { sender, .. } => sender != public_key,
            DmEvent::MemberChanged { .. } | DmEvent::DevicesChanged { .. } => false,
        }
    }
}

/// Names a session without carrying its token.
pub fn session_tag(token: &str) -> String {
    use sha2::Digest;
    hex::encode(sha2::Sha256::digest(token.as_bytes()))
}

/// Metadata for a single active screen-share stream.
#[derive(Clone)]
pub struct ScreenStreamMeta {
    pub kind: String,
    pub mime: String,
    pub has_audio: bool,
    pub sharer_pubkey: String,
    /// Unique WS session id of the connection that started this stream.
    /// Used to discriminate cleanup: on disconnect only streams from the
    /// disconnecting session are removed, leaving streams from other
    /// concurrent sessions intact.
    pub session_id: String,
    /// Wall time when this stream was registered. Used to distinguish
    /// "share started before I subscribed" (push needed) from
    /// "share started after I subscribed" (broadcast delivers it).
    pub started_at: Instant,
    /// The bitrate the hub holds this stream's publisher to: what the sharer declared,
    /// or the hub's cap when it declared nothing. None when neither exists.
    pub max_kbps: Option<u32>,
    /// Shown and sent only to the members in the sharer's voice room, not
    /// in the hub-wide live list (`screenshare.audience`).
    pub room_only: bool,
}

/// Whether `pubkey` may see a stream of `channel_id`: anyone who can see the
/// channel for a hub-wide stream, only the room's members (and the sharer)
/// for a room-only one.
pub async fn may_see_stream(
    state: &AppState,
    channel_id: &str,
    meta: &ScreenStreamMeta,
    pubkey: &str,
) -> bool {
    !meta.room_only
        || meta.sharer_pubkey == pubkey
        || state
            .voice_channels
            .read()
            .await
            .get(channel_id)
            .is_some_and(|room| room.contains_key(pubkey))
}

/// All active streams for one (channel, sharer) pair.
///
/// The key is `(channel_id, sharer_pubkey)`. Multiple sharers per channel are
/// allowed — the cap was removed to support the multi-stream overlay feature.
pub struct ActiveShare {
    /// stream_id → metadata
    pub streams: HashMap<String, ScreenStreamMeta>,
}

/// Attenuation parameters for a voice zone.
#[derive(Clone, Debug)]
pub struct AttenuationConfig {
    pub model: String, // "linear" | "inverse_square" | "step" | "exponential"
    pub max_radius: f64,
    pub ref_dist: f64,
    pub rolloff: f64,
}

/// In-memory state for one live voice zone.
///
/// Zones are channel-scoped and ephemeral (cleared on hub restart).
/// A future refinement can persist flagged zones to a DB table.
#[derive(Clone, Debug)]
pub struct VoiceZone {
    pub zone_id: String,
    pub channel_id: String,
    pub name: String,
    /// "2d" | "3d"
    pub coordinate_system: String,
    pub attenuation: AttenuationConfig,
    /// "creator_only" | "any_channel_member"
    pub auth_mode: String,
    pub creator_pubkey: String,
    pub session_id: Option<String>,
    /// pubkey → position (2 or 3 floats)
    pub positions: HashMap<String, Vec<f64>>,
}

/// One element of a whisper target specification.
/// Carries the original descriptor so the hub can re-resolve on voice join/leave.
#[derive(Clone, Debug, serde::Deserialize)]
pub struct WhisperTargetDef {
    #[serde(rename = "type")]
    pub target_type: String, // "user" | "channel" | "role"
    pub id: String,
}

/// A pending voice session-bind for a voice participant.
///
/// Minted at `VoiceJoin` and consumed, single-use, when the client opens a
/// WebRTC session with `voice_rtc_offer` presenting the matching token
/// (voice-transport-v3.md). Expires after `expires_at`.
pub struct PendingVoiceBind {
    pub channel_id: String,
    pub pubkey: String,
    pub expires_at: Instant,
}

pub struct RateLimiters {
    /// Per-user fixed-window rate limiter for message posting (30 messages/60 s).
    pub messages: Mutex<HashMap<String, (u32, Instant)>>,
    /// Slowmode: when each member last posted in each slowed channel, keyed
    /// `(channel_id, public_key)`. In memory: a restart forgives one wait.
    pub slowmode: Mutex<HashMap<(String, String), Instant>>,
    /// Per-user fixed-window rate limiter for link preview fetches (10 requests/60 s).
    /// Each preview may trigger an outbound HTTP fetch, so we throttle per user.
    pub preview: Mutex<HashMap<String, (u32, Instant)>>,
    /// Per-hub-pubkey rate limiter for /federation/badge-offer (20 offers/3600 s).
    /// Keyed by the sender's hub public key hex.
    pub badge_offer: Mutex<HashMap<String, (u32, Instant)>>,
    /// Per-origin-hub rate limiter for federated forum writes
    /// (`/federation/forum/...`, forum.md §9 "Threat-model deltas": "Add a
    /// per-origin-hub rate limiter on federated forum writes"). Keyed by the
    /// calling hub's public key hex. 30 writes/60 s -- mirrors `badge_offer`'s
    /// shape (fixed window, same eviction policy) at a cadence sized for
    /// chat-like content rather than the much rarer badge handshake.
    pub forum_federated_write: Mutex<HashMap<String, (u32, Instant)>>,
    /// Web pushes per recipient identity (push.rs, 30/60 s).
    pub push: Mutex<HashMap<String, (u32, Instant)>>,
    /// Per-caller limiter for `GET /alliances/{id}/people` (60 requests/60 s).
    /// Keyed by the asking member on the hub that proxies, and by the asking hub
    /// on the hub that answers -- the same route, one key space.
    pub alliance_people: Mutex<HashMap<String, (u32, Instant)>>,
    /// Slash-command cooldowns: (app pubkey, command, invoker) -> when the
    /// invoker last ran it. Per user, so one person's use never blocks another.
    pub app_cooldowns: Mutex<HashMap<(String, String, String), Instant>>,
    /// Badge grants and revokes per program (badge_defs.rs, 60/60 s). Counts
    /// calls, not award rows: a re-grant or a revoke adds no row (#473).
    pub program_badge_calls: Mutex<HashMap<String, (u32, Instant)>>,
}

impl RateLimiters {
    /// Record an invocation of an app command, or say how many whole seconds
    /// remain if the invoker is still inside the command's cooldown window.
    /// `cooldown_seconds <= 0` never blocks.
    pub fn check_app_cooldown(
        &self,
        app_pubkey: &str,
        command: &str,
        invoker: &str,
        cooldown_seconds: i64,
    ) -> Option<u64> {
        if cooldown_seconds <= 0 {
            return None;
        }
        let window = std::time::Duration::from_secs(cooldown_seconds as u64);
        let now = Instant::now();
        let mut map = self.app_cooldowns.lock().unwrap_or_else(|e| e.into_inner());
        let key = (
            app_pubkey.to_string(),
            command.to_string(),
            invoker.to_string(),
        );
        if let Some(last) = map.get(&key) {
            let elapsed = now.duration_since(*last);
            if elapsed < window {
                return Some((window - elapsed).as_secs_f64().ceil() as u64);
            }
        }
        // Past 10k entries drop anything older than a day (assumed
        // ceiling on a sane cooldown); store the window per entry to be exact.
        if map.len() > 10_000 {
            map.retain(|_, t| now.duration_since(*t) < std::time::Duration::from_secs(86_400));
        }
        map.insert(key, now);
        None
    }
}

impl Default for RateLimiters {
    fn default() -> Self {
        Self {
            messages: Mutex::new(HashMap::new()),
            slowmode: Mutex::new(HashMap::new()),
            preview: Mutex::new(HashMap::new()),
            badge_offer: Mutex::new(HashMap::new()),
            forum_federated_write: Mutex::new(HashMap::new()),
            push: Mutex::new(HashMap::new()),
            alliance_people: Mutex::new(HashMap::new()),
            app_cooldowns: Mutex::new(HashMap::new()),
            program_badge_calls: Mutex::new(HashMap::new()),
        }
    }
}

/// `(issuer_pubkey, identity_id)` → `(fetched_at, portfolio)`.
pub type CertPortfolioCache =
    HashMap<(String, String), (i64, Vec<crate::routes::certs::Certification>)>;

pub struct AppState {
    pub hub_name: String,
    pub hub_identity: Identity,
    pub db: PgPool,
    /// Outstanding auth challenges, keyed by the challenge hex (NOT the
    /// pubkey) so concurrent auth flows for the same key don't stomp each
    /// other's challenge — e.g. two simultaneous federated DM deliveries to
    /// the same peer hub.
    pub pending_challenges: RwLock<HashMap<String, PendingChallenge>>,
    /// `POST /ws/ticket` tickets: ticket -> (session token, expiry). Taken,
    /// never read twice, by the WebSocket handshake.
    pub ws_tickets: Mutex<HashMap<String, (String, Instant)>>,
    /// `(issuer_pubkey, identity_id)` → `(fetched_at, portfolio)` for certs
    /// this hub pulled from a trusted issuer during admission
    /// (hub-certifications.md §11). Short-lived on purpose: a sibling that
    /// revokes is honoured within one TTL, and within a farm the fetch it
    /// saves is a loopback call anyway.
    pub cert_portfolio_cache: RwLock<CertPortfolioCache>,
    pub chat_tx: broadcast::Sender<(ChatEvent, Arc<str>)>,
    pub federation_client: FederationClient,
    pub peer_tokens: RwLock<HashMap<String, String>>,
    /// Plain HTTP client for outbound requests that don't go through the
    /// federation protocol (e.g. sending push invites to foreign hubs).
    pub http_client: reqwest::Client,
    /// Opens the links to allied hubs. HTTP/1.1 only: a WebSocket upgrade does
    /// not exist in HTTP/2, and no overall timeout, since a link stays open.
    pub link_client: reqwest::Client,
    /// Channels shared with allied hubs, both ways.
    pub allied: crate::allied::Allied,
    // Voice (voice-transport-v3.md): channel_id → {public_key → transport
    // session}. `None` means the pubkey has joined voice over WS but hasn't
    // (yet, or no longer) bound a live transport session.
    pub voice_channels: RwLock<HashMap<String, crate::voice_relay::VoiceRoom>>,
    /// sender_id assignment: channel_id → { pubkey → sender_id }
    pub voice_sender_ids: RwLock<HashMap<String, HashMap<String, u16>>>,
    /// Next available sender_id counter per channel
    pub voice_next_sender_id: RwLock<HashMap<String, u16>>,
    pub voice_udp_port: u16,
    /// The address clients should store for this hub, published on `/info`.
    ///
    /// Starts as the locally-derived public URL and is replaced by whatever
    /// the farm reports in its heartbeat response — that is how a hub learns
    /// it has been given a new name, without a restart. `RwLock` because the
    /// heartbeat task writes it while request handlers read it.
    pub canonical_url: Arc<RwLock<Option<String>>>,
    /// The WebRTC voice relay (voice-transport-v3.md), once started.
    pub voice_rtc: std::sync::OnceLock<crate::voice_rtc::RtcHandle>,
    pub voice_event_tx: broadcast::Sender<(String, WsServerMessage)>,
    // DM relay: broadcast DMs to all WS clients (they filter by conversation membership)
    pub dm_tx: broadcast::Sender<DmEvent>,
    // Online users: public_key → session refcount (updated by WS connect/disconnect).
    // A key is present iff at least one WS session for that pubkey is alive.
    // Refcounted so multi-device / reconnect-overlap is handled correctly: the
    // second connect increments, the first disconnect decrements but does NOT
    // remove the key until the count reaches zero.
    pub online_users: RwLock<HashMap<String, usize>>,
    /// Active screen-share sessions: (channel_id, sharer_pubkey) → ActiveShare.
    /// Multiple concurrent sharers per channel are allowed (multi-stream overlay).
    /// In-memory only — cleared on process restart.
    pub screen_shares: RwLock<HashMap<(String, String), ActiveShare>>,
    /// Device records fetched from a remote master's home hubs, reused for ten
    /// minutes (`routes::device_keys::REMOTE_CACHE_TTL`).
    pub remote_device_keys: RwLock<
        HashMap<
            String,
            (
                std::time::Instant,
                crate::routes::device_keys::DeviceKeysResponse,
            ),
        >,
    >,
    /// Active bot WS sessions: app_pubkey → { session_id → mpsc sender }.
    ///
    /// A bot pubkey can have multiple concurrent WS sessions (e.g. reconnect
    /// overlap, multi-process bot deployments).  Each session is identified by
    /// a unique UUID generated at connect time.  On disconnect only the entry
    /// for that session's UUID is removed — not all entries for the pubkey —
    /// so the surviving session(s) continue to receive push messages.
    ///
    /// Token-expiry sweep removes all sessions for a pubkey at once (a token
    /// revocation is pubkey-wide).
    pub app_sessions: RwLock<HashMap<String, HashMap<String, mpsc::Sender<String>>>>,

    /// Active voice zones: (channel_id, zone_id) → VoiceZone.
    /// Ephemeral — cleared on hub restart.
    pub voice_zones: RwLock<HashMap<(String, String), VoiceZone>>,

    /// channel_id → pubkeys currently with video enabled
    pub video_channels: RwLock<HashMap<String, HashSet<String>>>,

    // ---- Farm integration (Phase 1, dual-issue step 1) ----
    /// Wall time when this hub process started. Used by /metrics.
    pub started_at: std::time::Instant,

    /// URL of the farm process this hub is paired with, if any.
    /// Populated from the `WAVVON_FARM_URL` environment variable on startup.
    /// Surfaced in `GET /info` so clients know where to route auth.
    pub farm_url: Option<String>,
    /// Cached farm Ed25519 public key (hex). Populated from `GET {farm_url}/farm/info`
    /// on startup; refreshed (at most once per 60s) when a token fails verification —
    /// handles farm key rotation without requiring a restart.
    pub cached_farm_pubkey: Arc<RwLock<Option<String>>>,
    /// Unix timestamp of the last farm pubkey re-fetch attempt.
    /// Used to rate-limit re-fetch to at most once per 60s.
    pub last_farm_pubkey_fetch: Arc<RwLock<i64>>,
    /// The farm's answer to "is this session still live?", per token `jti`,
    /// with when it was asked. See `auth::middleware::farm_session_live`.
    pub farm_session_checks: Mutex<HashMap<String, (bool, i64)>>,

    /// Original target descriptors for re-resolution on any VoiceJoin/Leave.
    pub whisper_target_defs: RwLock<HashMap<String, Vec<WhisperTargetDef>>>,
    /// Whisper targets: sender_pubkey → set of target pubkeys. Since every
    /// voice participant (desktop and web alike) is a session keyed by
    /// pubkey (voice-transport-v3.md), this one pubkey-keyed set is enough —
    /// there is no separate SocketAddr-based target set to keep in sync.
    /// The relay (`voice_relay.rs`) routes a whispering sender's
    /// datagrams exclusively to this set with packet_type = 0x01.
    pub whisper_target_pubkeys: RwLock<HashMap<String, HashSet<String>>>,

    /// pubkey → unix timestamp of last voice activity (join or a
    /// `voice_speaking` message). Drives the AFK sweep in `afk_worker`:
    /// a participant whose stamp is older than the hub's `afk_timeout_secs`
    /// gets a `voice_move` push into the configured AFK channel.
    ///
    /// Ephemeral, in-memory only. Stamped on `VoiceJoin` and on every
    /// `VoiceSpeaking` message; removed by `leave_voice`.
    pub voice_last_active: RwLock<HashMap<String, i64>>,

    /// Pubkey -> (muted, deafened) as the member0027s client reported it with
    /// `voice_self_state`. Informational: a muted client sends no audio
    /// anyway. Ephemeral; removed by `leave_voice`.
    pub voice_self_state: RwLock<HashMap<String, (bool, bool)>>,

    /// Pubkeys that have opted out of RECEIVING whispers (whisper.md).
    /// Ephemeral, in-memory only -- resets on hub restart. Consulted at the
    /// top of every whisper-target resolution function (`resolve_whisper_targets`,
    /// `resolve_role_addrs`, `resolve_whisper_target_pubkeys` in
    /// `routes/ws/voice.rs`) so an opted-out pubkey is filtered out of every
    /// target set. Opting out only affects receiving -- an opted-out user can
    /// still start a whisper of their own.
    /// The device record each voice participant joined with, by roster pubkey
    /// (a pubkey is in at most one room). Verified at join; removed in
    /// `leave_voice`.
    pub voice_device_records: RwLock<HashMap<String, wavvon_identity::DeviceKeyRecord>>,
    /// The control chain a joiner presented beside its record, for peers that
    /// cannot fetch it (an alliance visitor's identity lives on another hub).
    pub voice_device_chains: RwLock<HashMap<String, Vec<wavvon_identity::ControlRecord>>>,
    pub whisper_optouts: RwLock<HashSet<String>>,

    /// Pubkeys that currently own a live voice relay slot.
    ///
    /// Inserted on `VoiceJoin`; removed on `leave_voice` (called on WS
    /// disconnect and on explicit `VoiceLeave`).  The relay checks
    /// this set before forwarding a datagram so that a session whose WS
    /// connection closed cannot keep relaying traffic.
    ///
    /// O(1) read under a shared lock — intentionally kept as a plain
    /// `RwLock<HashSet>` to avoid adding a new crate dependency.
    pub voice_relay_active: RwLock<HashSet<String>>,

    /// Per-sender outbound packet loss, seen from the relay: pubkey ->
    /// counter-span tracker (voice_loss.rs). Reported back to that sender on
    /// its own `pong`, which is the only client that may see it -- outbound
    /// loss is a property of one participant's uplink and telling the channel
    /// about it would be gossip, not diagnostics.
    ///
    /// Reset on voice join, so a figure never describes a previous session.
    pub voice_outbound_loss: RwLock<HashMap<String, crate::voice_loss::SenderLoss>>,

    /// Voice-only presence grants (events.md §7.4): pubkey → set of
    /// channel_ids the pubkey may join voice on despite lacking effective
    /// `MESSAGES_READ` there.
    ///
    /// Ephemeral, in-memory only — never persisted, never survives a
    /// restart. Created just before the hub pushes a `voice_move` whose
    /// target lacks read access on the destination; consumed (checked, not
    /// removed) by the voice-join read gate; removed by `leave_voice` on
    /// leave/disconnect. Exactly one enforcement point (the voice-join gate)
    /// consults this map — message history, WS subscribe, channel list, and
    /// event read-gating all stay strict per the decisions.md entry.
    pub staging_voice_grants: RwLock<HashMap<String, HashSet<String>>>,

    /// Pubkeys present in voice who may **not** transmit there: below the
    /// channel's `min_talk_power` and holding no talk grant
    /// (permissions.md, "Talk power is not this").
    ///
    /// The answer is computed once, on join, because the only place it can be
    /// enforced is `relay_datagram` — the hot path, where a query per
    /// datagram is not an option. Storing the refusal rather than the
    /// permission keeps the common case (nobody is blocked) an empty set and
    /// one `HashSet` read beside the one already there.
    ///
    /// A talk grant is the removal of a pubkey from this set and nothing
    /// else, which is what makes it last exactly one voice session: the
    /// shared teardown in `connection.rs` clears the entry on leave and on
    /// disconnect, the same block the voice-only presence grant evaporates
    /// in. Nothing about it is persisted, so no grant outlives a restart.
    pub voice_talk_blocked: RwLock<HashSet<String>>,

    /// Channel id -> who is pinned to that voice room's stage, in pin order.
    ///
    /// A pin is the room's, not a viewer's: a moderator puts someone on the
    /// stage for everyone, as a host would at an event. It lasts one voice
    /// session the way a talk grant does: the shared teardown in
    /// `connection.rs` unpins whoever leaves and drops the room's entry when
    /// it empties. In memory only, so a restart clears every stage.
    pub voice_pins: RwLock<HashMap<String, Vec<String>>>,

    /// Pending voice session-binds waiting for the client's `voice_rtc_offer`
    /// (voice-transport-v3.md).
    ///
    /// Key is the hex register token (64 chars, 32 random bytes).
    /// Entries are inserted at `VoiceJoin` and consumed, single-use, on the
    /// first `voice_rtc_offer` presenting a matching token.  Expired
    /// entries are purged opportunistically on each new mint and on each
    /// session-accept attempt.
    pub voice_pending_binds: RwLock<HashMap<String, PendingVoiceBind>>,

    /// Per-*session* WS senders for targeted delivery: voice key
    /// distribution (V4) and mini-app messages addressed to a user.
    /// Keyed `pubkey -> session_id -> sender`, registered on WS connect and
    /// deregistered on that session's own disconnect.
    ///
    /// Nested, and not one sender per pubkey, for the reason `app_sessions`
    /// is nested: one pubkey has several sockets more often than not — a
    /// second tab, a paired device, or the overlap while a reconnect stands
    /// up its socket before the old one finishes tearing down. A flat map
    /// took the newest socket and then let the *older* socket's cleanup
    /// remove it, so the survivor was registered nowhere and every targeted
    /// message to that user was dropped with nothing reporting it. For voice
    /// that means no sender key arrives, so every datagram is discarded at
    /// the key lookup and the call is silent — see `send_to_user`.
    pub ws_key_senders: RwLock<HashMap<String, HashMap<String, SocketSender>>>,

    /// Grouped rate limiters (auth per-IP, messages per-user).
    pub rate_limiters: RateLimiters,

    pub sends: crate::idempotent::Sends,

    /// In-memory link preview cache: url → (result, inserted_at).
    /// Entries expire after 30 minutes.
    pub preview_cache: crate::routes::preview::PreviewCache,

    /// Full-text search backend. Either TantivySearch or NullSearch.
    pub search: Arc<dyn crate::search::MessageSearch>,

    /// Guards against concurrent admin reindex runs. Set to `true` while a
    /// reindex is in progress; callers that see `true` receive 202 with
    /// `{"status":"already_running"}` and do not start a second job.
    pub reindex_running: std::sync::Arc<std::sync::atomic::AtomicBool>,

    /// The operator-configured owner public key, if any (`WAVVON_OWNER_PUBKEY`).
    ///
    /// When set, startup seeding already inserted a `builtin-owner` row before
    /// the server accepted connections.  `auth::handlers::verify` checks this to
    /// decide whether the first-registrant auto-grant should run: if it is
    /// `Some`, the auto-grant is skipped entirely.
    pub owner_pubkey: Option<String>,

    /// Mirror of `Settings::apps_allow_camera`.
    /// When true, a mini-app that declares `requires_camera` receives camera
    /// access in the client webview/iframe sandbox.
    pub apps_allow_camera: bool,

    /// Mirror of `Settings::allow_private_webhooks`; see `webhook_url`.
    pub allow_private_webhooks: bool,
    /// Accept a sign-in answer that does not name this hub (the v1 scheme).
    /// Always false in a running hub: that answer is what a hostile hub can
    /// relay. True only in the in-process test harness, whose helpers sign v1.
    pub accept_unbound_auth: bool,
    /// Mirror of `Settings::metrics`: whether `GET /metrics` answers.
    pub metrics_enabled: bool,

    /// Mirror of `Settings::lan_mode` (`WAVVON_LAN_MODE`). See `crate::lan`
    /// for the private-address guard and self-signed cert helpers this gates.
    pub lan_mode: bool,
    /// Trust tier in effect when `lan_mode` is on: `Some("self")` for
    /// self-signed + fingerprint pinning, `Some("none")` for gated
    /// plaintext. `None` when `lan_mode` is off.
    pub lan_tls_mode: Option<String>,
    /// SHA-256 fingerprint (hex) of the LAN self-signed cert, present only
    /// when `lan_mode` is on and `lan_tls_mode == Some("self")`. Surfaced on
    /// `/info` and in the mDNS `fp` TXT record so clients can pin it TOFU-style.
    pub lan_fingerprint: Option<String>,
}

impl AppState {
    /// The hub's own public address, without a trailing slash: its public URL,
    /// else the `hub_url` setting. Empty when it knows neither, so callers
    /// emit a relative path or an empty field rather than a made-up host.
    pub async fn public_url(&self) -> String {
        let canonical = self.canonical_url.read().await.clone();
        if let Some(url) = canonical.filter(|u| !u.is_empty()) {
            return url.trim_end_matches('/').to_string();
        }
        sqlx::query_scalar::<_, String>("SELECT value FROM hub_settings WHERE key = 'hub_url'")
            .fetch_optional(&self.db)
            .await
            .ok()
            .flatten()
            .map(|u| u.trim_end_matches('/').to_string())
            .unwrap_or_default()
    }

    /// Close every WebSocket a pubkey has open, voice included.
    ///
    /// A socket is authenticated once, at the handshake, so deleting the
    /// `sessions` rows logs nobody out of a tab that is already connected:
    /// a banned member kept receiving every channel they could read and
    /// stayed in voice. Dropping a pubkey's key senders ends each of its
    /// connection loops, whose disconnect cleanup leaves voice as usual.
    pub async fn close_sessions_of(&self, pubkey: &str) {
        self.ws_key_senders.write().await.remove(pubkey);
    }

    /// Who holds `role_id`: everyone for @everyone. Read before a write that
    /// removes the role, so the holders can still be found afterwards.
    pub async fn role_holders(&self, role_id: &str) -> Option<Vec<String>> {
        if role_id == "builtin-everyone" {
            return None;
        }
        Some(
            sqlx::query_scalar("SELECT user_public_key FROM user_roles WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&self.db)
                .await
                .unwrap_or_default(),
        )
    }

    /// Tell the sockets of the members a permission change reaches to check
    /// their access again (see `WsServerMessage::AccessChanged`). A socket
    /// computes its channels and voice rights once, at connect: a member who
    /// lost a channel otherwise kept receiving it until they reconnected.
    /// `None` (an @everyone change) reaches every socket. Nothing is closed:
    /// a permission tweak must not drop the whole hub out of its calls.
    pub async fn recheck_access_of(&self, holders: Option<Vec<String>>) {
        let senders = self.ws_key_senders.read().await;
        let mut send = |sessions: &HashMap<String, SocketSender>| {
            for tx in sessions.values() {
                let _ = tx.try_send(WsServerMessage::AccessChanged);
            }
        };
        match holders {
            Some(pks) => {
                for pk in pks {
                    if let Some(sessions) = senders.get(&pk) {
                        send(sessions);
                    }
                }
            }
            None => senders.values().for_each(&mut send),
        }
    }

    /// Tell this hub's farm, if it has one, that a device was revoked. A
    /// farm-hosted hub's clients sign in at the farm, which never sees the
    /// revocation lists a hub learns from home hubs; without this the revoked
    /// device keeps signing in there. Best effort: the farm verifies the
    /// signature itself, and the next revocation sync forwards it again.
    pub fn forward_revocation_to_farm(
        &self,
        entry: &wavvon_identity::RevocationEntry,
        control: &[wavvon_identity::ControlRecord],
    ) {
        let Some(farm_url) = self.farm_url.clone() else {
            return;
        };
        let client = self.http_client.clone();
        let body = serde_json::json!({ "entry": entry, "control": control });
        tokio::spawn(async move {
            if let Err(e) = client
                .post(format!(
                    "{}/farm/revocations",
                    farm_url.trim_end_matches('/')
                ))
                .json(&body)
                .timeout(std::time::Duration::from_secs(10))
                .send()
                .await
            {
                tracing::warn!("Could not forward a device revocation to the farm: {e}");
            }
        });
    }

    /// Close the sockets of the identity a revoked device belongs to. Tokens
    /// are refused from here on, but an open socket was authenticated once,
    /// at its handshake. Sockets are keyed by identity, not device, so the
    /// owner's other devices drop too and reconnect on their own.
    pub async fn close_sessions_of_revoked(&self, master: &str, subkey: &str) {
        match sqlx::query_scalar::<_, String>(
            "SELECT public_key FROM users WHERE identity_id = $1 OR public_key = $2",
        )
        .bind(master)
        .bind(subkey)
        .fetch_all(&self.db)
        .await
        {
            Ok(owners) => {
                for pk in owners {
                    self.close_sessions_of(&pk).await;
                }
            }
            Err(e) => tracing::warn!("closing sockets of a revoked device failed: {e}"),
        }
    }

    /// Deliver a targeted WS message to **every** session a pubkey has open,
    /// and report how many took it.
    ///
    /// All of them rather than a chosen one: the hub cannot tell which of a
    /// user's sockets is the one in voice, and the messages routed this way
    /// are ignored by a client that has no session for them (the web client
    /// no-ops when `voiceSessionRef` is null). Sending to one guessed socket
    /// is how a user with two tabs open hears nothing.
    pub async fn send_to_user(&self, pubkey: &str, msg: WsServerMessage) -> usize {
        let senders = self.ws_key_senders.read().await;
        let Some(sessions) = senders.get(pubkey) else {
            return 0;
        };
        sessions
            .values()
            .filter(|tx| tx.try_send(msg.clone()).is_ok())
            .count()
    }
}

/// A socket's queue of targeted messages. Bounded: a socket that stops
/// reading must not grow hub memory without limit. A full queue drops the
/// message; a client that far behind has lost the stream anyway.
pub type SocketSender = tokio::sync::mpsc::Sender<WsServerMessage>;

/// Targeted messages one socket may have waiting.
pub const SOCKET_QUEUE: usize = 1024;

/// Open sockets one identity may hold: tabs, devices and reconnect overlap
/// fit well inside it; a script opening sockets in a loop does not.
pub const MAX_SOCKETS_PER_IDENTITY: usize = 16;

pub struct PendingChallenge {
    /// The pubkey the challenge was issued to; verify must present the same.
    pub public_key: String,
    pub challenge_bytes: Vec<u8>,
    pub expires_at: Instant,
}

/// See [`AppState::link_client`].
pub fn link_client() -> reqwest::Client {
    reqwest::Client::builder()
        .http1_only()
        .connect_timeout(std::time::Duration::from_secs(10))
        .build()
        .unwrap_or_default()
}
