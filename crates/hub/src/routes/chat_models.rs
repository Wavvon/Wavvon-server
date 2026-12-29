use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
pub struct CreateChannelRequest {
    pub name: String,
    #[serde(default)]
    pub parent_id: Option<String>,
    #[serde(default)]
    pub is_category: bool,
    #[serde(default)]
    pub description: Option<String>,
    /// "text" (default), "forum", "banner", or "spawner". Ignored for categories.
    #[serde(default)]
    pub channel_type: Option<String>,
    #[serde(default)]
    pub banner_url: Option<String>,
    #[serde(default)]
    pub banner_file_id: Option<String>,
    /// Only valid for `channel_type = "spawner"`. Name template for rooms it
    /// spawns; `{user}` is substituted with the joiner's display name.
    /// Defaults to `"{user}'s room"` when absent (see temp-voice-channels.md §2).
    #[serde(default)]
    pub spawner_name_template: Option<String>,
    /// NSFW flag for this channel specifically (as opposed to the hub-wide
    /// `nsfw` flag surfaced on `/info`). Defaults to false.
    #[serde(default)]
    pub nsfw: bool,
    /// Shown on arrival (channel-browse.md). On a channel, absent or null
    /// inherits its category's; a category takes true when absent.
    #[serde(default)]
    pub default_shown: Option<bool>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct ChannelResponse {
    pub id: String,
    pub name: String,
    pub created_by: String,
    pub parent_id: Option<String>,
    pub is_category: bool,
    pub display_order: i64,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: Option<String>,
    pub custom_icon_svg: Option<String>,
    pub created_at: i64,
    /// "text", "forum", "banner", or "spawner". Always "text" for categories.
    pub channel_type: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_file_id: Option<String>,
    /// TRUE for a join-to-create personal room spawned from a spawner
    /// channel (temp-voice-channels.md).
    #[serde(default)]
    pub is_temporary: bool,
    /// Set only on temp channels: the joiner who owns (and may rename) it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_pubkey: Option<String>,
    /// Set only on spawner channels: the name template used for rooms it spawns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spawner_name_template: Option<String>,
    /// Set only on auto-spawned squad rooms (events.md §7.5): the event this
    /// room was created for. Lets clients identify "this event's rooms" and
    /// group them in the sidebar/staging panel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event_id: Option<String>,
    /// Forum-only (forum.md §10.1): when true, `POST`/`PATCH` on a post in
    /// this channel must carry at least one `tag_id`. Always `false` on
    /// non-forum channels.
    #[serde(default)]
    pub forum_require_tag: bool,
    /// NSFW flag for this channel specifically (as opposed to the hub-wide
    /// `nsfw` flag surfaced on `/info`).
    #[serde(default)]
    pub nsfw: bool,
    /// Slowmode: seconds a member must wait between messages here, 0 = off.
    /// Advertised as `channels.slowmode`.
    #[serde(default)]
    pub slowmode_secs: i32,
    /// The caller's own `voice.move_members` here, resolved channel-scoped
    /// (events.md §7.1). A move-destination picker that offers every channel
    /// pushes the refusal to the moment the move is issued — or, for a queued
    /// assignment, to whenever it fires. Advertised as the
    /// `channels.move.targets` capability; an older hub omits the field, so a
    /// client must not read its absence as "no destinations".
    #[serde(default)]
    pub can_move_members: bool,
    /// Shown on arrival as set on this row (channel-browse.md): null on a
    /// channel that inherits its category's. Advertised as `channels.browse`.
    #[serde(default)]
    pub default_shown: Option<bool>,
    /// Whether the caller shows this channel in the sidebar: their own choice,
    /// else the resolved default. Every readable channel is still listed;
    /// hiding is the client's rendering.
    #[serde(default = "shown_by_default")]
    pub shown: bool,
}

fn shown_by_default() -> bool {
    true
}

#[derive(Serialize, Deserialize, Default)]
pub struct UpdateChannelRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// Tri-state: absent = keep, `null` or an empty string = clear.
    #[serde(default, deserialize_with = "deserialize_some")]
    pub description: Option<Option<String>>,
    /// Tri-state: absent = don't touch, `Some(Some(id))` = set parent,
    /// `Some(None)` = move to top level.
    #[serde(default, deserialize_with = "deserialize_some")]
    pub parent_id: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub icon: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub color: Option<Option<String>>,
    #[serde(default, deserialize_with = "deserialize_some")]
    pub custom_icon_svg: Option<Option<String>>,
    /// Minimum role talk_power needed to transmit audio in this channel.
    /// 0 = no restriction. When set, requires ADMIN permission.
    #[serde(default)]
    pub min_talk_power: Option<i64>,
    /// Tri-state retention policy: absent = no change, `Some(Some(n))` = keep
    /// messages/posts for n days, `Some(None)` = clear (retain forever).
    /// Requires ADMIN permission.
    #[serde(default, deserialize_with = "deserialize_some")]
    pub retention_days: Option<Option<i64>>,
    #[serde(default)]
    pub banner_url: Option<String>,
    #[serde(default)]
    pub banner_file_id: Option<String>,
    /// Forum-only "require at least one tag" toggle (forum.md §10.1). No
    /// null-clear state needed -- the column is a plain `NOT NULL BOOLEAN`,
    /// so absent = unchanged, `Some(bool)` = set.
    #[serde(default)]
    pub forum_require_tag: Option<bool>,
    /// Per-channel NSFW toggle. No null-clear state needed -- the column is
    /// a plain `NOT NULL BOOLEAN`, so absent = unchanged, `Some(bool)` = set.
    #[serde(default)]
    pub nsfw: Option<bool>,
    /// Seconds between one member's messages here, 0 to turn it off.
    pub slowmode_secs: Option<i32>,
    /// Switch a channel between `text` and `voice`; both keep their chat.
    #[serde(default)]
    pub channel_type: Option<String>,
    /// Shown on arrival. Tri-state on a channel: absent = unchanged,
    /// `Some(None)` = inherit the category's. A category takes only a bool.
    #[serde(default, deserialize_with = "deserialize_some")]
    pub default_shown: Option<Option<bool>>,
}

/// Lets us distinguish "field missing" from "field explicitly null" in JSON.
fn deserialize_some<'de, T, D>(deserializer: D) -> Result<Option<Option<T>>, D::Error>
where
    T: serde::Deserialize<'de>,
    D: serde::Deserializer<'de>,
{
    serde::Deserialize::deserialize(deserializer).map(Some)
}

/// One inline attachment of a DM. Channel messages, posts and replies carry
/// uploaded files instead (`crate::attachments`); a DM keeps this shape until
/// its files move to disk too.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Attachment {
    pub name: String,
    pub mime: String,
    /// Base64-encoded file bytes (no data: URI prefix).
    pub data_b64: String,
}

// The per-message attachment cap moved to hub_settings and lives in
// routes::hub as DEFAULT_MAX_ATTACHMENT_BYTES (plus its floor and ceiling).
// It was a compile-time constant here, which is why an operator had no way to
// change it.

#[derive(Serialize, Deserialize)]
pub struct SendMessageRequest {
    /// The id the client made for this one, a UUID the hub adopts: the same
    /// request sent again answers with what is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub id: Option<String>,
    pub content: String,
    /// Ids from `POST /channels/{id}/upload`, shown in this order.
    #[serde(default)]
    pub attachment_ids: Vec<String>,
    /// The retired inline form. Present only so a client still sending it is
    /// refused with a sentence instead of losing its files silently.
    #[serde(default, skip_serializing)]
    pub attachments: Vec<serde_json::Value>,
    /// Optional parent message id to thread under.
    #[serde(default)]
    pub reply_to: Option<String>,
    /// Game-modal launch card (apps.md §2). Bot authors
    /// only -- `routes/messages.rs` rejects it for any other sender.
    #[serde(default)]
    pub game: Option<crate::routes::app_models::GameLaunchCard>,
    /// Another name and avatar to show on this message; needs
    /// `messages.masquerade`.
    #[serde(default)]
    pub masquerade: Option<Masquerade>,
    /// A sticker this hub holds (`POST /channels/{id}/stickers` makes it hold
    /// one). The message may carry text as well.
    #[serde(default)]
    pub sticker_id: Option<String>,
}

/// The name and avatar a bridge or webhook shows on one message instead of
/// its own. `sender` stays the real author, and clients show both.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Masquerade {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
}

impl Masquerade {
    /// A name of 1 to 32 characters and, if any, an http(s) avatar URL of at
    /// most 512 characters; anything else is refused rather than trimmed.
    pub fn validated(self) -> Result<Self, (axum::http::StatusCode, String)> {
        let bad = |m: &str| Err((axum::http::StatusCode::BAD_REQUEST, m.to_string()));
        let name = self.name.trim().to_string();
        if name.is_empty() || name.chars().count() > 32 {
            return bad("masquerade.name must be 1 to 32 characters");
        }
        if let Some(url) = &self.avatar_url {
            let http = url.starts_with("https://") || url.starts_with("http://");
            if !http || url.len() > 512 {
                return bad(
                    "masquerade.avatar_url must be an http(s) URL of at most 512 characters",
                );
            }
        }
        Ok(Self {
            name,
            avatar_url: self.avatar_url,
        })
    }

    /// Replaces the avatar URL with the hub's own copy (`/uploads/...`), so a
    /// reader's client never contacts the third-party host. An avatar the hub
    /// cannot fetch is dropped, and the name stays.
    pub async fn with_hosted_avatar(mut self) -> Self {
        if let Some(url) = self.avatar_url.take() {
            self.avatar_url = crate::routes::preview::store_remote_image(&url).await;
        }
        self
    }
}

/// Minimal preview of a parent message. We embed it in replies so the
/// client can render "replying to X" without a second fetch. If the
/// parent is gone, this is None and the reply renders alone.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReplyContext {
    pub message_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    pub content_preview: String,
}

/// Aggregated reaction count for one emoji on one message. `me` flags
/// whether the requesting user is one of the reactors so the client can
/// render the toggle state.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct ReactionSummary {
    pub emoji: String,
    pub count: i64,
    pub me: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct MessageResponse {
    pub id: String,
    pub channel_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    pub content: String,
    pub created_at: i64,
    #[serde(default)]
    pub edited_at: Option<i64>,
    #[serde(default)]
    pub attachments: Vec<crate::attachments::AttachmentRef>,
    #[serde(default)]
    pub reactions: Vec<ReactionSummary>,
    #[serde(default)]
    pub reply_to: Option<ReplyContext>,
    /// When set, only the named user should see this message.
    /// NULL / None = normal broadcast. Used for ephemeral bot replies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visible_to_pubkey: Option<String>,
    /// Number of direct replies to this message (denormalized counter).
    /// 0 for replies themselves; only root messages accumulate a non-zero count.
    #[serde(default)]
    pub reply_count: i64,
    /// Bot-authored rich embeds (apps.md), persisted on `messages.embeds`.
    /// None for any message that never had embeds (which is most of them) --
    /// DM and federation reads use their own response types and never
    /// populate this.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub embeds: Option<Vec<crate::routes::app_models::Embed>>,
    /// Game-modal launch card (apps.md §2, §6 Phase 1 item
    /// 3), persisted on `messages.game`. None for any message that never
    /// had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub game: Option<crate::routes::app_models::GameLaunchCard>,
    /// App-authored buttons and selects (apps.md), persisted on
    /// `messages.components`; a click comes back as `component_interaction`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub components: Option<Vec<crate::routes::app_models::ComponentRow>>,
    /// Shown instead of the sender's own name and avatar; persisted on
    /// `messages.masquerade`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub masquerade: Option<Masquerade>,
    /// The sticker sent with this message, persisted as `messages.sticker_id`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sticker: Option<crate::routes::stickers::StickerRef>,
    /// The poll this message is the card of. Two polls can share a question
    /// and a second, so the card has to name its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub poll_id: Option<String>,
}

#[derive(Deserialize)]
pub struct ReactionRequest {
    pub emoji: String,
}

#[derive(Serialize, Deserialize)]
pub struct EditMessageRequest {
    pub content: String,
    /// Result embed on a game-modal launch card (apps.md §7
    /// step 5: "PATCHes the message with a result embed"). Bot authors
    /// only -- `routes/messages.rs::edit_message` rejects it for any other
    /// sender, same rule as `SendMessageRequest.game`. Absent = leave
    /// embeds untouched.
    #[serde(default)]
    pub embeds: Option<Vec<crate::routes::app_models::Embed>>,
}

#[derive(Clone, Debug)]
pub enum ChatEvent {
    New {
        channel_id: String,
        message: MessageResponse,
    },
    Edited {
        channel_id: String,
        message: MessageResponse,
    },
    Deleted {
        channel_id: String,
        message_id: String,
    },
    /// Reactions changed on a message. We send the full per-message
    /// summary list rather than diffs so the client can replace the
    /// counts atomically without bookkeeping. `me` is intentionally
    /// false here -- it's per-viewer, the client recomputes it.
    ReactionsUpdated {
        channel_id: String,
        message_id: String,
        reactions: Vec<ReactionSummary>,
    },
    /// Ephemeral typing indicator. We piggyback on the chat broadcast
    /// channel since the WS dispatcher already has subscription filtering;
    /// the dispatcher skips echoing this back to the sender.
    Typing {
        channel_id: String,
        public_key: String,
        display_name: Option<String>,
        typing: bool,
    },
    ScreenShareStarted {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
        kind: String,
        mime: String,
        has_audio: bool,
    },
    ScreenShareStopped {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
    },
    /// A forum post/reply event (post_created, post_updated, post_deleted,
    /// reply_created, reply_updated, reply_deleted). The payload is the
    /// fully-serialised JSON value carried in the WS envelope.
    Forum { channel_id: String },
    /// Voice zone lifecycle and position-update events (voice_zone_created,
    /// voice_zone_destroyed, voice_position_updated). Routing is by channel_id.
    VoiceZone { channel_id: String },
    /// Video enable/disable broadcasts and targeted offer/answer/ICE signals.
    /// Broadcasts go to all voice-channel subscribers; offer/answer/ice are
    /// targeted and filtered in the WS dispatch loop by to_pubkey.
    Video { channel_id: String },
    /// Native poll vote-tally broadcast after every upsert.
    Poll { channel_id: String },
    /// Message pinned in a channel.
    MessagePinned { channel_id: String },
    /// Message unpinned from a channel.
    MessageUnpinned { channel_id: String },
    /// Whisper start/stop notification — delivered only to the resolved recipient set.
    /// `channel_id` is the whisperer's current voice channel (used only to satisfy the
    /// channel_id() contract; filtering is done via `to_pubkeys` in the WS dispatch loop).
    WhisperSignal {
        channel_id: String,
        to_pubkeys: Vec<String>,
    },
    /// A voice-move push (events.md §7.1) targeted at exactly one recipient.
    /// Unlike `WhisperSignal`, `channel_id()` truly returns "" for this
    /// variant (see the dedicated hub-wide-bypass-plus-pubkey-filter branch
    /// in the WS dispatch loop) so delivery never depends on the target
    /// still being subscribed to any particular channel.
    VoiceMove { to_pubkey: String },
    /// Bot mini-app announce/dismiss event. Routed to channel subscribers.
    AppModal { channel_id: String },
    /// Soundboard clip-played attribution event (soundboard.md §1). Routed
    /// to channel subscribers -- the same audience as the voice roster the
    /// chip renders into.
    Soundboard { channel_id: String },
    /// Hub-wide notification that the channel list changed (created/updated/deleted/reordered).
    /// Returns "" from channel_id() so the subscription filter never matches; the WS
    /// dispatch loop handles it as a special broadcast-to-all case.
    ChannelsUpdated,
    /// Something in an ally's channel, already in the form clients receive.
    /// `actor` is who caused it, where they must not hear it back.
    Allied {
        channel_id: String,
        actor: Option<String>,
        kind: AlliedKind,
    },
    /// Who can read a shared channel changed, or how they look.
    ChannelMembers { channel_id: String },
    /// Hub-wide notification that hub branding/settings changed (PATCH /hub).
    /// Payload-free — clients just refetch /info. Same broadcast-to-all handling
    /// as `ChannelsUpdated`.
    HubUpdated,
    /// Hub-wide notification that roles changed: the hub's list, or who holds
    /// one. Payload-free; clients read their roles and the list again.
    RolesUpdated,
    /// A user's first WS session connected; delivered hub-wide.
    MemberOnline { public_key: String },
    /// A user's last WS session disconnected; delivered hub-wide.
    MemberOffline { public_key: String },
    /// A user changed their profile (display name / avatar); delivered
    /// hub-wide so other clients refresh the member list and message authors
    /// without a reconnect.
    MemberUpdated { public_key: String },
    /// A user changed their presence status (away/DND/custom text);
    /// delivered hub-wide like MemberOnline/MemberOffline. Never emitted for
    /// a transition into "invisible" — that broadcasts as MemberOffline
    /// instead (see `handle_set_status`).
    MemberStatus { public_key: String },
    /// An outgoing webhook auto-disabled itself after too many consecutive
    /// delivery failures. Hub-wide (admin UI filters/display client-side —
    /// there is no admin-only WS channel today).
    WebhookDisabled {
        webhook_id: String,
        reason: String,
        last_error: Option<String>,
    },
}

impl ChatEvent {
    pub fn channel_id(&self) -> &str {
        match self {
            ChatEvent::New { channel_id, .. }
            | ChatEvent::Edited { channel_id, .. }
            | ChatEvent::Deleted { channel_id, .. }
            | ChatEvent::ReactionsUpdated { channel_id, .. }
            | ChatEvent::Typing { channel_id, .. }
            | ChatEvent::ScreenShareStarted { channel_id, .. }
            | ChatEvent::ScreenShareStopped { channel_id, .. }
            | ChatEvent::Forum { channel_id }
            | ChatEvent::VoiceZone { channel_id }
            | ChatEvent::Video { channel_id }
            | ChatEvent::Poll { channel_id }
            | ChatEvent::MessagePinned { channel_id }
            | ChatEvent::MessageUnpinned { channel_id }
            | ChatEvent::WhisperSignal { channel_id, .. }
            | ChatEvent::AppModal { channel_id }
            | ChatEvent::Allied { channel_id, .. }
            | ChatEvent::ChannelMembers { channel_id }
            | ChatEvent::Soundboard { channel_id } => channel_id,
            // ChannelsUpdated, HubUpdated, MemberOnline, MemberOffline,
            // WebhookDisabled are hub-wide; "" is never in any subscription
            // set — handled as special broadcast-to-all cases.
            ChatEvent::ChannelsUpdated
            | ChatEvent::HubUpdated
            | ChatEvent::RolesUpdated
            | ChatEvent::MemberOnline { .. }
            | ChatEvent::MemberOffline { .. }
            | ChatEvent::MemberUpdated { .. }
            | ChatEvent::MemberStatus { .. }
            | ChatEvent::WebhookDisabled { .. }
            | ChatEvent::VoiceMove { .. } => "",
        }
    }
}

#[derive(Deserialize)]
pub struct PaginationParams {
    /// The hub's list dialect: the id of the last message of the previous
    /// page.
    pub cursor: Option<String>,
    pub limit: Option<i64>,
    /// Optional full-text search within the channel; returns one page of
    /// hits and ignores `cursor`.
    pub q: Option<String>,
    /// Optional thread root message id. When present, return only replies
    /// (messages where reply_to = thread_root) ordered by created_at ASC.
    pub thread_root: Option<String>,
}

#[derive(Deserialize)]
pub struct WsParams {
    /// The session token itself. Still accepted, for clients that predate
    /// `ticket`; a URL is what reverse proxies log.
    pub token: Option<String>,
    /// A single-use, short-lived ticket from `POST /ws/ticket`, so the
    /// session token never appears in a URL.
    pub ticket: Option<String>,
}

#[derive(Deserialize)]
#[serde(tag = "type")]
pub enum WsClientMessage {
    #[serde(rename = "subscribe")]
    Subscribe { channel_id: String },
    #[serde(rename = "unsubscribe")]
    Unsubscribe { channel_id: String },
    #[serde(rename = "voice_join")]
    VoiceJoin {
        channel_id: String,
        /// The joining device's DM/voice key record (multi-device-dms-plan.md
        /// section 3). The hub checks its chain and that it belongs to this
        /// session, then hands it to the room's peers with the roster, so no
        /// peer needs a device-list lookup. Without one the join is keyless:
        /// peers wrap nothing for it.
        #[serde(default)]
        device_record: Option<wavvon_identity::DeviceKeyRecord>,
        /// The control chain the record verifies under, for a joiner this hub
        /// holds no chain for (an alliance visitor). Relayed to peers.
        #[serde(default)]
        device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
    },
    #[serde(rename = "voice_watch")]
    VoiceWatch { channel_id: String },
    #[serde(rename = "voice_unwatch")]
    VoiceUnwatch,
    /// Round-trip probe. `nonce` is opaque to the hub and echoed verbatim in
    /// the `pong`, so the client measures RTT against its own clock and the
    /// hub keeps no state. Clients pick their send timestamp as the nonce.
    #[serde(rename = "ping")]
    Ping { nonce: i64 },
    #[serde(rename = "voice_leave")]
    VoiceLeave { channel_id: String },
    /// The WebRTC transport for a voice session (voice-transport-v3.md):
    /// the client's SDP offer, bound by the single-use `voice_token` from
    /// `voice_joined`. Answered with `voice_rtc_answer`.
    #[serde(rename = "voice_rtc_offer")]
    VoiceRtcOffer { token: String, sdp: String },
    /// A sharer's SDP offer carrying one of its streams to the hub
    /// (screen-share-sfu.md): send-only, one VP8 video line and, on a stream
    /// that declared audio, one Opus audio line. Answered with
    /// `stream_publish_answer`, or `stream_rtc_error`.
    #[serde(rename = "stream_publish_offer")]
    StreamPublishOffer { stream_id: String, sdp: String },
    /// A viewer's receive-only SDP offer for a stream. Answered with
    /// `stream_view_answer`, or `stream_rtc_error`.
    #[serde(rename = "stream_view_offer")]
    StreamViewOffer { stream_id: String, sdp: String },
    /// Closes this session's viewer connection for a stream.
    #[serde(rename = "stream_view_close")]
    StreamViewClose { stream_id: String },
    #[serde(rename = "voice_speaking")]
    VoiceSpeaking { channel_id: String, speaking: bool },
    /// The sender0027s own mute and deafen state, for the room to show.
    #[serde(rename = "voice_self_state")]
    VoiceSelfState {
        channel_id: String,
        muted: bool,
        deafened: bool,
    },
    #[serde(rename = "typing")]
    Typing { channel_id: String, typing: bool },
    /// Set the sender's presence status. `status` is "online", "away",
    /// "dnd", or "invisible" ("online" clears); `custom` is an optional
    /// short status text. "invisible" keeps the connection fully live
    /// (DMs/messages/voice unaffected) but is reported as offline to other
    /// members everywhere presence is surfaced (roster, broadcasts).
    #[serde(rename = "set_status")]
    SetStatus {
        status: String,
        #[serde(default)]
        custom: Option<String>,
    },
    #[serde(rename = "dm_typing")]
    DmTyping {
        conversation_id: String,
        typing: bool,
    },
    #[serde(rename = "screen_share_start")]
    ScreenShareStart {
        channel_id: String,
        stream_id: String,
        kind: String,
        mime: String,
        has_audio: bool,
        /// What the sharer intends to send, checked against the hub's
        /// `stream_limits` (#278). Optional: older clients declare nothing.
        #[serde(default)]
        width: Option<u32>,
        #[serde(default)]
        height: Option<u32>,
        #[serde(default)]
        fps: Option<u32>,
        #[serde(default)]
        kbps: Option<u32>,
        /// `room`: only the voice room sees it; anything else (or absent):
        /// the whole hub, as before.
        #[serde(default)]
        audience: Option<String>,
    },
    #[serde(rename = "screen_share_stop")]
    ScreenShareStop {
        channel_id: String,
        stream_id: String,
    },
    /// Request a snapshot of all active streams on the hub visible to this user.
    /// Hub replies with `HubStreams`.
    #[serde(rename = "stream_list")]
    StreamList,

    // ---- Video signaling: client → hub ----
    #[serde(rename = "video_enable")]
    VideoEnable { channel_id: String },

    #[serde(rename = "video_disable")]
    VideoDisable { channel_id: String },

    /// Asks someone with the camera on for their video, or says it is no
    /// longer watched. They answer with a `video_offer`.
    #[serde(rename = "video_request")]
    VideoRequest {
        channel_id: String,
        to_pubkey: String,
        watch: bool,
    },

    #[serde(rename = "video_offer")]
    VideoOffer {
        channel_id: String,
        to_pubkey: String,
        sdp: String,
    },

    #[serde(rename = "video_answer")]
    VideoAnswer {
        channel_id: String,
        to_pubkey: String,
        sdp: String,
    },

    #[serde(rename = "video_ice")]
    VideoIce {
        channel_id: String,
        to_pubkey: String,
        candidate: String,
    },

    /// Sender opens a whisper session to the listed targets.
    #[serde(rename = "voice_whisper_start")]
    VoiceWhisperStart {
        targets: Vec<crate::state::WhisperTargetDef>,
    },
    /// Sender closes their active whisper session.
    #[serde(rename = "voice_whisper_stop")]
    VoiceWhisperStop,

    /// Sender opts in or out of RECEIVING whispers (whisper.md). Does not
    /// affect the sender's ability to start whispers of their own.
    #[serde(rename = "voice_whisper_optout")]
    VoiceWhisperOptout { enabled: bool },

    /// Request that the hub ask `target_pubkey` to leave-and-join
    /// `target_channel_id` (events.md §7.1). `event_id` is present when the
    /// move is driven by a staging panel (Phase 2); absent for the generic
    /// Phase 1 right-click primitive. The hub never forces the move — it
    /// pushes a `voice_move` control message and the target's own client
    /// runs its normal join.
    #[serde(rename = "voice_move")]
    VoiceMove {
        target_pubkey: String,
        target_channel_id: String,
        #[serde(default)]
        event_id: Option<String>,
    },

    /// Bot sends this after connecting to request replay of missed events.
    #[serde(rename = "resume")]
    Resume { since_seq: i64 },
    /// User or bot interaction with a message component (button, select).
    #[serde(rename = "component_interaction")]
    ComponentInteraction {
        message_id: String,
        custom_id: String,
        #[serde(default)]
        values: Vec<String>,
    },

    // ---- Proximity voice: client → hub ----
    #[serde(rename = "voice_zone_create")]
    VoiceZoneCreate {
        zone_id: String,
        name: String,
        #[serde(default = "default_coord_system")]
        coordinate_system: String,
        attenuation: AttenuationConfigMsg,
        #[serde(default = "default_auth_mode")]
        auth_mode: String,
        #[serde(default)]
        session_id: Option<String>,
    },

    #[serde(rename = "voice_zone_destroy")]
    VoiceZoneDestroy { zone_id: String },

    #[serde(rename = "voice_position_update")]
    VoicePositionUpdate { zone_id: String, position: Vec<f64> },

    // ---- V4 voice encryption: client → hub ----
    /// Client distributes a sender key bundle to one or more participants.
    /// The AES sender key is encrypted with X25519 ECDH using each
    /// recipient's public key; the hub forwards bundles without inspecting
    /// the ciphertext.
    #[serde(rename = "voice_key_offer")]
    VoiceKeyOffer {
        channel_id: String,
        /// One bundle per recipient.
        bundles: Vec<VoiceKeyBundle>,
    },

    // ---- Bot mini-apps: client → hub ----
    /// Bot announces a mini-app session in a channel. Hub fans to all
    /// channel subscribers as AppLaunch. Only valid from a registered app.
    #[serde(rename = "app_announce")]
    AppAnnounce {
        title: String,
        description: String,
        channel_id: String,
    },

    /// User requests to join an announced mini-app session.
    #[serde(rename = "app_join")]
    BotAppJoin { app_id: String, channel_id: String },

    /// Bot closes the mini-app session. Hub fans to all channel subscribers.
    /// Only valid from bot connections.
    #[serde(rename = "app_dismiss")]
    AppDismiss { channel_id: String },

    /// Generic mini-app <-> bot relay (mini-apps.md "the mini-app
    /// connects to the hub's existing /ws endpoint ... and exchanges
    /// messages with the bot ... through the normal WS relay"). `payload` is
    /// an opaque JSON-encoded string -- the hub never inspects it.
    ///
    /// From a mini-app session (non-bot connection): hub forwards to every
    /// active WS session for `app_id`, tagged with the sender's pubkey.
    /// From the bot itself: `to_pubkey` selects which joined player's
    /// mini-app session receives it; absent `to_pubkey` is a no-op (there is
    /// no channel-wide mini-app broadcast surface).
    #[serde(rename = "mini_app_message")]
    MiniAppMessage {
        app_id: String,
        channel_id: String,
        payload: String,
        #[serde(default)]
        to_pubkey: Option<String>,
    },
}

#[derive(Serialize, Clone)]
#[serde(tag = "type")]
pub enum WsServerMessage {
    /// What this connection may read or join changed. The connection drops
    /// channels it can no longer read and leaves voice it can no longer join
    /// before forwarding this, so a client can refetch its channel list.
    #[serde(rename = "access_changed")]
    AccessChanged,
    /// A moderator took this member out of `channel_id` (voice kick). The
    /// connection leaves the room before forwarding this, so a client only
    /// closes its call UI; the member stays on the hub and may rejoin.
    #[serde(rename = "voice_kicked")]
    VoiceKicked { channel_id: String },
    #[serde(rename = "message")]
    ChatMessage {
        channel_id: String,
        message: MessageResponse,
    },
    #[serde(rename = "message_edited")]
    MessageEdited {
        channel_id: String,
        message: MessageResponse,
    },
    #[serde(rename = "message_deleted")]
    MessageDeleted {
        channel_id: String,
        message_id: String,
    },
    #[serde(rename = "reactions_updated")]
    ReactionsUpdated {
        channel_id: String,
        message_id: String,
        reactions: Vec<ReactionSummary>,
    },
    #[serde(rename = "typing")]
    Typing {
        channel_id: String,
        public_key: String,
        display_name: Option<String>,
        typing: bool,
    },
    #[serde(rename = "voice_joined")]
    VoiceJoined {
        channel_id: String,
        /// The joiner's own numeric relay id in this channel (also present
        /// in their `participants` entry; duplicated top-level so clients
        /// don't have to self-locate by pubkey).
        sender_id: u16,
        participants: Vec<VoiceParticipantInfo>,
        /// Single-use token the client presents in `voice_rtc_offer` so the
        /// hub can bind its WebRTC session to (channel_id, pubkey). Delivered confidentially over
        /// the authenticated TLS WebSocket; 30-second TTL.
        voice_token: String,
        /// False when the channel's `min_talk_power` is above what the joiner
        /// carries and nobody has granted them the floor: they are in the room
        /// and hearing it, and the relay drops what they send.
        ///
        /// Sent because the alternative is a silent failure — the member talks
        /// and nothing happens, with nothing anywhere saying why. Behind the
        /// `voice.talk` capability: an older hub omits the field, and a
        /// client must not read that absence as "muted".
        may_speak: bool,
    },
    #[serde(rename = "voice_participant_joined")]
    VoiceParticipantJoined {
        channel_id: String,
        participant: VoiceParticipantInfo,
    },
    #[serde(rename = "voice_participant_left")]
    VoiceParticipantLeft {
        channel_id: String,
        public_key: String,
    },
    #[serde(rename = "voice_participant_speaking")]
    VoiceParticipantSpeaking {
        channel_id: String,
        public_key: String,
        speaking: bool,
    },
    #[serde(rename = "voice_participant_self_state")]
    VoiceParticipantSelfState {
        channel_id: String,
        public_key: String,
        muted: bool,
        deafened: bool,
        camera: bool,
    },
    /// Echo of a client `ping`. Carries the nonce back untouched — the hub
    /// still does no timing of its own.
    ///
    /// `outbound_loss_pct` rides along because the client already probes every
    /// two seconds and the connection panel already has somewhere to put the
    /// number: a periodic stat frame of its own would have been a second
    /// heartbeat at the same interval. Absent until the sender is in voice and
    /// has sent enough packets to have a counter span — a fabricated 0.0% is
    /// what the panel exists not to show.
    #[serde(rename = "pong")]
    Pong {
        nonce: i64,
        #[serde(skip_serializing_if = "Option::is_none")]
        outbound_loss_pct: Option<f32>,
    },
    /// Who has a hand raised in this voice channel, oldest first, sent to
    /// everyone in it whenever a hand goes up, comes down or is answered.
    #[serde(rename = "voice_hands")]
    VoiceHands {
        channel_id: String,
        public_keys: Vec<String>,
    },
    /// Who is pinned to this voice room's stage, in pin order, sent to everyone
    /// in it whenever a pin is added or removed (a snapshot, not a diff).
    #[serde(rename = "voice_pins")]
    VoicePins {
        channel_id: String,
        public_keys: Vec<String>,
    },
    /// A moderator gave this member the floor: `may_speak` is now true for
    /// them until they leave.
    #[serde(rename = "voice_talk_granted")]
    VoiceTalkGranted {
        channel_id: String,
        public_key: String,
    },
    /// The hub's SDP answer to `voice_rtc_offer`, carrying its ICE-lite
    /// candidates. The voice data channel is negotiated out of band (stream 0).
    #[serde(rename = "voice_rtc_answer")]
    VoiceRtcAnswer { sdp: String },
    /// The hub's SDP answer to `stream_publish_offer`.
    #[serde(rename = "stream_publish_answer")]
    StreamPublishAnswer { stream_id: String, sdp: String },
    /// The hub's SDP answer to `stream_view_offer`.
    #[serde(rename = "stream_view_answer")]
    StreamViewAnswer { stream_id: String, sdp: String },
    /// A stream offer the hub refused or could not answer; nothing opened.
    #[serde(rename = "stream_rtc_error")]
    StreamRtcError { stream_id: String, message: String },
    #[serde(rename = "voice_roster_update")]
    VoiceRosterUpdate {
        channel_id: String,
        participants: Vec<VoiceRosterEntry>,
    },
    /// Generic error message, shown to the user as a toast. `context` is a
    /// short machine-readable hint (e.g. "voice_join") so the client can
    /// route the message contextually if it wants.
    #[serde(rename = "error")]
    Error { context: String, message: String },
    #[serde(rename = "dm")]
    DirectMessage {
        conversation_id: String,
        message_id: String,
        sender: String,
        sender_name: Option<String>,
        content: String,
        timestamp: i64,
    },
    #[serde(rename = "dm_delivery_failed")]
    DmDeliveryFailed {
        conversation_id: String,
        message_id: String,
    },
    #[serde(rename = "dm_typing")]
    DmTyping {
        conversation_id: String,
        sender: String,
        sender_name: Option<String>,
        typing: bool,
    },
    #[serde(rename = "dm_member_changed")]
    DmMemberChanged {
        conversation_id: String,
        added: Vec<String>,
        removed: Vec<String>,
    },
    #[serde(rename = "dm_devices_changed")]
    DmDevicesChanged { master: String },
    #[serde(rename = "screen_share_started")]
    ScreenShareStarted {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
        kind: String,
        mime: String,
        has_audio: bool,
    },
    #[serde(rename = "screen_share_stopped")]
    ScreenShareStopped {
        channel_id: String,
        stream_id: String,
        sharer_pubkey: String,
    },

    // ---- Video signaling: hub → client ----
    /// Broadcast to voice channel: a participant enabled their webcam.
    #[serde(rename = "video_participant_enabled")]
    VideoParticipantEnabled { channel_id: String, pubkey: String },

    /// Broadcast to voice channel: a participant disabled their webcam.
    #[serde(rename = "video_participant_disabled")]
    VideoParticipantDisabled { channel_id: String, pubkey: String },

    /// Snapshot of all currently video-enabled pubkeys in a channel.
    /// Sent to a joining voice participant.
    #[serde(rename = "video_participants")]
    VideoParticipants {
        channel_id: String,
        pubkeys: Vec<String>,
    },

    /// `from_pubkey` opened (or closed) the target's camera.
    #[serde(rename = "video_request_in")]
    VideoRequestIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        watch: bool,
    },

    /// SDP offer forwarded to the target peer (from_pubkey = offerer).
    #[serde(rename = "video_offer_in")]
    VideoOfferIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        sdp: String,
    },

    /// SDP answer forwarded to the target peer (from_pubkey = answerer).
    #[serde(rename = "video_answer_in")]
    VideoAnswerIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        sdp: String,
    },

    /// ICE candidate forwarded to the target peer.
    #[serde(rename = "video_ice_in")]
    VideoIceIn {
        channel_id: String,
        from_pubkey: String,
        to_pubkey: String,
        candidate: String,
    },

    /// Snapshot of all currently active streams across all channels visible to
    /// this user. Sent in response to a `stream_list` client message.
    #[serde(rename = "hub_streams")]
    HubStreams { streams: Vec<HubStreamInfo> },
    /// Forum post/reply event. The `event` field carries the typed payload
    /// (type, channel_id, post_id, and optionally reply_id).
    #[serde(rename = "forum_event")]
    ForumEvent {
        channel_id: String,
        event: serde_json::Value,
    },

    // ---- Proximity voice: hub → client ----
    /// Broadcast to the channel when a voice zone is created.
    #[serde(rename = "voice_zone_created")]
    VoiceZoneCreated {
        channel_id: String,
        zone_id: String,
        name: String,
        coordinate_system: String,
        attenuation: AttenuationConfigMsg,
    },

    /// Broadcast to the channel when a voice zone is destroyed.
    #[serde(rename = "voice_zone_destroyed")]
    VoiceZoneDestroyed { channel_id: String, zone_id: String },

    /// Broadcast to the channel on every accepted position update.
    #[serde(rename = "voice_position_updated")]
    VoicePositionUpdated {
        channel_id: String,
        zone_id: String,
        pubkey: String,
        position: Vec<f64>,
    },

    /// Sent to a client on voice join — snapshot of all active zones in the channel.
    #[serde(rename = "voice_zone_state")]
    VoiceZoneState {
        channel_id: String,
        zones: Vec<VoiceZoneSnapshot>,
    },

    /// A message was pinned in a channel.
    #[serde(rename = "message_pinned")]
    MessagePinned {
        channel_id: String,
        message_id: String,
    },

    /// A message was unpinned from a channel.
    #[serde(rename = "message_unpinned")]
    MessageUnpinned {
        channel_id: String,
        message_id: String,
    },

    /// Live vote-tally update broadcast after every vote upsert.
    #[serde(rename = "poll_deleted")]
    PollDeleted { channel_id: String, poll_id: String },
    #[serde(rename = "poll_vote_updated")]
    PollVoteUpdated {
        channel_id: String,
        poll_id: String,
        totals: std::collections::HashMap<String, i64>,
    },

    /// Delivered only to the resolved whisper target set when a sender opens a whisper session.
    #[serde(rename = "voice_whisper_started")]
    VoiceWhisperStarted { sender_pubkey: String },

    /// Delivered only to the resolved whisper target set when a sender stops whispering.
    #[serde(rename = "voice_whisper_stopped")]
    VoiceWhisperStopped { sender_pubkey: String },

    /// Delivered only to the moved target (events.md §7.1). `target_channel_name`
    /// is included so a voice-only-presence target (Phase 2) can still label
    /// the voice UI even though the channel is absent from its read-gated
    /// channel list. `auto: true` means the target has claimed a slot or
    /// RSVP'd "going" on `event_id` (§7.2) and the client should immediately
    /// leave-and-join; `auto: false` means the client should prompt with an
    /// accept/decline modal. Decline is a client-side no-op — the hub is
    /// never told about it.
    #[serde(rename = "voice_move")]
    VoiceMove {
        target_channel_id: String,
        target_channel_name: String,
        source_channel_id: Option<String>,
        event_id: Option<String>,
        auto: bool,
    },

    /// Hub-wide signal that the channel list changed; clients should re-fetch /channels.
    #[serde(rename = "channels_updated")]
    ChannelsUpdated,

    /// Hub-wide signal that hub branding/settings changed; clients should re-fetch /info.
    #[serde(rename = "hub_updated")]
    HubUpdated,

    /// Hub-wide signal that roles changed (created, edited, deleted,
    /// reordered, assigned or removed); clients re-fetch /me and /roles.
    #[serde(rename = "roles_updated")]
    RolesUpdated,

    /// The identity's control chain moved (a transfer, a recovery or a new
    /// controller). Sent to every open session of the identity.
    #[serde(rename = "identity_control_changed")]
    IdentityControlChanged { identity_id: String, sequence: u64 },

    /// A member was named as a recovery guardian and a request needs their
    /// approval (identity-recovery-flow.md §3). Sent to every open session of
    /// the friend; a hint only, the app fetches the request from the running
    /// hub before it shows anything.
    #[serde(rename = "recovery_approval_requested")]
    RecoveryApprovalRequested {
        friend_id: String,
        identity_id: String,
        request_id: String,
        request_hash: String,
        factor_id: String,
        salt: String,
        running_hub_url: String,
        device_label: String,
        opened_at: u64,
    },

    /// A recovery request names this hub's admin as a guardian and waits for
    /// a decision (identity-recovery-guardians.md, "Admin"). Sent to every
    /// open session of each member holding `identity.recovery.approve`; a
    /// hint only, the decision is made at `/admin/identity-recovery`.
    #[serde(rename = "recovery_admin_decision_needed")]
    RecoveryAdminDecisionNeeded {
        identity_id: String,
        request_id: String,
        request_hash: String,
        factor_id: String,
        device_label: String,
        opened_at: u64,
    },

    /// A recovery request exists for this identity (identity-recovery-flow.md
    /// §1, step 3). Sent to every open session of the identity at every home
    /// hub that holds the request; the master shows Cancel, a slave shows the
    /// request and who can cancel it.
    #[serde(rename = "identity_recovery_requested")]
    IdentityRecoveryRequested {
        identity_id: String,
        request_id: String,
        request_hash: String,
        running_hub: String,
        device_label: String,
        opened_at: u64,
        wait_ends_at: Option<u64>,
    },

    /// Soundboard clip-played attribution (soundboard.md §1). Purely
    /// informational -- the server does not verify the clip was actually
    /// mixed into the sender's stream; clients render a transient
    /// "🔊 X played *name*" chip in the voice roster.
    #[serde(rename = "soundboard_played")]
    SoundboardPlayed {
        channel_id: String,
        clip_id: String,
        clip_name: String,
        /// The clip's emoji, for the player's avatar burst; null when it has none.
        emoji: Option<String>,
        public_key: String,
    },

    /// `GET /channels/{id}/members` has a different answer now.
    #[serde(rename = "channel_members_changed")]
    ChannelMembersChanged { channel_id: String },
    /// Events of this channel were missed: read it again.
    #[serde(rename = "channel_resync")]
    ChannelResync { channel_id: String },

    /// Sent when the hub dropped messages destined for this connection because
    /// it was consuming the broadcast channel too slowly. The client should
    /// re-fetch recent messages for any subscribed channels it cares about.
    #[serde(rename = "lagged")]
    Lagged {
        /// Number of messages dropped since the last delivery to this client.
        count: u64,
    },
    /// A user just came online (their first WS session connected).
    #[serde(rename = "member_online")]
    MemberOnline { public_key: String },
    /// A user just went offline (their last WS session disconnected).
    #[serde(rename = "member_offline")]
    MemberOffline {
        public_key: String,
        /// They are no longer a member: they left, or were kicked or banned.
        #[serde(default, skip_serializing_if = "std::ops::Not::not")]
        left: bool,
    },
    /// A user changed their display name and/or avatar. Carries the fresh
    /// values so clients update in place without re-fetching /users.
    /// `name_color` is the server-resolved nickname color (member name
    /// colors feature) at the time of the push.
    #[serde(rename = "member_updated")]
    MemberUpdated {
        public_key: String,
        display_name: Option<String>,
        avatar: Option<String>,
        #[serde(default)]
        name_color: Option<String>,
        /// The crest worn now, null when none: always sent, so a client can
        /// tell "took it off" from an older hub that never sends it.
        crest: Option<crate::routes::crest::WornCrest>,
    },
    /// A user changed their presence status. `status` is None for plain
    /// online (away/dnd otherwise); `custom` is optional short status text.
    #[serde(rename = "member_status")]
    MemberStatus {
        public_key: String,
        status: Option<String>,
        custom: Option<String>,
    },

    // ---- V4 voice encryption: hub → client ----
    /// Targeted delivery: another participant's encrypted sender-key bundle.
    /// The AES key ciphertext was encrypted by the sender using X25519 ECDH
    /// with this client's public key; the hub forwards it verbatim.
    #[serde(rename = "voice_key_received")]
    VoiceKeyReceived {
        channel_id: String,
        from_sender_id: u16,
        from_pubkey: String,
        /// The sending device, filled by the hub from the record it joined
        /// with; the recipient picks the right pairwise key with it.
        sender_device_id: String,
        /// The device the key was wrapped to, so a client with several
        /// sockets in one account knows which of its devices this is for.
        recipient_device_id: String,
        /// AES key ciphertext (hex), encrypted with X25519 ECDH.
        ciphertext_hex: String,
        nonce_hex: String,
    },

    /// Broadcast to existing voice participants: a new sender joined and needs
    /// each participant to send their current AES key to that new participant.
    #[serde(rename = "voice_key_request")]
    VoiceKeyRequest {
        channel_id: String,
        new_sender_id: u16,
        new_pubkey: String,
        /// The joining device, whose record came with the roster.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_device_id: Option<String>,
    },

    // ---- Bot mini-apps: hub → client ----
    /// Hub fans a bot's announce to all subscribers of that channel.
    #[serde(rename = "app_launch")]
    AppLaunch {
        app_id: String,
        title: String,
        description: String,
        channel_id: String,
    },

    /// Hub sends this only to the joining client after minting a scoped token.
    #[serde(rename = "app_open")]
    BotAppOpen {
        app_id: String,
        channel_id: String,
        mini_app_url: String,
        session_token: String,
        /// True when the bot declared `requires_camera` AND the hub operator
        /// has set `apps_allow_camera = true`. Clients gate the webview camera
        /// permission on this flag.
        requires_camera: bool,
    },

    /// Hub fans a bot's dismiss to all subscribers — clients close open webviews.
    #[serde(rename = "app_close")]
    AppClose { app_id: String, channel_id: String },

    /// Generic mini-app <-> bot relay, hub -> client leg. See
    /// `WsClientMessage::MiniAppMessage`. `from_pubkey` is set when relaying
    /// a player's move to the bot; absent when the bot is pushing state to a
    /// specific player (the recipient already knows who the bot is).
    #[serde(rename = "mini_app_message")]
    MiniAppMessage {
        app_id: String,
        channel_id: String,
        payload: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        from_pubkey: Option<String>,
    },

    /// An outgoing webhook was auto-disabled after too many consecutive
    /// delivery failures. Hub-wide; the admin settings UI is the intended
    /// consumer, other clients ignore unknown fields.
    #[serde(rename = "webhook_disabled")]
    WebhookDisabled {
        webhook_id: String,
        reason: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        last_error: Option<String>,
    },
}

#[derive(Debug, PartialEq, Serialize, Deserialize, Clone)]
pub struct VoiceParticipantInfo {
    pub public_key: String,
    pub display_name: Option<String>,
    /// Numeric relay id for this participant in the channel — the id
    /// carried in every downlink datagram header. Clients seed their
    /// sender_id→pubkey map from `voice_joined.participants`, so this
    /// must be present there (voice-transport-v2.md).
    #[serde(default)]
    pub sender_id: Option<u16>,
    /// Set only for an alliance-voice visitor: the name of the hub that
    /// vouched for them (alliances.md). Their `display_name` is hub-asserted,
    /// not proven, so a client must render it as mediated — "name · HubName",
    /// the way federated forum authorship is rendered — and never as a local
    /// member. Absent for everyone with a `users` row here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub visiting_from: Option<String>,
    /// Self-mute and deafen as last reported (`voice_self_state`).
    #[serde(default)]
    pub muted: bool,
    #[serde(default)]
    pub deafened: bool,
    /// Whether their camera is on, for whoever looks from outside the room.
    #[serde(default)]
    pub camera: bool,
    /// The device record this participant joined with: what a peer wraps the
    /// voice key to. Absent for a keyless join.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_record: Option<wavvon_identity::DeviceKeyRecord>,
    /// The chain the joiner presented with the record, when it did.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
}

#[derive(Serialize, Clone)]
pub struct VoiceRosterEntry {
    pub sender_id: u16,
    pub public_key: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_record: Option<wavvon_identity::DeviceKeyRecord>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub device_chain: Option<Vec<wavvon_identity::ControlRecord>>,
}

// ---------------------------------------------------------------------------
// Proximity voice types
// ---------------------------------------------------------------------------

fn default_coord_system() -> String {
    "2d".to_string()
}
fn default_auth_mode() -> String {
    "any_channel_member".to_string()
}
fn default_attenuation_model() -> String {
    "linear".to_string()
}
fn default_max_radius() -> f64 {
    200.0
}
fn default_ref_dist() -> f64 {
    20.0
}
fn default_rolloff() -> f64 {
    1.0
}

/// Attenuation configuration carried in zone-create and zone-state messages.
#[derive(Deserialize, Serialize, Clone)]
pub struct AttenuationConfigMsg {
    #[serde(default = "default_attenuation_model")]
    pub model: String,
    #[serde(default = "default_max_radius")]
    pub max_radius: f64,
    #[serde(default = "default_ref_dist")]
    pub ref_dist: f64,
    #[serde(default = "default_rolloff")]
    pub rolloff: f64,
}

/// One zone entry in a `voice_zone_state` snapshot.
#[derive(Serialize, Clone)]
pub struct VoiceZoneSnapshot {
    pub zone_id: String,
    pub name: String,
    pub coordinate_system: String,
    pub attenuation: AttenuationConfigMsg,
    /// pubkey → position
    pub positions: std::collections::HashMap<String, Vec<f64>>,
}

/// One encrypted sender-key bundle destined for a single recipient.
/// Carried inside `VoiceKeyOffer`; forwarded verbatim as `VoiceKeyReceived`.
#[derive(Serialize, Deserialize, Clone)]
pub struct VoiceKeyBundle {
    pub recipient_pubkey: String,
    /// The device the key is wrapped to. The hub drops the bundle when the
    /// recipient joined with another device, since the wrap would be unusable.
    pub recipient_device_id: String,
    /// AES key ciphertext (hex), encrypted with X25519 ECDH.
    pub ciphertext_hex: String,
    pub nonce_hex: String,
}

/// One active stream entry returned by `HubStreams`.
#[derive(Debug, PartialEq, Serialize, Deserialize, Clone)]
pub struct HubStreamInfo {
    pub channel_id: String,
    pub stream_id: String,
    pub sharer_pubkey: String,
    pub kind: String,
    pub mime: String,
    pub has_audio: bool,
}

impl HubStreamInfo {
    pub fn started(&self) -> WsServerMessage {
        WsServerMessage::ScreenShareStarted {
            channel_id: self.channel_id.clone(),
            stream_id: self.stream_id.clone(),
            sharer_pubkey: self.sharer_pubkey.clone(),
            kind: self.kind.clone(),
            mime: self.mime.clone(),
            has_audio: self.has_audio,
        }
    }
}

/// Who an ally's event is for.
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum AlliedKind {
    /// The channel's readers.
    Channel,
    /// Whoever sees the voice room listed.
    Room,
    /// Whoever has the voice room open.
    Speaking,
}
