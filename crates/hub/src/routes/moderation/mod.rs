mod bans;
mod channel_mod;
pub mod exit;
pub(crate) mod helpers;
mod models;

// Re-export all public items so server.rs paths remain unchanged.
pub(crate) use bans::ban_from_report;
pub use bans::{
    ban_user, kick_user, list_bans, list_mutes, mute_user, timeout_user, unban_user, unmute_user,
};
pub use channel_mod::{
    channel_ban, channel_unban, channel_voice_mute, channel_voice_unmute, get_talk_power,
    grant_talk, list_channel_bans, list_channel_voice_mutes, list_raise_hands, list_voice_mutes,
    list_voice_pins, lower_hand, pin_voice, raise_hand, set_talk_power, unpin_on_leave,
    unpin_voice, voice_kick, voice_mute, voice_unmute,
};
// Enforcement helpers — re-exported at the `crate::routes::moderation` path so
// messages.rs, dms.rs, and auth middleware can call them without path changes.
pub use helpers::{
    close_sessions_of_federally_banned, federally_banned, get_federation_banlist, is_banned,
    is_channel_banned, is_channel_voice_muted, is_denied_by_federated_policy, is_federated_banned,
    is_muted, is_voice_muted,
};
