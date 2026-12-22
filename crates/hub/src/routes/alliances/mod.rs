mod channels;
mod crud;
mod events;
mod managers;
mod membership;
mod models;
mod people;
mod polls;
mod roles;
mod voice;

pub(crate) use channels::alliances_sharing;

// Re-export all public items so server.rs paths remain unchanged.
pub use channels::{
    delete_alliance_forum_post, delete_alliance_forum_reply, delete_alliance_message,
    ensure_alliance_sticker, get_alliance_channel_messages, get_alliance_forum_post,
    get_alliance_forum_posts, get_alliance_sticker, get_alliance_upload, list_shared_channels,
    post_alliance_channel_message, post_alliance_forum_post, post_alliance_forum_reply,
    react_alliance_forum, react_alliance_forum_reply, share_channel, unreact_alliance_forum,
    unreact_alliance_forum_reply, unshare_channel, upload_alliance_attachment,
};
pub use crud::{create_alliance, get_alliance, leave_alliance, list_alliances};
pub use events::{
    create_alliance_event, federated_create_event, federated_rsvp_event, list_alliance_events,
    rsvp_alliance_event, AllianceEventsQuery, FederatedCreateEvent, FederatedRsvp,
};
pub use managers::{
    grant_alliance_manager, list_alliance_managers, require_alliance_manager,
    revoke_alliance_manager,
};
pub use membership::{
    accept_pending_invite, create_invite, decline_pending_invite, join_alliance,
    join_alliance_local, list_pending_invites, push_invite_handler, receive_alliance_member,
    receive_alliance_member_left, receive_federation_alliance_invite,
};
pub use people::{get_alliance_people, set_people_visibility};
pub use polls::{
    create_alliance_poll, federated_create_poll, federated_vote_poll, list_alliance_polls,
    vote_alliance_poll, FederatedCreatePoll, FederatedVote,
};
pub use roles::{
    add_role_holder, create_alliance_role, delete_alliance_role, list_alliance_roles,
    list_role_holders, receive_alliance_roles, remove_role_holder, serve_alliance_roles,
    update_alliance_role, vouch_roles, vouched_alliance, vouched_member, vouched_roles,
    AllianceRoleEntry, VOUCH_ALLIANCE_HEADER, VOUCH_MEMBER_HEADER, VOUCH_ROLES_HEADER,
};
pub use voice::{
    admitted_channel, mint_voice_grant, record_visit, resolve_visitor_token, verify_grant,
    visitor_context, AllianceVoiceGrant, VisitorContext, GRANT_TTL_SECS, VISIT_TTL_SECS,
};
