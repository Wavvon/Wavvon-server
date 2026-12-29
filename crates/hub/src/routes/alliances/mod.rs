mod channels;
mod crud;
mod managers;
mod membership;
mod models;
mod roles;
mod voice;

pub(crate) use channels::effective_shared_channels;
pub(crate) use membership::reconcile_members;
pub(crate) use models::require_alliance_visibility;

// Re-export all public items so server.rs paths remain unchanged.
pub use channels::{
    get_alliance_emoji, get_alliance_sticker, get_alliance_upload, list_shared_channels,
    share_channel, unshare_channel,
};
pub use crud::{create_alliance, get_alliance, leave_alliance, list_alliances};
pub use managers::{
    grant_alliance_manager, list_alliance_managers, require_alliance_manager,
    revoke_alliance_manager,
};
pub use membership::{
    accept_pending_invite, create_invite, decline_pending_invite, join_alliance,
    join_alliance_local, list_pending_invites, push_invite_handler, receive_alliance_member,
    receive_alliance_member_left, receive_federation_alliance_invite,
};
pub use roles::{
    add_role_holder, create_alliance_role, delete_alliance_role, list_alliance_roles,
    list_role_holders, receive_alliance_roles, remove_role_holder, serve_alliance_roles,
    update_alliance_role, vouch_roles, vouched_alliance, vouched_member, vouched_name,
    vouched_roles, AllianceRoleEntry, VOUCH_ALLIANCE_HEADER, VOUCH_MEMBER_HEADER,
    VOUCH_NAME_HEADER, VOUCH_ROLES_HEADER,
};
pub use voice::{
    keep_visit, mint_voice_grant, record_visit, resolve_visitor_token, verify_grant,
    visitor_context, AllianceVoiceGrant, VisitorContext, GRANT_TTL_SECS, VISIT_TTL_SECS,
};
