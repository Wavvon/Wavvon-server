use serde::{Deserialize, Serialize};

#[derive(Deserialize)]
pub struct CreateAllianceRequest {
    pub name: String,
}

#[derive(Serialize, Deserialize)]
pub struct AllianceResponse {
    pub id: String,
    pub name: String,
    pub created_by: String,
    pub created_at: i64,
    /// Names of the alliance's member hubs other than this one, oldest member
    /// first.
    #[serde(default)]
    pub member_hub_names: Vec<String>,
}

#[derive(Serialize, Deserialize)]
pub struct AllianceDetailResponse {
    pub id: String,
    pub name: String,
    pub created_by: String,
    pub created_at: i64,
    pub members: Vec<AllianceMemberInfo>,
}

#[derive(Serialize, Deserialize, Clone)]
pub struct AllianceMemberInfo {
    pub hub_public_key: String,
    pub hub_name: String,
    pub hub_url: String,
    pub joined_at: i64,
}

#[derive(Deserialize)]
pub struct ShareChannelRequest {
    pub channel_id: String,
    /// When true, sharing this channel also shares its whole subtree
    /// (categories/sub-categories/channels beneath it), computed live at
    /// read time rather than snapshotted. Defaults to false so sharing a
    /// single leaf channel behaves exactly as before.
    #[serde(default)]
    pub include_descendants: bool,
}

/// How a channel looks, wherever it is listed.
#[derive(Serialize, Deserialize, Debug, Default, Clone, PartialEq, sqlx::FromRow)]
#[serde(default)]
pub struct ChannelLook {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub color: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub custom_icon_svg: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner_file_id: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub forum_require_tag: bool,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub nsfw: bool,
    pub slowmode_secs: i32,
}

#[derive(Serialize, Deserialize, Debug, Clone, PartialEq)]
pub struct SharedChannelResponse {
    pub channel_id: String,
    pub channel_name: String,
    pub hub_public_key: String,
    pub hub_name: String,
    /// "text" | "forum" | "banner" | "spawner". Always "text" for
    /// categories. Defaults to "text" so responses from peers that haven't
    /// upgraded yet still parse.
    #[serde(default = "default_channel_type")]
    pub channel_type: String,
    /// Null unless the parent is itself in the effective shared set, so
    /// entries always form well-rooted trees on the receiving side.
    #[serde(default)]
    pub parent_id: Option<String>,
    /// Whether this entry is a container (category) rather than a leaf.
    #[serde(default)]
    pub is_category: bool,
    #[serde(flatten)]
    pub look: ChannelLook,
    /// The owning hub did not answer: this entry is the last list it gave,
    /// so the channel stays visible but cannot be used (Wavvon-server#729).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreachable: bool,
    /// Whether the caller may enter it: read it, or join it for a voice room.
    #[serde(default = "yes")]
    pub accessible: bool,
    /// The owning hub has banned the caller, which is why it is not accessible.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub banned: bool,
    /// Whether the caller shows it in their channel list.
    #[serde(default = "yes")]
    pub shown: bool,
}

fn yes() -> bool {
    true
}

fn default_channel_type() -> String {
    "text".to_string()
}

#[derive(Serialize, Deserialize)]
pub struct AllianceInviteResponse {
    pub token: String,
    pub alliance_id: String,
    pub alliance_name: String,
    pub hub_url: String,
}

#[derive(Deserialize)]
pub struct JoinAllianceRequest {
    pub invite_token: String,
    pub hub_url: String,
}

/// Request body for the joining-side endpoint: this hub's user pastes the
/// invite, we call out to the inviter to register, then mirror the alliance
/// into our own DB so it shows up in our list.
#[derive(Deserialize)]
pub struct JoinAllianceLocalRequest {
    pub inviter_hub_url: String,
    pub alliance_id: String,
    pub invite_token: String,
    pub own_hub_url: String,
}

/// Admin-initiated push invite: Hub A sends this to trigger an outbound invite
/// directly to Hub B's federation endpoint.
#[derive(Deserialize)]
pub struct PushInviteRequest {
    pub target_hub_url: String,
    pub own_hub_url: String,
    pub message: Option<String>,
}

/// Accept a pending push invite. Hub B must supply its own publicly reachable
/// URL so Hub A can call back to fetch hub info and register the join.
#[derive(Deserialize)]
pub struct AcceptPendingInviteRequest {
    pub own_hub_url: String,
}

/// Payload sent from Hub A to Hub B's `/federation/alliance-invite` endpoint.
#[derive(Serialize, Deserialize)]
pub struct FederationAllianceInvitePayload {
    pub id: String,
    pub alliance_id: String,
    pub alliance_name: String,
    pub from_hub_url: String,
    pub from_hub_name: String,
    pub from_hub_public_key: String,
    pub invite_token: String,
    pub message: Option<String>,
    /// The alliance's member hubs when the invite was sent, oldest first. The
    /// invited hub is not a member, so it cannot ask the alliance itself.
    /// Absent from an inviter that predates the field.
    #[serde(default)]
    pub member_hub_names: Option<Vec<String>>,
    /// How many channels the alliance's members share into it, counted across
    /// every member the inviter could reach when it sent the invite.
    #[serde(default)]
    pub shared_channel_count: Option<i64>,
}

/// Sent by a hub that has just joined an alliance to every other member it
/// learned about, so their member lists converge. Carries the same invite
/// token the inviter minted, which every member can verify against a hub
/// already in its own list (alliances.md).
#[derive(Serialize, Deserialize)]
pub struct AllianceMemberAnnouncement {
    pub alliance_id: String,
    /// The announcing hub's own address, asked for its pubkey rather than
    /// trusted to state one.
    pub hub_url: String,
    pub inviter_public_key: String,
    /// The inviter's signature over `member_voucher_bytes(alliance, announcer)`,
    /// returned to the announcer when it joined.
    pub voucher: String,
}

/// What the inviting hub answers a successful join with: a voucher the new
/// member presents to the members who were already there.
#[derive(Serialize, Deserialize)]
pub struct JoinAllianceResponse {
    pub voucher: String,
}

/// Sent by a hub leaving an alliance. It names only the alliance: which hub
/// is leaving comes from the authenticated peer, because a hub may unmake its
/// own membership and nobody else's.
#[derive(Serialize, Deserialize)]
pub struct AllianceMemberDeparture {
    pub alliance_id: String,
}

/// A row from `pending_alliance_invites` as returned to the client.
#[derive(Serialize, Deserialize)]
pub struct PendingAllianceInviteRow {
    pub id: String,
    pub alliance_id: String,
    pub alliance_name: String,
    pub from_hub_url: String,
    pub from_hub_name: String,
    pub from_hub_public_key: String,
    pub invite_token: String,
    pub created_at: i64,
    pub message: Option<String>,
    /// As the inviter stated them in the invite; null when it did not say.
    #[serde(default)]
    pub member_hub_names: Option<Vec<String>>,
    #[serde(default)]
    pub shared_channel_count: Option<i64>,
}

/// One person an allied hub lists: what a DM needs and nothing else
/// (alliance-member-discovery.md §3).
#[derive(Serialize, Deserialize, Debug, sqlx::FromRow)]
pub struct AlliancePerson {
    pub public_key: String,
    pub identity_id: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
}
