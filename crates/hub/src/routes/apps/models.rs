use serde::{Deserialize, Serialize};

use crate::routes::app_models::{AppCommandDef, AppSubscription};

// ---------------------------------------------------------------------------
// Audit log route types
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
pub struct AuditLogQuery {
    pub event_type: Option<String>,
    pub actor: Option<String>,
    /// Only what administrators and moderators did:
    /// [`crate::apps::events::STAFF_EVENT_TYPES`].
    #[serde(default)]
    pub staff_only: bool,
    pub since: Option<i64>,
    pub until: Option<i64>,
    /// The `seq` of the last entry already shown: the page holds older ones.
    pub cursor: Option<i64>,
    pub limit: Option<i64>,
}

#[derive(Serialize)]
pub struct AuditLogEntry {
    pub seq: i64,
    pub event_type: String,
    pub at: i64,
    pub actor_pubkey: Option<String>,
    pub target_pubkey: Option<String>,
    pub channel_id: Option<String>,
    pub payload: serde_json::Value,
    /// The allied hub a visitor acted from, for entries by someone who holds no
    /// account on this hub.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin_hub_pubkey: Option<String>,
}

// ---------------------------------------------------------------------------
// DB row types
// ---------------------------------------------------------------------------

#[derive(sqlx::FromRow)]
pub struct AppProfileRow {
    pub pubkey: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub description: Option<String>,
    pub webhook_url: Option<String>,
    pub homepage_url: Option<String>,
}

#[derive(sqlx::FromRow)]
pub struct AppDirectoryRow {
    pub pubkey: String,
    pub name: String,
    pub avatar_url: Option<String>,
    pub description: Option<String>,
    pub game: Option<String>,
}

#[derive(sqlx::FromRow)]
pub struct AppCommandOwnerRow {
    pub pubkey: String,
    pub name: String,
    pub description: String,
}

#[derive(Serialize)]
pub struct AppCommandSummary {
    pub name: String,
    pub description: String,
}

#[derive(Serialize)]
pub struct AppListEntry {
    pub pubkey: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Profile-declared game descriptor: what a client needs to offer a Play
    /// affordance without a launch-card message in view.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub game: Option<crate::routes::app_models::GameLaunchCard>,
    pub commands: Vec<AppCommandSummary>,
}

#[derive(sqlx::FromRow)]
pub struct AppCommandRow {
    pub name: String,
    pub description: String,
    pub args: Option<String>,
    pub scope: String,
    pub privileged: bool,
    pub cooldown_seconds: i64,
}

// ---------------------------------------------------------------------------
// App registration request / response types
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct AppMeResponse {
    pub pubkey: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub webhook_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub homepage_url: Option<String>,
    pub commands: Vec<AppCommandDef>,
    pub needs: Vec<super::needs::NeedStatus>,
}

#[derive(Deserialize)]
pub struct UpdateCommandsRequest {
    pub commands: Vec<AppCommandDef>,
}

#[derive(Deserialize)]
pub struct UpdateSubscriptionsRequest {
    pub subscriptions: Vec<AppSubscription>,
}

#[derive(Serialize)]
pub struct SetSubscriptionsResponse {
    pub count: usize,
}
