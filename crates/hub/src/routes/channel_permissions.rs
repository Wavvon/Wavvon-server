//! Admin routes for channel-scoped role permission overwrites.
//! See docs/docs/nested-channels-ux.md §3.6.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;

use crate::auth::channel_caller::ChannelCaller;
use crate::auth::middleware::AuthUser;
use crate::permissions::{self, CHANNELS_PERMISSIONS};
use crate::state::AppState;

#[derive(serde::Serialize, serde::Deserialize)]
pub struct ChannelPermissionsResponse {
    pub channel_id: String,
    pub roles: Vec<RolePermissionsView>,
    /// For each alliance this channel is shared into: the base role "Alleati"
    /// and the alliance's roles, with what this channel grants each.
    #[serde(default)]
    pub alliance_roles: Vec<AllianceRolePermissionsView>,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct AllianceRolePermissionsView {
    pub alliance_id: String,
    pub alliance_name: String,
    /// The base role every visitor holds; it cannot be removed.
    pub builtin: bool,
    #[serde(flatten)]
    pub view: RolePermissionsView,
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct RolePermissionsView {
    pub role_id: String,
    pub role_name: String,
    /// Explicit overwrite rows set on this channel for this role.
    pub overwrites: OverwriteSet,
    /// Resolved effective set from baseline + ancestor cascade, *excluding*
    /// this channel's own explicit rows -- what the role would have here if
    /// nothing were overridden on this exact channel.
    pub inherited: Vec<String>,
    /// Resolved effective set from baseline + ancestor cascade + this
    /// channel's own explicit rows.
    pub effective: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize, Default)]
pub struct OverwriteSet {
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub deny: Vec<String>,
}

#[derive(sqlx::FromRow)]
struct RoleIdName {
    id: String,
    name: String,
}

async fn require_channel_exists(
    db: &sqlx::PgPool,
    channel_id: &str,
) -> Result<(), (StatusCode, String)> {
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM channels WHERE id = $1")
        .bind(channel_id)
        .fetch_optional(db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_none() {
        return Err((StatusCode::NOT_FOUND, "channel not found".to_string()));
    }
    Ok(())
}

/// Returns the role's (name, priority) if it exists. Priority is needed by
/// the hub-wide-style guard below: a channel-permission manager must not be
/// able to edit overwrites for a role at or above their own rank (mirrors
/// `roles.rs` assign/update/delete).
async fn require_role(
    db: &sqlx::PgPool,
    role_id: &str,
) -> Result<(String, i64), (StatusCode, String)> {
    sqlx::query_as::<_, (String, i64)>("SELECT name, priority FROM roles WHERE id = $1")
        .bind(role_id)
        .fetch_optional(db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .ok_or_else(|| (StatusCode::NOT_FOUND, "role not found".to_string()))
}

/// Builds the resolved view (explicit overwrites + inherited + effective)
/// for one role on one channel.
async fn role_view(
    db: &sqlx::PgPool,
    channel_id: &str,
    role_id: &str,
    role_name: &str,
) -> Result<RolePermissionsView, (StatusCode, String)> {
    let chain = permissions::ancestor_chain(db, channel_id).await?;
    let ancestors = &chain[..chain.len().saturating_sub(1)];

    let baseline: HashSet<String> =
        sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
            .bind(role_id)
            .fetch_all(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .into_iter()
            .collect();

    let role_ids = vec![role_id.to_string()];
    let rows = permissions::fetch_overwrites(db, &chain, &role_ids).await?;

    let mut inherited: Vec<String> = permissions::fold_overwrites(&baseline, ancestors, &rows)
        .into_iter()
        .collect();
    inherited.sort();

    let mut effective: Vec<String> = permissions::fold_overwrites(&baseline, &chain, &rows)
        .into_iter()
        .collect();
    effective.sort();

    let mut overwrites = OverwriteSet::default();
    for row in rows.iter().filter(|r| r.channel_id == channel_id) {
        if row.allow {
            overwrites.allow.push(row.permission.clone());
        } else {
            overwrites.deny.push(row.permission.clone());
        }
    }
    overwrites.allow.sort();
    overwrites.deny.sort();

    Ok(RolePermissionsView {
        role_id: role_id.to_string(),
        role_name: role_name.to_string(),
        overwrites,
        inherited,
        effective,
    })
}

struct AllianceRoleRef {
    alliance_id: String,
    name: String,
}

/// The alliance role `role_id` names, if it is one: the base role of an
/// alliance this hub is in, or a live role of its shared list.
async fn resolve_alliance_role(
    db: &sqlx::PgPool,
    role_id: &str,
) -> Result<Option<AllianceRoleRef>, (StatusCode, String)> {
    let db_err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    if permissions::is_alliance_base_role_id(role_id) {
        let alliance_id = role_id["alleati-".len()..].to_string();
        let ours: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM alliances WHERE id = $1)")
            .bind(&alliance_id)
            .fetch_one(db)
            .await
            .map_err(db_err)?;
        return Ok(ours.then(|| AllianceRoleRef {
            alliance_id,
            name: "Alleati".to_string(),
        }));
    }
    let row: Option<(String, String)> = sqlx::query_as(
        "SELECT alliance_id, name FROM alliance_roles WHERE id = $1 AND NOT deleted",
    )
    .bind(role_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    Ok(row.map(|(alliance_id, name)| AllianceRoleRef { alliance_id, name }))
}

async fn alliance_role_view(
    db: &sqlx::PgPool,
    channel_id: &str,
    role_id: &str,
    role_name: &str,
) -> Result<RolePermissionsView, (StatusCode, String)> {
    let chain = permissions::ancestor_chain(db, channel_id).await?;
    let ancestors = &chain[..chain.len().saturating_sub(1)];
    let rows: Vec<permissions::OverwriteRow> = sqlx::query_as(
        "SELECT channel_id, role_id, permission, allow FROM channel_alliance_overwrites
         WHERE channel_id = ANY($1) AND role_id = $2",
    )
    .bind(&chain)
    .bind(role_id)
    .fetch_all(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let none = HashSet::new();
    let mut inherited: Vec<String> = permissions::fold_overwrites(&none, ancestors, &rows)
        .into_iter()
        .collect();
    inherited.sort();
    let mut effective: Vec<String> = permissions::fold_overwrites(&none, &chain, &rows)
        .into_iter()
        .collect();
    effective.sort();
    let mut overwrites = OverwriteSet::default();
    for row in rows.iter().filter(|r| r.channel_id == channel_id) {
        if row.allow {
            overwrites.allow.push(row.permission.clone());
        } else {
            overwrites.deny.push(row.permission.clone());
        }
    }
    overwrites.allow.sort();
    overwrites.deny.sort();
    Ok(RolePermissionsView {
        role_id: role_id.to_string(),
        role_name: role_name.to_string(),
        overwrites,
        inherited,
        effective,
    })
}

#[derive(serde::Serialize, serde::Deserialize)]
pub struct MyChannelPermissionsResponse {
    pub channel_id: String,
    /// The caller's resolved effective permission set on this channel
    /// (hub-wide baseline + ancestor-chain overwrite cascade), sorted.
    pub permissions: Vec<String>,
    /// Convenience flag: the owner short-circuits every permission check, so
    /// clients should treat everything as allowed when this is true. Was
    /// `is_admin` against the wildcard; ownership is a property now
    /// (permissions.md §1.1) and the field says which.
    pub is_owner: bool,
    /// Asked through an allied hub by a member of this one: they write here as
    /// themselves, so what is relayed for them is only reading and voice.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub member_of_owner: bool,
}

/// GET /channels/:id/my-permissions
///
/// The caller's own effective channel-scoped permissions. Deliberately NOT
/// gated on `manage_roles` — a member may always learn what they themselves
/// can do here. This is a UX/visibility endpoint (soundboard play button,
/// Permissions tab reachability, composer affordances); servers still
/// enforce the real checks per action.
pub async fn get_my_channel_permissions(
    State(state): State<Arc<AppState>>,
    user: ChannelCaller,
    Path(channel_id): Path<String>,
) -> Result<Json<MyChannelPermissionsResponse>, (StatusCode, String)> {
    require_channel_exists(&state.db, &channel_id).await?;

    let perms = user.channel_permissions(&state.db, &channel_id).await?;
    let is_owner = perms.is_owner;
    let mut permissions: Vec<String> = perms.effective.into_iter().collect();
    permissions.sort();
    let member_of_owner =
        user.visitor.is_some() && permissions::is_member(&state.db, &user.public_key).await?;
    if member_of_owner {
        // Voice is not relayed: they hold a session of their own there.
        permissions.retain(|p| p == permissions::MESSAGES_READ || p.starts_with("voice."));
    }

    Ok(Json(MyChannelPermissionsResponse {
        channel_id,
        permissions,
        is_owner,
        member_of_owner,
    }))
}

/// GET /channels/:id/permissions
pub async fn get_channel_permissions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(channel_id): Path<String>,
) -> Result<Json<ChannelPermissionsResponse>, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(CHANNELS_PERMISSIONS)?;

    require_channel_exists(&state.db, &channel_id).await?;

    let roles: Vec<RoleIdName> =
        sqlx::query_as("SELECT id, name FROM roles ORDER BY priority DESC")
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut out = Vec::with_capacity(roles.len());
    for role in roles {
        out.push(role_view(&state.db, &channel_id, &role.id, &role.name).await?);
    }

    let chain = permissions::ancestor_chain(&state.db, &channel_id).await?;
    let alliances: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT a.id, a.name FROM alliances a
         JOIN alliance_shared_channels s ON s.alliance_id = a.id
         WHERE s.channel_id = ANY($1) AND (s.channel_id = $2 OR s.include_descendants)
         ORDER BY a.name, a.id",
    )
    .bind(&chain)
    .bind(&channel_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let mut alliance_roles = Vec::new();
    for (alliance_id, alliance_name) in alliances {
        let base = permissions::alliance_base_role_id(&alliance_id);
        alliance_roles.push(AllianceRolePermissionsView {
            alliance_id: alliance_id.clone(),
            alliance_name: alliance_name.clone(),
            builtin: true,
            view: alliance_role_view(&state.db, &channel_id, &base, "Alleati").await?,
        });
        let named: Vec<(String, String)> = sqlx::query_as(
            "SELECT id, name FROM alliance_roles WHERE alliance_id = $1 AND NOT deleted
             ORDER BY name, id",
        )
        .bind(&alliance_id)
        .fetch_all(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        for (id, name) in named {
            alliance_roles.push(AllianceRolePermissionsView {
                alliance_id: alliance_id.clone(),
                alliance_name: alliance_name.clone(),
                builtin: false,
                view: alliance_role_view(&state.db, &channel_id, &id, &name).await?,
            });
        }
    }

    Ok(Json(ChannelPermissionsResponse {
        channel_id,
        roles: out,
        alliance_roles,
    }))
}

/// PUT /channels/:id/permissions/:role_id
pub async fn put_channel_permissions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, role_id)): Path<(String, String)>,
    Json(req): Json<OverwriteSet>,
) -> Result<Json<RolePermissionsView>, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(CHANNELS_PERMISSIONS)?;

    require_channel_exists(&state.db, &channel_id).await?;
    if let Some(ar) = resolve_alliance_role(&state.db, &role_id).await? {
        return put_alliance_overwrites(&state, &user, &perms, &channel_id, &role_id, ar, req)
            .await;
    }
    let (role_name, role_priority) = require_role(&state.db, &role_id).await?;

    // Priority guard (mirrors roles.rs assign/update/delete): a channel
    // manager cannot edit overwrites for a role at or above their own rank.
    if role_priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot edit permission overwrites for a role with priority >= your own".to_string(),
        ));
    }

    permissions::validate_channel_overwrite(
        req.allow.iter().chain(req.deny.iter()).map(String::as_str),
    )?;
    for p in &req.allow {
        if req.deny.contains(p) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("permission '{p}' cannot be both allowed and denied"),
            ));
        }
    }

    // The `admin` special case that used to live here is gone with the
    // string (permissions.md §1.6): there is no permission left that is
    // immune to a deny, and the subset check below is the only ceiling.

    // Self-grant guard: a caller can only allow permissions they themselves
    // effectively hold on this channel -- prevents delegating powers the
    // caller doesn't have. Denies are unrestricted (removing power is safe).
    if let Some(p) = perms.first_not_held(req.allow.iter().map(String::as_str)) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cannot grant permission '{p}' you do not hold on this channel"),
        ));
    }

    let before: Vec<(String, bool)> = sqlx::query_as(
        "SELECT permission, allow FROM channel_permission_overwrites
         WHERE channel_id = $1 AND role_id = $2",
    )
    .bind(&channel_id)
    .bind(&role_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let now = crate::auth::handlers::unix_timestamp();
    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query("DELETE FROM channel_permission_overwrites WHERE channel_id = $1 AND role_id = $2")
        .bind(&channel_id)
        .bind(&role_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    for p in &req.allow {
        sqlx::query(
            "INSERT INTO channel_permission_overwrites (channel_id, role_id, permission, allow, created_at)
             VALUES ($1, $2, $3, TRUE, $4)",
        )
        .bind(&channel_id)
        .bind(&role_id)
        .bind(p)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    for p in &req.deny {
        sqlx::query(
            "INSERT INTO channel_permission_overwrites (channel_id, role_id, permission, allow, created_at)
             VALUES ($1, $2, $3, FALSE, $4)",
        )
        .bind(&channel_id)
        .bind(&role_id)
        .bind(p)
        .bind(now)
        .execute(&mut *tx)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    {
        let state_c = state.clone();
        let ch = channel_id.clone();
        let rid = role_id.clone();
        let actor = user.public_key.clone();
        let before_map: HashMap<String, bool> = before.into_iter().collect();
        let after_map: HashMap<String, bool> = req
            .allow
            .iter()
            .map(|p| (p.clone(), true))
            .chain(req.deny.iter().map(|p| (p.clone(), false)))
            .collect();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "channel.permission_overwrite.set",
                Some(&actor),
                None,
                Some(&ch),
                serde_json::json!({
                    "channel_id": ch,
                    "role_id": rid,
                    "before": before_map,
                    "after": after_map,
                }),
            )
            .await;
        });
    }

    let view = role_view(&state.db, &channel_id, &role_id, &role_name).await?;
    let holders = state.role_holders(&role_id).await;
    state.recheck_access_of(holders).await;
    Ok(Json(view))
}

/// DELETE /channels/:id/permissions/:role_id
pub async fn delete_channel_permissions(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((channel_id, role_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::channel_permissions(&state.db, &user.public_key, &channel_id).await?;
    perms.require(CHANNELS_PERMISSIONS)?;

    require_channel_exists(&state.db, &channel_id).await?;
    if resolve_alliance_role(&state.db, &role_id).await?.is_some() {
        sqlx::query(
            "DELETE FROM channel_alliance_overwrites WHERE channel_id = $1 AND role_id = $2",
        )
        .bind(&channel_id)
        .bind(&role_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        return Ok(StatusCode::NO_CONTENT);
    }
    let (_, role_priority) = require_role(&state.db, &role_id).await?;

    // Priority guard: can't clear overwrites for a role at or above the
    // caller's own rank either.
    if role_priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot clear permission overwrites for a role with priority >= your own".to_string(),
        ));
    }

    let before: Vec<(String, bool)> = sqlx::query_as(
        "SELECT permission, allow FROM channel_permission_overwrites
         WHERE channel_id = $1 AND role_id = $2",
    )
    .bind(&channel_id)
    .bind(&role_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query("DELETE FROM channel_permission_overwrites WHERE channel_id = $1 AND role_id = $2")
        .bind(&channel_id)
        .bind(&role_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    {
        let state_c = state.clone();
        let ch = channel_id.clone();
        let rid = role_id.clone();
        let actor = user.public_key.clone();
        let before_map: HashMap<String, bool> = before.into_iter().collect();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "channel.permission_overwrite.cleared",
                Some(&actor),
                None,
                Some(&ch),
                serde_json::json!({
                    "channel_id": ch,
                    "role_id": rid,
                    "before": before_map,
                }),
            )
            .await;
        });
    }

    let holders = state.role_holders(&role_id).await;
    state.recheck_access_of(holders).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `PUT /channels/:id/permissions/:role_id` for an alliance role: what this
/// channel grants the role. Only channel-scoped permissions, and never a ban;
/// the rest is the caller's own ceiling, as for any role.
async fn put_alliance_overwrites(
    state: &Arc<AppState>,
    user: &AuthUser,
    perms: &permissions::UserPermissions,
    channel_id: &str,
    role_id: &str,
    role: AllianceRoleRef,
    req: OverwriteSet,
) -> Result<Json<RolePermissionsView>, (StatusCode, String)> {
    let db_err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    permissions::validate_alliance_overwrite(
        req.allow.iter().chain(req.deny.iter()).map(String::as_str),
    )?;
    for p in &req.allow {
        if req.deny.contains(p) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("permission '{p}' cannot be both allowed and denied"),
            ));
        }
    }
    if let Some(p) = perms.first_not_held(req.allow.iter().map(String::as_str)) {
        return Err((
            StatusCode::FORBIDDEN,
            format!("Cannot grant permission '{p}' you do not hold on this channel"),
        ));
    }

    let now = crate::auth::handlers::unix_timestamp();
    let mut tx = state.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM channel_alliance_overwrites WHERE channel_id = $1 AND role_id = $2")
        .bind(channel_id)
        .bind(role_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for (list, allow) in [(&req.allow, true), (&req.deny, false)] {
        for p in list {
            sqlx::query(
                "INSERT INTO channel_alliance_overwrites
                     (channel_id, alliance_id, role_id, permission, allow, created_at)
                 VALUES ($1, $2, $3, $4, $5, $6)",
            )
            .bind(channel_id)
            .bind(&role.alliance_id)
            .bind(role_id)
            .bind(p)
            .bind(allow)
            .bind(now)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
    }
    tx.commit().await.map_err(db_err)?;

    {
        let state_c = state.clone();
        let ch = channel_id.to_string();
        let rid = role_id.to_string();
        let actor = user.public_key.clone();
        let after: HashMap<String, bool> = req
            .allow
            .iter()
            .map(|p| (p.clone(), true))
            .chain(req.deny.iter().map(|p| (p.clone(), false)))
            .collect();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "channel.permission_overwrite.set",
                Some(&actor),
                None,
                Some(&ch),
                serde_json::json!({
                    "channel_id": ch,
                    "role_id": rid,
                    "alliance_id": role.alliance_id,
                    "after": after,
                }),
            )
            .await;
        });
    }

    Ok(Json(
        alliance_role_view(&state.db, channel_id, role_id, &role.name).await?,
    ))
}
