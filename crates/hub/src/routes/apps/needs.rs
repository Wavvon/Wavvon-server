//! What a program says it needs, and the admin's one-click grant.
//!
//! The declaration (`needs` on `PUT /me/app/profile`) grants nothing: the only
//! thing that grants is a role, as for any member (decisions.md, "A program
//! says what it needs; the admin grants it in one click"). What the admin's
//! click does is the ordinary role work, done for them: the first time it
//! creates a role named after the program and assigns it, and from then on it
//! adds the permission to that role, as a channel overwrite where the entry
//! names a channel. The role is a plain role afterwards, editable in Roles.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::PgConnection;
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, ROLES_MANAGE};
use crate::routes::app_models::AppNeed;
use crate::state::AppState;

/// More than this is a catalogue dump, not a list an admin can read.
const MAX_NEEDS: usize = 64;

type ApiError = (StatusCode, String);

fn db_err(e: sqlx::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// A declared need and whether the program already holds it through its roles.
#[derive(Serialize, Clone, Debug)]
pub struct NeedStatus {
    pub permission: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_name: Option<String>,
    pub held: bool,
}

/// Checks a declared list before anything is written: known permissions
/// (400), a channel only on a permission that has a channel dimension, and
/// only a channel that exists. Duplicates collapse, keeping the first.
pub(super) async fn validate_needs(
    db: &sqlx::PgPool,
    needs: &[AppNeed],
) -> Result<Vec<AppNeed>, ApiError> {
    permissions::validate_permissions(needs.iter().map(|n| n.permission.as_str()))?;

    let mut out: Vec<AppNeed> = Vec::new();
    for need in needs {
        let channel = need.channel_id.clone().filter(|c| !c.is_empty());
        if let Some(ch) = channel.as_deref() {
            permissions::validate_channel_overwrite([need.permission.as_str()])?;
            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)")
                    .bind(ch)
                    .fetch_one(db)
                    .await
                    .map_err(db_err)?;
            if !exists {
                return Err((StatusCode::BAD_REQUEST, format!("unknown channel: {ch}")));
            }
        }
        let entry = AppNeed {
            permission: need.permission.clone(),
            channel_id: channel,
        };
        if !out.contains(&entry) {
            out.push(entry);
        }
    }
    if out.len() > MAX_NEEDS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("at most {MAX_NEEDS} needs may be declared"),
        ));
    }
    Ok(out)
}

pub(super) async fn replace_needs(
    conn: &mut PgConnection,
    pubkey: &str,
    needs: &[AppNeed],
) -> Result<(), ApiError> {
    sqlx::query("DELETE FROM app_needs WHERE app_pubkey = $1")
        .bind(pubkey)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    for (i, need) in needs.iter().enumerate() {
        sqlx::query(
            "INSERT INTO app_needs (app_pubkey, permission, channel_id, position)
             VALUES ($1, $2, $3, $4)",
        )
        .bind(pubkey)
        .bind(&need.permission)
        .bind(need.channel_id.as_deref().unwrap_or(""))
        .bind(i as i32)
        .execute(&mut *conn)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}

/// The program's declared needs in declaration order, each with whether its
/// roles already give it that. A need naming a channel that has since been
/// deleted is moot and left out.
pub(super) async fn need_statuses(
    db: &sqlx::PgPool,
    pubkey: &str,
) -> Result<Vec<NeedStatus>, ApiError> {
    let rows: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT n.permission, n.channel_id, c.name
         FROM app_needs n LEFT JOIN channels c ON c.id = n.channel_id
         WHERE n.app_pubkey = $1 ORDER BY n.position",
    )
    .bind(pubkey)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    if rows.is_empty() {
        return Ok(Vec::new());
    }

    let hub_wide = permissions::user_permissions(db, pubkey).await?;
    let mut out = Vec::with_capacity(rows.len());
    for (permission, channel_id, channel_name) in rows {
        if channel_id.is_empty() {
            let held = hub_wide.has(&permission);
            out.push(NeedStatus {
                permission,
                channel_id: None,
                channel_name: None,
                held,
            });
        } else if channel_name.is_some() {
            let held = permissions::channel_permissions(db, pubkey, &channel_id)
                .await?
                .has(&permission);
            out.push(NeedStatus {
                permission,
                channel_id: Some(channel_id),
                channel_name,
                held,
            });
        }
    }
    Ok(out)
}

#[derive(Serialize)]
pub struct RoleRef {
    pub id: String,
    pub name: String,
}

#[derive(Serialize)]
pub struct AddedBy {
    pub pubkey: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
}

#[derive(Serialize)]
pub struct AdminCommand {
    pub name: String,
    pub description: String,
}

/// One program as the admin page shows it.
#[derive(Serialize)]
pub struct AdminAppEntry {
    pub pubkey: String,
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    pub commands: Vec<AdminCommand>,
    /// The role the grant action made for this program, if it has.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub role: Option<RoleRef>,
    /// Every role the program holds, its own included.
    pub roles: Vec<RoleRef>,
    /// The identity that made the invite bound to this program's key.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub added_by: Option<AddedBy>,
    pub added_at: i64,
    pub needs: Vec<NeedStatus>,
}

async fn admin_entry(state: &AppState, pubkey: &str) -> Result<AdminAppEntry, ApiError> {
    let profile: (String, Option<String>, Option<String>) =
        sqlx::query_as("SELECT name, avatar_url, description FROM app_profiles WHERE pubkey = $1")
            .bind(pubkey)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .ok_or((StatusCode::NOT_FOUND, "No such program".to_string()))?;

    let commands: Vec<(String, String)> = sqlx::query_as(
        "SELECT name, description FROM app_commands WHERE pubkey = $1 ORDER BY name",
    )
    .bind(pubkey)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let own_role: Option<(String, String)> = sqlx::query_as(
        "SELECT r.id, r.name FROM app_roles a JOIN roles r ON r.id = a.role_id
         WHERE a.app_pubkey = $1",
    )
    .bind(pubkey)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT r.id, r.name FROM roles r JOIN user_roles ur ON ur.role_id = r.id
         WHERE ur.user_public_key = $1 ORDER BY r.priority DESC, r.name",
    )
    .bind(pubkey)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;

    let added_at: i64 = sqlx::query_scalar("SELECT first_seen_at FROM users WHERE public_key = $1")
        .bind(pubkey)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .unwrap_or(0);

    let added_by: Option<(String, Option<String>)> = sqlx::query_as(
        "SELECT i.created_by, u.display_name FROM invites i
         LEFT JOIN users u ON u.public_key = i.created_by
         WHERE i.bound_pubkey = $1 ORDER BY i.created_at DESC LIMIT 1",
    )
    .bind(pubkey)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;

    Ok(AdminAppEntry {
        pubkey: pubkey.to_string(),
        name: profile.0,
        avatar_url: profile.1,
        description: profile.2,
        commands: commands
            .into_iter()
            .map(|(name, description)| AdminCommand { name, description })
            .collect(),
        role: own_role.map(|(id, name)| RoleRef { id, name }),
        roles: roles
            .into_iter()
            .map(|(id, name)| RoleRef { id, name })
            .collect(),
        added_by: added_by.map(|(pubkey, display_name)| AddedBy {
            pubkey,
            display_name,
        }),
        added_at,
        needs: need_statuses(&state.db, pubkey).await?,
    })
}

/// GET /admin/apps — every program on the hub with what it needs. Gated on
/// `roles.manage`, the permission that lets the admin act on what they see.
pub async fn admin_list_apps(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<AdminAppEntry>>, ApiError> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let pubkeys: Vec<String> =
        sqlx::query_scalar("SELECT pubkey FROM app_profiles ORDER BY name, pubkey")
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    let mut out = Vec::with_capacity(pubkeys.len());
    for pk in pubkeys {
        out.push(admin_entry(&state, &pk).await?);
    }
    Ok(Json(out))
}

#[derive(Deserialize)]
pub struct GrantNeedRequest {
    pub permission: String,
    #[serde(default)]
    pub channel_id: Option<String>,
}

/// POST /admin/apps/{pubkey}/needs/grant — grant one declared need.
pub async fn grant_need(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(pubkey): Path<String>,
    Json(req): Json<GrantNeedRequest>,
) -> Result<Json<AdminAppEntry>, ApiError> {
    let channel = req.channel_id.filter(|c| !c.is_empty());
    grant(&state, &user, &pubkey, Some((req.permission, channel))).await
}

/// POST /admin/apps/{pubkey}/needs/grant-all — grant every declared need the
/// program does not hold yet.
pub async fn grant_all_needs(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(pubkey): Path<String>,
) -> Result<Json<AdminAppEntry>, ApiError> {
    grant(&state, &user, &pubkey, None).await
}

async fn grant(
    state: &Arc<AppState>,
    user: &AuthUser,
    pubkey: &str,
    only: Option<(String, Option<String>)>,
) -> Result<Json<AdminAppEntry>, ApiError> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let name: String = sqlx::query_scalar("SELECT name FROM app_profiles WHERE pubkey = $1")
        .bind(pubkey)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or((StatusCode::NOT_FOUND, "No such program".to_string()))?;

    let declared = need_statuses(&state.db, pubkey).await?;
    let targets: Vec<&NeedStatus> = match &only {
        Some((permission, channel)) => {
            let hit = declared
                .iter()
                .find(|n| n.permission == *permission && n.channel_id == *channel)
                .ok_or((
                    StatusCode::BAD_REQUEST,
                    "The program has not declared that need".to_string(),
                ))?;
            vec![hit]
        }
        None => declared.iter().collect(),
    };
    let missing: Vec<&NeedStatus> = targets.into_iter().filter(|n| !n.held).collect();
    if missing.is_empty() {
        return Ok(Json(admin_entry(state, pubkey).await?));
    }

    // The escalation ceiling of permissions.md §1.6: an admin hands out only
    // what they hold themselves, here or in the named channel.
    for need in &missing {
        match need.channel_id.as_deref() {
            None => perms.require_can_grant([need.permission.as_str()])?,
            Some(ch) => {
                let held_here =
                    permissions::channel_permissions(&state.db, &user.public_key, ch).await?;
                if held_here
                    .first_not_held([need.permission.as_str()])
                    .is_some()
                {
                    return Err((
                        StatusCode::FORBIDDEN,
                        format!(
                            "Cannot grant permission '{}' you do not hold on this channel",
                            need.permission
                        ),
                    ));
                }
            }
        }
    }

    // Rank guard shared with create_role and assign_role: the role is made
    // beneath the admin's own rank.
    if perms.max_priority <= 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot create role with priority >= your own".to_string(),
        ));
    }

    let mut tx = state.db.begin().await.map_err(db_err)?;
    let existing: Option<(String, i64)> = sqlx::query_as(
        "SELECT r.id, r.priority FROM app_roles a JOIN roles r ON r.id = a.role_id
         WHERE a.app_pubkey = $1",
    )
    .bind(pubkey)
    .fetch_optional(&mut *tx)
    .await
    .map_err(db_err)?;

    let role_id = match existing {
        Some((id, priority)) => {
            if priority >= perms.max_priority {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Cannot edit a role with priority >= your own".to_string(),
                ));
            }
            id
        }
        None => {
            let id = Uuid::new_v4().to_string();
            let taken: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM roles WHERE name = $1)")
                    .bind(&name)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(db_err)?;
            let role_name = if taken {
                format!("{name} ({})", &pubkey[..pubkey.len().min(6)])
            } else {
                name.clone()
            };
            sqlx::query(
                "INSERT INTO roles (id, name, priority, display_separately, created_at)
                 VALUES ($1, $2, 0, FALSE, $3)",
            )
            .bind(&id)
            .bind(&role_name)
            .bind(crate::auth::handlers::unix_timestamp())
            .execute(&mut *tx)
            .await
            .map_err(|e| {
                if matches!(&e, sqlx::Error::Database(d) if d.code().is_some_and(|c| c == "23505"))
                {
                    (
                        StatusCode::CONFLICT,
                        format!("Role '{role_name}' already exists"),
                    )
                } else {
                    db_err(e)
                }
            })?;
            sqlx::query("INSERT INTO app_roles (app_pubkey, role_id) VALUES ($1, $2)")
                .bind(pubkey)
                .bind(&id)
                .execute(&mut *tx)
                .await
                .map_err(db_err)?;
            id
        }
    };

    sqlx::query(
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ($1, $2, $3)
         ON CONFLICT (user_public_key, role_id) DO NOTHING",
    )
    .bind(pubkey)
    .bind(&role_id)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;

    let mut seen: HashSet<(&str, &str)> = HashSet::new();
    for need in &missing {
        let channel = need.channel_id.as_deref().unwrap_or("");
        if !seen.insert((need.permission.as_str(), channel)) {
            continue;
        }
        if channel.is_empty() {
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)
                 ON CONFLICT DO NOTHING",
            )
            .bind(&role_id)
            .bind(&need.permission)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        } else {
            sqlx::query(
                "INSERT INTO channel_permission_overwrites
                    (channel_id, role_id, permission, allow, created_at)
                 VALUES ($1, $2, $3, TRUE, $4)
                 ON CONFLICT (channel_id, role_id, permission) DO UPDATE SET allow = TRUE",
            )
            .bind(channel)
            .bind(&role_id)
            .bind(&need.permission)
            .bind(crate::auth::handlers::unix_timestamp())
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
        }
    }
    tx.commit().await.map_err(db_err)?;

    state
        .recheck_access_of(Some(vec![pubkey.to_string()]))
        .await;
    crate::routes::roles::announce_roles_updated(&state);
    Ok(Json(admin_entry(state, pubkey).await?))
}
