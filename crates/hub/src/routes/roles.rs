use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, ROLES_MANAGE};
use crate::routes::role_models::{
    is_valid_color, is_valid_icon, CreateRoleRequest, RoleResponse, UpdateRoleRequest,
};
use crate::state::AppState;

pub async fn list_roles(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Result<Json<Vec<RoleResponse>>, (StatusCode, String)> {
    let roles = sqlx::query_as::<_, RoleRow>(
        "SELECT id, name, priority, display_separately, mentionable, created_at, color, icon, category_id, talk_power
         FROM roles ORDER BY priority DESC",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut result = Vec::new();
    for role in roles {
        let perms = role_permissions(&state.db, &role.id).await?;
        result.push(RoleResponse {
            id: role.id,
            name: role.name,
            permissions: perms,
            priority: role.priority,
            display_separately: role.display_separately,
            mentionable: role.mentionable,
            created_at: role.created_at,
            color: role.color,
            icon: role.icon,
            category_id: role.category_id,
            talk_power: role.talk_power,
        });
    }

    Ok(Json(result))
}

/// Validates the optional color/icon/category_id triple shared by role
/// create and update requests. Returns 400 with a descriptive message on
/// failure.
async fn validate_appearance(
    db: &sqlx::PgPool,
    color: Option<&str>,
    icon: Option<&str>,
    category_id: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    if let Some(c) = color {
        if !is_valid_color(c) {
            return Err((
                StatusCode::BAD_REQUEST,
                "color must match ^#[0-9a-fA-F]{6}$".to_string(),
            ));
        }
    }
    if let Some(i) = icon {
        if !is_valid_icon(i) {
            return Err((
                StatusCode::BAD_REQUEST,
                "icon must be a single emoji grapheme, max 16 bytes, no whitespace/control chars"
                    .to_string(),
            ));
        }
    }
    if let Some(cat_id) = category_id {
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM role_categories WHERE id = $1)")
                .bind(cat_id)
                .fetch_one(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if !exists {
            return Err((
                StatusCode::BAD_REQUEST,
                "category_id does not reference an existing category".to_string(),
            ));
        }
    }
    Ok(())
}

pub async fn create_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<RoleResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    if req.priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot create role with priority >= your own".to_string(),
        ));
    }

    let name = crate::routes::input::clean_name(&req.name, "Role name")?;
    permissions::validate_permissions(req.permissions.iter().map(String::as_str))?;
    perms.require_can_grant(req.permissions.iter().map(String::as_str))?;

    crate::routes::input::require_talk_power(req.talk_power, "talk_power")?;

    validate_appearance(
        &state.db,
        req.color.as_deref(),
        req.icon.as_deref(),
        req.category_id.as_deref(),
    )
    .await?;

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO roles (id, name, priority, display_separately, created_at, color, icon, category_id, mentionable, talk_power)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)",
    )
        .bind(&id)
        .bind(&name)
        .bind(req.priority)
        .bind(req.display_separately)
        .bind(now)
        .bind(&req.color)
        .bind(&req.icon)
        .bind(&req.category_id)
        .bind(req.mentionable)
        .bind(req.talk_power)
        .execute(&state.db)
        .await
        .map_err(|e| {
            if matches!(&e, sqlx::Error::Database(dbe) if dbe.code().is_some_and(|c| c == "23505")) {
                (StatusCode::CONFLICT, format!("Role '{name}' already exists"))
            } else {
                (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
            }
        })?;

    for perm in &req.permissions {
        sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)")
            .bind(&id)
            .bind(perm)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    announce_roles_updated(&state);
    Ok((
        StatusCode::CREATED,
        Json(RoleResponse {
            id,
            name,
            permissions: req.permissions,
            priority: req.priority,
            display_separately: req.display_separately,
            mentionable: req.mentionable,
            created_at: now,
            color: req.color,
            icon: req.icon,
            category_id: req.category_id,
            talk_power: req.talk_power,
        }),
    ))
}

pub async fn update_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(role_id): Path<String>,
    Json(req): Json<UpdateRoleRequest>,
) -> Result<Json<RoleResponse>, (StatusCode, String)> {
    // @everyone's permissions are the hub's floor and an admin must be able
    // to tune them; its identity (name, priority, look) stays fixed.
    if role_id == "builtin-everyone" {
        let only_permissions = req.name.is_none()
            && req.priority.is_none()
            && req.display_separately.is_none()
            && req.mentionable.is_none()
            && req.talk_power.is_none()
            && req.color.is_none()
            && req.icon.is_none()
            && req.category_id.is_none();
        if !only_permissions {
            return Err((
                StatusCode::FORBIDDEN,
                "Only the permissions of the everyone role can be changed".to_string(),
            ));
        }
    } else {
        require_not_builtin(&role_id)?;
    }

    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;
    let new_name = req
        .name
        .as_deref()
        .map(|n| crate::routes::input::clean_name(n, "Role name"))
        .transpose()?;

    let existing = get_role(&state.db, &role_id).await?;
    if existing.priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot modify role with priority >= your own".to_string(),
        ));
    }

    if let Some(ref new_perms) = req.permissions {
        permissions::validate_permissions(new_perms.iter().map(String::as_str))?;
        // What the role already carries is not being granted by this editor.
        let held = role_permissions(&state.db, &role_id).await?;
        perms.require_can_grant(
            new_perms
                .iter()
                .filter(|p| !held.contains(p))
                .map(String::as_str),
        )?;
    }

    if let Some(talk_power) = req.talk_power {
        crate::routes::input::require_talk_power(talk_power, "talk_power")?;
    }

    let appearance_touched = req.color.is_some() || req.icon.is_some() || req.category_id.is_some();

    validate_appearance(
        &state.db,
        req.color.as_ref().and_then(|c| c.as_deref()),
        req.icon.as_ref().and_then(|i| i.as_deref()),
        req.category_id.as_ref().and_then(|c| c.as_deref()),
    )
    .await?;

    if let Some(new_priority) = req.priority {
        if new_priority >= perms.max_priority {
            return Err((
                StatusCode::FORBIDDEN,
                "Cannot set priority >= your own".to_string(),
            ));
        }
        sqlx::query("UPDATE roles SET priority = $1 WHERE id = $2")
            .bind(new_priority)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(ref name) = new_name {
        sqlx::query("UPDATE roles SET name = $1 WHERE id = $2")
            .bind(name)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(ref new_perms) = req.permissions {
        sqlx::query("DELETE FROM role_permissions WHERE role_id = $1")
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        for perm in new_perms {
            sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, $2)")
                .bind(&role_id)
                .bind(perm)
                .execute(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
        let holders = state.role_holders(&role_id).await;
        state.recheck_access_of(holders).await;
    }

    if let Some(flag) = req.display_separately {
        sqlx::query("UPDATE roles SET display_separately = $1 WHERE id = $2")
            .bind(flag)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(flag) = req.mentionable {
        sqlx::query("UPDATE roles SET mentionable = $1 WHERE id = $2")
            .bind(flag)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(talk_power) = req.talk_power {
        sqlx::query("UPDATE roles SET talk_power = $1 WHERE id = $2")
            .bind(talk_power)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(color) = req.color {
        sqlx::query("UPDATE roles SET color = $1 WHERE id = $2")
            .bind(&color)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(icon) = req.icon {
        sqlx::query("UPDATE roles SET icon = $1 WHERE id = $2")
            .bind(&icon)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if let Some(category_id) = req.category_id {
        sqlx::query("UPDATE roles SET category_id = $1 WHERE id = $2")
            .bind(&category_id)
            .bind(&role_id)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    let updated = get_role(&state.db, &role_id).await?;
    let role_perms = role_permissions(&state.db, &role_id).await?;

    if appearance_touched {
        let state_c = state.clone();
        let actor = user.public_key.clone();
        let rid = role_id.clone();
        let color = updated.color.clone();
        let icon = updated.icon.clone();
        let category_id = updated.category_id.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "role.appearance_updated",
                Some(&actor),
                None,
                None,
                serde_json::json!({
                    "role_id": rid,
                    "color": color,
                    "icon": icon,
                    "category_id": category_id,
                }),
            )
            .await;
        });
    }

    announce_roles_updated(&state);
    Ok(Json(RoleResponse {
        id: updated.id,
        name: updated.name,
        permissions: role_perms,
        priority: updated.priority,
        display_separately: updated.display_separately,
        mentionable: updated.mentionable,
        created_at: updated.created_at,
        color: updated.color,
        icon: updated.icon,
        category_id: updated.category_id,
        talk_power: updated.talk_power,
    }))
}

/// Every reference to a role first, then the role. Shared with the exit
/// cleanup, which removes the role made for a program that leaves.
pub(crate) async fn delete_role_rows(
    conn: &mut sqlx::PgConnection,
    role_id: &str,
) -> Result<(), sqlx::Error> {
    for sql in [
        "UPDATE invites SET grant_role_id = NULL WHERE grant_role_id = $1",
        "UPDATE hub_settings SET value = '' WHERE key = 'default_invite_role_id' AND value = $1",
        "DELETE FROM user_roles WHERE role_id = $1",
        "DELETE FROM role_permissions WHERE role_id = $1",
        "DELETE FROM roles WHERE id = $1",
    ] {
        sqlx::query(sql).bind(role_id).execute(&mut *conn).await?;
    }
    Ok(())
}

pub async fn delete_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(role_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_not_builtin(&role_id)?;

    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let existing = get_role(&state.db, &role_id).await?;
    if existing.priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot delete role with priority >= your own".to_string(),
        ));
    }

    // One transaction, and every reference first: `invites.grant_role_id`
    // has no ON DELETE, so an invite that ever granted this role -- even a
    // spent one -- used to fail the last statement after the role had
    // already been stripped from every member. The default invite role is a
    // setting rather than a foreign key, and would otherwise go on naming a
    // role that no longer exists.
    let db_err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    let holders = state.role_holders(&role_id).await;
    let mut tx = state.db.begin().await.map_err(db_err)?;
    delete_role_rows(&mut tx, &role_id).await.map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    state.recheck_access_of(holders).await;
    announce_roles_updated(&state);

    Ok(StatusCode::NO_CONTENT)
}

pub async fn assign_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((public_key, role_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;
    crate::routes::input::require_known_user(&state.db, &public_key).await?;

    let role = get_role(&state.db, &role_id).await?;
    if role.priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot assign role with priority >= your own".to_string(),
        ));
    }

    // The other half of the escalation the priority guard above does not
    // cover: a role *beneath* your rank can still carry permissions above it,
    // and handing it to yourself is one call. Assigning is granting.
    let carried = role_permissions(&state.db, &role_id).await?;
    perms.require_can_grant(carried.iter().map(String::as_str))?;

    let now = crate::auth::handlers::unix_timestamp();
    let inserted = sqlx::query(
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ($1, $2, $3)
         ON CONFLICT (user_public_key, role_id) DO NOTHING",
    )
    .bind(&public_key)
    .bind(&role_id)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if inserted.rows_affected() > 0 {
        announce_roles_updated(&state);
        crate::apps::events::publish_hub_event(
            &state,
            "role.assigned",
            Some(&user.public_key),
            Some(&public_key),
            None,
            serde_json::json!({ "role_id": role_id, "role_name": role.name }),
        )
        .await;
    }

    Ok(StatusCode::OK)
}

pub async fn remove_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((public_key, role_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    if role_id == "builtin-everyone" {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot remove the everyone role".to_string(),
        ));
    }

    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let role = get_role(&state.db, &role_id).await?;
    if role.priority >= perms.max_priority {
        return Err((
            StatusCode::FORBIDDEN,
            "Cannot remove role with priority >= your own".to_string(),
        ));
    }

    // The role's rank was checked, the member's was not: a low role could be
    // stripped from someone who outranks the caller. Your own roles stay
    // yours to drop.
    if public_key != user.public_key {
        let target = permissions::user_permissions(&state.db, &public_key).await?;
        if target.max_priority >= perms.max_priority {
            return Err((
                StatusCode::FORBIDDEN,
                "Cannot remove roles from a member ranked at or above you".to_string(),
            ));
        }
    }

    // Prevent removing the last owner
    if role_id == "builtin-owner" {
        let owner_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*) FROM user_roles WHERE role_id = 'builtin-owner'")
                .fetch_one(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if owner_count <= 1 {
            return Err((
                StatusCode::FORBIDDEN,
                "Cannot remove the last owner".to_string(),
            ));
        }
    }

    let removed = sqlx::query("DELETE FROM user_roles WHERE user_public_key = $1 AND role_id = $2")
        .bind(&public_key)
        .bind(&role_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Access narrowed: the open socket has to compute it again.
    state.close_sessions_of(&public_key).await;

    if removed.rows_affected() > 0 {
        announce_roles_updated(&state);
        crate::apps::events::publish_hub_event(
            &state,
            "role.unassigned",
            Some(&user.public_key),
            Some(&public_key),
            None,
            serde_json::json!({ "role_id": role_id, "role_name": role.name }),
        )
        .await;
    }

    Ok(StatusCode::OK)
}

pub async fn get_user_roles(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
    Path(public_key): Path<String>,
) -> Result<Json<Vec<RoleResponse>>, (StatusCode, String)> {
    fetch_user_roles_response(&state.db, &public_key)
        .await
        .map(Json)
}

pub async fn list_role_members(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(role_id): Path<String>,
) -> Result<Json<Vec<String>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let members: Vec<String> =
        sqlx::query_scalar("SELECT user_public_key FROM member_roles WHERE role_id = $1")
            .bind(&role_id)
            .fetch_all(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(members))
}

// Helpers

#[derive(serde::Deserialize)]
pub struct RoleOrderRequest {
    /// Every role the caller may move, highest first.
    pub role_ids: Vec<String>,
}

/// PUT /roles/order — reorder roles in one call (Wavvon-clients#286).
///
/// The list must name exactly the roles the caller may move: every role but
/// the built-ins below their own highest priority. Those roles keep the
/// priorities they had between them, handed out again in the new order, so
/// nothing can be raised to or above the caller and the roles above stay
/// where they are. One transaction: a renumbering by per-role PATCHes could
/// half-apply.
pub async fn reorder_roles(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<RoleOrderRequest>,
) -> Result<Json<Vec<RoleResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(ROLES_MANAGE)?;

    let mut tx = state
        .db
        .begin()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // `everyone` moves like any other role (`roles.order.everyone`), so a
    // role can sit below it. A request that leaves it out, as a client from
    // before that capability does, keeps it where it is.
    let with_everyone = req.role_ids.iter().any(|id| id == "builtin-everyone");
    let movable: Vec<(String, i64)> = sqlx::query_as(
        "SELECT id, priority FROM roles
         WHERE priority < $1 AND id <> 'builtin-owner'
           AND ($2 OR id <> 'builtin-everyone')
         ORDER BY priority DESC
         FOR UPDATE",
    )
    .bind(perms.max_priority)
    .bind(with_everyone)
    .fetch_all(&mut *tx)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut wanted: Vec<&str> = req.role_ids.iter().map(String::as_str).collect();
    let mut have: Vec<&str> = movable.iter().map(|(id, _)| id.as_str()).collect();
    wanted.sort_unstable();
    have.sort_unstable();
    if wanted != have {
        return Err((
            StatusCode::BAD_REQUEST,
            "role_ids must list exactly the roles below your own, each once".to_string(),
        ));
    }

    for (id, priority) in req.role_ids.iter().zip(strictly_descending(&movable)) {
        sqlx::query("UPDATE roles SET priority = $1 WHERE id = $2")
            .bind(priority)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    tx.commit()
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    announce_roles_updated(&state);

    list_roles(State(state), user).await
}

/// Tells every connected client that roles changed (the list, or who holds
/// one), so a member's own roles and the composer's `@role` list do not wait
/// for a reload.
pub(crate) fn announce_roles_updated(state: &AppState) {
    let json: Arc<str> = Arc::from(
        serde_json::to_string(&crate::routes::chat_models::WsServerMessage::RolesUpdated)
            .unwrap()
            .as_str(),
    );
    let _ = state
        .chat_tx
        .send((crate::routes::chat_models::ChatEvent::RolesUpdated, json));
}

/// The priorities `roles` already hold (highest first), nudged down where two
/// are equal: two roles at one priority have no order between them, and the
/// one the admin put first must end up above.
fn strictly_descending(roles: &[(String, i64)]) -> Vec<i64> {
    let mut out: Vec<i64> = Vec::with_capacity(roles.len());
    for (_, p) in roles {
        let next = match out.last() {
            Some(&prev) if *p >= prev => prev - 1,
            _ => *p,
        };
        out.push(next);
    }
    out
}

fn require_not_builtin(role_id: &str) -> Result<(), (StatusCode, String)> {
    if role_id == "builtin-owner" || role_id == "builtin-everyone" {
        Err((
            StatusCode::FORBIDDEN,
            "Cannot modify built-in roles".to_string(),
        ))
    } else {
        Ok(())
    }
}

async fn get_role(db: &sqlx::PgPool, role_id: &str) -> Result<RoleRow, (StatusCode, String)> {
    sqlx::query_as::<_, RoleRow>(
        "SELECT id, name, priority, display_separately, mentionable, created_at, color, icon, category_id, talk_power
         FROM roles WHERE id = $1",
    )
    .bind(role_id)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Role not found".to_string()))
}

async fn role_permissions(
    db: &sqlx::PgPool,
    role_id: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
        .bind(role_id)
        .fetch_all(db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

async fn fetch_user_roles_response(
    db: &sqlx::PgPool,
    public_key: &str,
) -> Result<Vec<RoleResponse>, (StatusCode, String)> {
    let roles = sqlx::query_as::<_, RoleRow>(
        "SELECT r.id, r.name, r.priority, r.display_separately, r.mentionable, r.created_at,
                r.color, r.icon, r.category_id, r.talk_power
         FROM roles r
         INNER JOIN member_roles ur ON r.id = ur.role_id
         WHERE ur.user_public_key = $1
         ORDER BY r.priority DESC",
    )
    .bind(public_key)
    .fetch_all(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let mut result = Vec::new();
    for role in roles {
        let perms = role_permissions(db, &role.id).await?;
        result.push(RoleResponse {
            id: role.id,
            name: role.name,
            permissions: perms,
            priority: role.priority,
            display_separately: role.display_separately,
            mentionable: role.mentionable,
            created_at: role.created_at,
            color: role.color,
            icon: role.icon,
            category_id: role.category_id,
            talk_power: role.talk_power,
        });
    }
    Ok(result)
}

#[derive(sqlx::FromRow, Clone)]
struct RoleRow {
    id: String,
    name: String,
    priority: i64,
    display_separately: bool,
    mentionable: bool,
    created_at: i64,
    color: Option<String>,
    icon: Option<String>,
    category_id: Option<String>,
    talk_power: i64,
}
