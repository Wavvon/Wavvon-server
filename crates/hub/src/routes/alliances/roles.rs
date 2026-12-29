//! Alliance roles (decisions.md, "Alliance roles: names shared, holders
//! vouched by their hub, powers set by the channel's owner").
//!
//! Three separate owners, kept apart on purpose:
//!
//! - **The names belong to the alliance.** One list, replicated to every member
//!   hub, edited by whoever manages the alliance on any of them. Last write
//!   wins, and a removal is a tombstone so a hub that missed it cannot bring
//!   the role back.
//! - **Who holds a role is the holder's home hub's word.** `alliance_role_holders`
//!   lists this hub's own members only; what leaves the hub is the vouching
//!   (`vouch_roles`), never the table.
//! - **What a role may do belongs to the channel's owner** and lives in
//!   `channel_alliance_overwrites`, next to the ordinary overwrites.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use super::models::{caller_is_peer, require_alliance_visibility, MemberRow};
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::permissions::{self, ROLES_MANAGE};
use crate::state::AppState;

/// How a relaying hub states which alliance roles the member it speaks for
/// holds. The call already rides the hub's authenticated session, so the
/// statement is as good as the hub's key.
pub const VOUCH_ROLES_HEADER: &str = "x-wavvon-alliance-roles";
/// The alliance a relayed call is made in, for the federation routes whose path
/// does not carry it.
pub const VOUCH_ALLIANCE_HEADER: &str = "x-wavvon-alliance";
/// The member a relaying hub speaks for (their public key).
pub const VOUCH_MEMBER_HEADER: &str = "x-wavvon-alliance-member";

const MAX_VOUCHED: usize = 64;
const MAX_ROLES_PER_ALLIANCE: i64 = 100;
const MAX_NAME_CHARS: usize = 40;

/// One role as replicated between hubs.
#[derive(Serialize, Deserialize, Clone, Debug, sqlx::FromRow)]
pub struct AllianceRoleEntry {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub colour: Option<String>,
    pub updated_at: i64,
    #[serde(default)]
    pub deleted: bool,
}

/// One role as a client reads it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct AllianceRoleView {
    pub id: String,
    pub name: String,
    pub colour: Option<String>,
    /// The base role "Alleati": held by every visitor, never assigned, never
    /// removed.
    pub builtin: bool,
    /// Members of this hub holding the role.
    pub holders_here: i64,
    /// Across every member hub that answered, this one included.
    pub holders_total: i64,
}

#[derive(Deserialize, Default)]
pub struct RolesQuery {
    /// Set by a hub asking a partner for just its own counts, so two hubs do
    /// not ask each other forever.
    #[serde(default)]
    pub local_only: bool,
}

#[derive(Deserialize)]
pub struct CreateRoleRequest {
    pub name: String,
    #[serde(default)]
    pub colour: Option<String>,
}

#[derive(Deserialize)]
pub struct UpdateRoleRequest {
    #[serde(default)]
    pub name: Option<String>,
    /// An empty string clears the colour.
    #[serde(default)]
    pub colour: Option<String>,
}

#[derive(Serialize, Deserialize, Debug)]
pub struct AllianceRolesPush {
    pub alliance_id: String,
    pub roles: Vec<AllianceRoleEntry>,
}

#[derive(Deserialize)]
pub struct RolesSyncQuery {
    pub alliance_id: String,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct RoleHolderView {
    pub public_key: String,
    pub display_name: Option<String>,
}

fn db_err(e: sqlx::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// The roles a relaying hub vouches for, as stated in the request.
pub fn vouched_roles(headers: &HeaderMap) -> Vec<String> {
    headers
        .get(VOUCH_ROLES_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            v.split(',')
                .map(str::trim)
                .filter(|s| !s.is_empty() && s.len() <= 80)
                .take(MAX_VOUCHED)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default()
}

/// The member a relaying hub speaks for, when it names one.
pub fn vouched_member(headers: &HeaderMap) -> Option<String> {
    headers
        .get(VOUCH_MEMBER_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(str::to_ascii_lowercase)
}

/// The member's name, percent-encoded since a header is ASCII.
pub const VOUCH_NAME_HEADER: &str = "x-wavvon-alliance-name";

pub fn vouched_name(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(VOUCH_NAME_HEADER)?.to_str().ok()?;
    let name = percent_encoding::percent_decode_str(raw)
        .decode_utf8()
        .ok()?;
    let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
    let name = name.trim();
    (!name.is_empty()).then(|| name.to_string())
}

pub fn vouched_alliance(headers: &HeaderMap) -> Option<String> {
    headers
        .get(VOUCH_ALLIANCE_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

/// The alliance roles `member` holds on this hub, in `alliance_id`: what this
/// hub vouches for when it speaks for them to an allied hub.
pub async fn vouch_roles(
    db: &sqlx::PgPool,
    alliance_id: &str,
    member: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    sqlx::query_scalar(
        "SELECT h.role_id FROM alliance_role_holders h
         JOIN alliance_roles r ON r.id = h.role_id
         WHERE r.alliance_id = $1 AND h.user_public_key = $2 AND NOT r.deleted
         ORDER BY h.role_id",
    )
    .bind(alliance_id)
    .bind(member)
    .fetch_all(db)
    .await
    .map_err(db_err)
}

fn valid_colour(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|ch| ch.is_ascii_hexdigit())
}

fn clean_name(name: &str) -> Result<String, (StatusCode, String)> {
    let name = name.trim();
    if name.is_empty() || name.chars().count() > MAX_NAME_CHARS {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("name must be 1 to {MAX_NAME_CHARS} characters"),
        ));
    }
    Ok(name.to_string())
}

fn clean_colour(colour: Option<String>) -> Result<Option<String>, (StatusCode, String)> {
    match colour.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(c) if valid_colour(c) => Ok(Some(c.to_string())),
        Some(_) => Err((
            StatusCode::BAD_REQUEST,
            "colour must look like #rrggbb".to_string(),
        )),
    }
}

async fn require_local_member_of(
    state: &AppState,
    alliance_id: &str,
) -> Result<(), (StatusCode, String)> {
    let ours: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE alliance_id = $1 AND hub_public_key = $2)",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if ours {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()))
    }
}

/// Whether `incoming` should replace `current`: newer wins, and an exact tie is
/// settled the same way on every hub so the copies still converge.
fn supersedes(incoming: &AllianceRoleEntry, current: &AllianceRoleEntry) -> bool {
    (incoming.updated_at, incoming.deleted, &incoming.name)
        > (current.updated_at, current.deleted, &current.name)
}

async fn drop_role_references(
    conn: &mut sqlx::PgConnection,
    role_id: &str,
) -> Result<(), sqlx::Error> {
    sqlx::query("DELETE FROM alliance_role_holders WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *conn)
        .await?;
    sqlx::query("DELETE FROM channel_alliance_overwrites WHERE role_id = $1")
        .bind(role_id)
        .execute(&mut *conn)
        .await?;
    Ok(())
}

/// Fold replicated entries into this hub's copy of the list.
async fn merge_entries(
    db: &sqlx::PgPool,
    alliance_id: &str,
    entries: &[AllianceRoleEntry],
) -> Result<(), (StatusCode, String)> {
    for e in entries.iter().take(MAX_ROLES_PER_ALLIANCE as usize * 2) {
        let well_formed = !e.id.is_empty()
            && e.id.len() <= 80
            && !permissions::is_alliance_base_role_id(&e.id)
            && clean_name(&e.name).is_ok()
            && e.colour.as_deref().is_none_or(valid_colour);
        if !well_formed {
            continue;
        }
        let mut tx = db.begin().await.map_err(db_err)?;
        let current: Option<(String, AllianceRoleEntry)> = sqlx::query_as::<_, (String, String, String, Option<String>, i64, bool)>(
            "SELECT alliance_id, id, name, colour, updated_at, deleted FROM alliance_roles WHERE id = $1 FOR UPDATE",
        )
        .bind(&e.id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(db_err)?
        .map(|(aid, id, name, colour, updated_at, deleted)| {
            (
                aid,
                AllianceRoleEntry {
                    id,
                    name,
                    colour,
                    updated_at,
                    deleted,
                },
            )
        });
        match current {
            // An id already used by another alliance is not this alliance's to
            // rewrite.
            Some((aid, _)) if aid != alliance_id => continue,
            Some((_, cur)) if !supersedes(e, &cur) => continue,
            _ => {}
        }
        sqlx::query(
            "INSERT INTO alliance_roles (id, alliance_id, name, colour, updated_at, deleted)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (id) DO UPDATE SET
                name = EXCLUDED.name, colour = EXCLUDED.colour,
                updated_at = EXCLUDED.updated_at, deleted = EXCLUDED.deleted",
        )
        .bind(&e.id)
        .bind(alliance_id)
        .bind(e.name.trim())
        .bind(&e.colour)
        .bind(e.updated_at)
        .bind(e.deleted)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
        if e.deleted {
            drop_role_references(&mut tx, &e.id).await.map_err(db_err)?;
        }
        tx.commit().await.map_err(db_err)?;
    }
    Ok(())
}

async fn member_hubs(state: &AppState, alliance_id: &str) -> Vec<MemberRow> {
    sqlx::query_as::<_, MemberRow>(
        "SELECT hub_public_key, hub_name, hub_url, joined_at
         FROM alliance_members WHERE alliance_id = $1 AND hub_public_key != $2",
    )
    .bind(alliance_id)
    .bind(state.hub_identity.public_key_hex())
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
}

/// Tell every other member hub about changed entries. Best-effort per member,
/// like the rest of alliance replication: a hub that is down catches up on its
/// next `pull_roles`.
async fn push_entries(state: &AppState, alliance_id: &str, entries: Vec<AllianceRoleEntry>) {
    // Names, colors and grants in the shared channels follow the roles.
    crate::allied::guest::channels_changed(state);
    let body = AllianceRolesPush {
        alliance_id: alliance_id.to_string(),
        roles: entries,
    };
    for m in member_hubs(state, alliance_id).await {
        if m.hub_url == "self" || m.hub_url.is_empty() {
            continue;
        }
        let Some(token) = crate::federation::peer_token(state, &m.hub_url).await else {
            continue;
        };
        let target = m.hub_url.trim_end_matches('/');
        match state
            .http_client
            .post(format!("{target}/federation/alliance-roles"))
            .bearer_auth(&token)
            .json(&body)
            .send()
            .await
        {
            Ok(r) if r.status().is_success() => {}
            Ok(r) => tracing::warn!("Alliance roles push to {target} refused: {}", r.status()),
            Err(e) => tracing::warn!("Alliance roles push to {target} failed: {e}"),
        }
    }
}

/// Fetch a partner's copy of the list and merge it.
pub(super) async fn pull_roles(
    state: &AppState,
    hub_url: &str,
    token: &str,
    alliance_id: &str,
) -> bool {
    let target = hub_url.trim_end_matches('/');
    let resp = state
        .http_client
        .get(format!("{target}/federation/alliance-roles"))
        .query(&[("alliance_id", alliance_id)])
        .bearer_auth(token)
        .send()
        .await;
    let Ok(resp) = resp else { return false };
    let Ok(resp) = resp.error_for_status() else {
        return false;
    };
    let Ok(entries) = resp.json::<Vec<AllianceRoleEntry>>().await else {
        return false;
    };
    merge_entries(&state.db, alliance_id, &entries)
        .await
        .is_ok()
}

/// Pull every member's copy of the list, for a hub that may have missed a push.
pub(super) async fn pull_all_roles(state: &AppState, alliance_id: &str) {
    for m in member_hubs(state, alliance_id).await {
        if m.hub_url == "self" || m.hub_url.is_empty() {
            continue;
        }
        if let Some(token) = crate::federation::peer_token(state, &m.hub_url).await {
            pull_roles(state, &m.hub_url, &token, alliance_id).await;
        }
    }
}

async fn local_counts(
    db: &sqlx::PgPool,
    alliance_id: &str,
) -> Result<std::collections::HashMap<String, i64>, (StatusCode, String)> {
    let rows: Vec<(String, i64)> = sqlx::query_as(
        "SELECT h.role_id, COUNT(*) FROM alliance_role_holders h
         JOIN alliance_roles r ON r.id = h.role_id
         JOIN users u ON u.public_key = h.user_public_key
         WHERE r.alliance_id = $1 AND u.is_member
         GROUP BY h.role_id",
    )
    .bind(alliance_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    Ok(rows.into_iter().collect())
}

/// GET /alliances/:id/roles
///
/// The shared list with, per role, how many of this hub's members hold it and
/// how many hold it across the alliance. "Alleati" comes first and is not a
/// stored row.
pub async fn list_alliance_roles(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Query(q): Query<RolesQuery>,
) -> Result<Json<Vec<AllianceRoleView>>, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    require_local_member_of(&state, &alliance_id).await?;

    let asked_by_peer = q.local_only || caller_is_peer(&state, &user.public_key).await?;
    if !asked_by_peer {
        pull_all_roles(&state, &alliance_id).await;
    }

    let rows = sqlx::query_as::<_, AllianceRoleEntry>(
        "SELECT id, name, colour, updated_at, deleted FROM alliance_roles
         WHERE alliance_id = $1 AND NOT deleted ORDER BY name, id",
    )
    .bind(&alliance_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let here = local_counts(&state.db, &alliance_id).await?;

    let mut totals = here.clone();
    if !asked_by_peer {
        for m in member_hubs(&state, &alliance_id).await {
            let Some(token) = crate::federation::peer_token(&state, &m.hub_url).await else {
                continue;
            };
            let target = m.hub_url.trim_end_matches('/');
            let Ok(resp) = state
                .http_client
                .get(format!("{target}/alliances/{alliance_id}/roles"))
                .query(&[("local_only", "true")])
                .bearer_auth(&token)
                .send()
                .await
            else {
                continue;
            };
            let Ok(theirs) = resp.json::<Vec<AllianceRoleView>>().await else {
                continue;
            };
            for t in theirs {
                *totals.entry(t.id).or_insert(0) += t.holders_here;
            }
        }
    }

    let mut out = vec![AllianceRoleView {
        id: permissions::alliance_base_role_id(&alliance_id),
        name: "Alleati".to_string(),
        colour: None,
        builtin: true,
        holders_here: 0,
        holders_total: 0,
    }];
    out.extend(rows.into_iter().map(|r| AllianceRoleView {
        holders_here: here.get(&r.id).copied().unwrap_or(0),
        holders_total: totals.get(&r.id).copied().unwrap_or(0),
        id: r.id,
        name: r.name,
        colour: r.colour,
        builtin: false,
    }));
    Ok(Json(out))
}

async fn live_role(
    db: &sqlx::PgPool,
    alliance_id: &str,
    role_id: &str,
) -> Result<AllianceRoleEntry, (StatusCode, String)> {
    if permissions::is_alliance_base_role_id(role_id) {
        return Err((
            StatusCode::BAD_REQUEST,
            "The base role Alleati cannot be changed".to_string(),
        ));
    }
    sqlx::query_as::<_, AllianceRoleEntry>(
        "SELECT id, name, colour, updated_at, deleted FROM alliance_roles
         WHERE id = $1 AND alliance_id = $2 AND NOT deleted",
    )
    .bind(role_id)
    .bind(alliance_id)
    .fetch_optional(db)
    .await
    .map_err(db_err)?
    .ok_or((StatusCode::NOT_FOUND, "Alliance role not found".to_string()))
}

async fn name_taken(
    db: &sqlx::PgPool,
    alliance_id: &str,
    name: &str,
    except: Option<&str>,
) -> Result<bool, (StatusCode, String)> {
    if name.eq_ignore_ascii_case("Alleati") {
        return Ok(true);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_roles
                       WHERE alliance_id = $1 AND NOT deleted AND lower(name) = lower($2)
                         AND ($3::text IS NULL OR id <> $3))",
    )
    .bind(alliance_id)
    .bind(name)
    .bind(except)
    .fetch_one(db)
    .await
    .map_err(db_err)
}

/// POST /alliances/:id/roles
pub async fn create_alliance_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(alliance_id): Path<String>,
    Json(req): Json<CreateRoleRequest>,
) -> Result<(StatusCode, Json<AllianceRoleEntry>), (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    require_local_member_of(&state, &alliance_id).await?;
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;

    let name = clean_name(&req.name)?;
    let colour = clean_colour(req.colour)?;
    if name_taken(&state.db, &alliance_id, &name, None).await? {
        return Err((
            StatusCode::CONFLICT,
            "An alliance role with that name already exists".to_string(),
        ));
    }
    let count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM alliance_roles WHERE alliance_id = $1 AND NOT deleted",
    )
    .bind(&alliance_id)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if count >= MAX_ROLES_PER_ALLIANCE {
        return Err((
            StatusCode::BAD_REQUEST,
            "This alliance has as many roles as it may".to_string(),
        ));
    }

    let entry = AllianceRoleEntry {
        id: format!("ar-{}", Uuid::new_v4()),
        name,
        colour,
        updated_at: crate::auth::handlers::unix_timestamp_ms(),
        deleted: false,
    };
    sqlx::query(
        "INSERT INTO alliance_roles (id, alliance_id, name, colour, updated_at, deleted)
         VALUES ($1, $2, $3, $4, $5, FALSE)",
    )
    .bind(&entry.id)
    .bind(&alliance_id)
    .bind(&entry.name)
    .bind(&entry.colour)
    .bind(entry.updated_at)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    push_entries(&state, &alliance_id, vec![entry.clone()]).await;
    Ok((StatusCode::CREATED, Json(entry)))
}

/// PUT /alliances/:id/roles/:role_id
pub async fn update_alliance_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, role_id)): Path<(String, String)>,
    Json(req): Json<UpdateRoleRequest>,
) -> Result<Json<AllianceRoleEntry>, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    require_local_member_of(&state, &alliance_id).await?;
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;

    let mut entry = live_role(&state.db, &alliance_id, &role_id).await?;
    if let Some(name) = req.name {
        let name = clean_name(&name)?;
        if name_taken(&state.db, &alliance_id, &name, Some(&role_id)).await? {
            return Err((
                StatusCode::CONFLICT,
                "An alliance role with that name already exists".to_string(),
            ));
        }
        entry.name = name;
    }
    if req.colour.is_some() {
        entry.colour = clean_colour(req.colour)?;
    }
    entry.updated_at = crate::auth::handlers::unix_timestamp_ms().max(entry.updated_at + 1);

    sqlx::query("UPDATE alliance_roles SET name = $2, colour = $3, updated_at = $4 WHERE id = $1")
        .bind(&entry.id)
        .bind(&entry.name)
        .bind(&entry.colour)
        .bind(entry.updated_at)
        .execute(&state.db)
        .await
        .map_err(db_err)?;

    push_entries(&state, &alliance_id, vec![entry.clone()]).await;
    Ok(Json(entry))
}

/// DELETE /alliances/:id/roles/:role_id
pub async fn delete_alliance_role(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, role_id)): Path<(String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    require_local_member_of(&state, &alliance_id).await?;
    super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;

    let mut entry = live_role(&state.db, &alliance_id, &role_id).await?;
    entry.deleted = true;
    entry.updated_at = crate::auth::handlers::unix_timestamp_ms().max(entry.updated_at + 1);

    let mut tx = state.db.begin().await.map_err(db_err)?;
    sqlx::query("UPDATE alliance_roles SET deleted = TRUE, updated_at = $2 WHERE id = $1")
        .bind(&entry.id)
        .bind(entry.updated_at)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    drop_role_references(&mut tx, &entry.id)
        .await
        .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;

    push_entries(&state, &alliance_id, vec![entry]).await;
    Ok(StatusCode::NO_CONTENT)
}

/// GET /alliances/:id/roles/:role_id/holders
///
/// This hub's own members holding the role. A partner hub's holders are that
/// hub's to list: only counts cross.
pub async fn list_role_holders(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, role_id)): Path<(String, String)>,
) -> Result<Json<Vec<RoleHolderView>>, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if caller_is_peer(&state, &user.public_key).await? {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }
    require_local_member_of(&state, &alliance_id).await?;
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    if !perms.has(permissions::MEMBERS_READ) {
        super::require_alliance_manager(&state, &user.public_key, &alliance_id).await?;
    }
    live_role(&state.db, &alliance_id, &role_id).await?;

    let rows = sqlx::query_as::<_, RoleHolderView>(
        "SELECT u.public_key, u.display_name FROM alliance_role_holders h
         JOIN users u ON u.public_key = h.user_public_key
         WHERE h.role_id = $1 AND u.is_member
         ORDER BY u.display_name, u.public_key",
    )
    .bind(&role_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(rows))
}

/// PUT /alliances/:id/roles/:role_id/holders/:pubkey
///
/// Giving an alliance role to one of this hub's own members is a roles act
/// (`roles.manage`), the same hand that hands out the hub's own roles.
pub async fn add_role_holder(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, role_id, pubkey)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if caller_is_peer(&state, &user.public_key).await? {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }
    require_local_member_of(&state, &alliance_id).await?;
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(ROLES_MANAGE)?;
    live_role(&state.db, &alliance_id, &role_id).await?;

    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users WHERE public_key = $1 AND is_member)",
    )
    .bind(&pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if !member {
        return Err((
            StatusCode::NOT_FOUND,
            "That person is not a member of this hub".to_string(),
        ));
    }
    let added = sqlx::query(
        "INSERT INTO alliance_role_holders (role_id, user_public_key, assigned_by, assigned_at)
         VALUES ($1, $2, $3, $4) ON CONFLICT DO NOTHING",
    )
    .bind(&role_id)
    .bind(&pubkey)
    .bind(&user.public_key)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if added.rows_affected() > 0 {
        // Channels open to the role open for them now, not at the next login.
        crate::allied::guest::channels_changed(&state);
    }
    Ok(StatusCode::NO_CONTENT)
}

/// DELETE /alliances/:id/roles/:role_id/holders/:pubkey
pub async fn remove_role_holder(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, role_id, pubkey)): Path<(String, String, String)>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if caller_is_peer(&state, &user.public_key).await? {
        return Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()));
    }
    require_local_member_of(&state, &alliance_id).await?;
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(ROLES_MANAGE)?;
    live_role(&state.db, &alliance_id, &role_id).await?;

    let removed = sqlx::query(
        "DELETE FROM alliance_role_holders WHERE role_id = $1 AND user_public_key = $2",
    )
    .bind(&role_id)
    .bind(&pubkey)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if removed.rows_affected() > 0 {
        crate::allied::guest::channels_changed(&state);
    }
    Ok(StatusCode::NO_CONTENT)
}

async fn require_peer_in_alliance(
    state: &AppState,
    peer: &PeerHub,
    alliance_id: &str,
) -> Result<(), (StatusCode, String)> {
    require_local_member_of(state, alliance_id).await?;
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE alliance_id = $1 AND hub_public_key = $2)",
    )
    .bind(alliance_id)
    .bind(&peer.public_key)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if member {
        Ok(())
    } else {
        Err((StatusCode::NOT_FOUND, "Alliance not found".to_string()))
    }
}

/// POST /federation/alliance-roles
///
/// A member hub tells us its role list changed. Only a hub in the alliance may
/// say so, and nothing it says reaches past the alliance's own list.
pub async fn receive_alliance_roles(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Json(req): Json<AllianceRolesPush>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_peer_in_alliance(&state, &peer, &req.alliance_id).await?;
    merge_entries(&state.db, &req.alliance_id, &req.roles).await?;
    crate::allied::guest::channels_changed(&state);
    Ok(StatusCode::OK)
}

/// GET /federation/alliance-roles?alliance_id=
///
/// Our copy of the list, tombstones included, for a hub that joined late or
/// missed a push.
pub async fn serve_alliance_roles(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Query(q): Query<RolesSyncQuery>,
) -> Result<Json<Vec<AllianceRoleEntry>>, (StatusCode, String)> {
    require_peer_in_alliance(&state, &peer, &q.alliance_id).await?;
    let rows = sqlx::query_as::<_, AllianceRoleEntry>(
        "SELECT id, name, colour, updated_at, deleted FROM alliance_roles WHERE alliance_id = $1",
    )
    .bind(&q.alliance_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(rows))
}
