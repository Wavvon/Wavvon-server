//! Admin routes for federated ban list management (ME1).
//!
//! Tables:
//!   `federated_ban_sources`  — per-source URL + policy ('hard-reject' | 'soft-flag')
//!   `federated_ban_overrides` — local whitelist / blacklist overrides
//!   `federated_bans`         — synced ban entries (read-only from here; written by banlist_worker)

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::permissions::{
    self, BANLIST_OVERRIDES, BANLIST_READ, BANLIST_SETTINGS, BANLIST_SOURCES_MANAGE,
};
use crate::routes::hub::upsert_setting;
use crate::state::AppState;

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct BanSourceResponse {
    pub url: String,
    pub policy: String,
    pub added_at: i64,
    pub issuer_pubkey: Option<String>,
    /// The source hub's name from its `/info`, refreshed on each sync. `None`
    /// until the first sync that reached it.
    pub name: Option<String>,
    /// Entries this source's last sync left in `federated_bans`.
    pub entry_count: i64,
}

#[derive(sqlx::FromRow)]
struct BanSourceRow {
    url: String,
    policy: String,
    added_at: i64,
    issuer_pubkey: Option<String>,
    name: Option<String>,
    entry_count: i64,
}

#[derive(Debug, Deserialize)]
pub struct AddSourceRequest {
    pub url: String,
    #[serde(default = "default_policy")]
    pub policy: String,
}

fn default_policy() -> String {
    "hard-reject".to_string()
}

#[derive(Debug, Deserialize)]
pub struct UpdateSourceRequest {
    pub url: String,
    pub policy: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteSourceRequest {
    pub url: String,
}

/// GET /admin/banlist/sources
pub async fn list_sources(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<BanSourceResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_READ)?;
    Ok(Json(load_sources(&state.db).await?))
}

/// Every followed source, oldest first, as both `GET /admin/banlist/sources`
/// and `GET /admin/banlist/settings` serve it.
async fn load_sources(db: &sqlx::PgPool) -> Result<Vec<BanSourceResponse>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, BanSourceRow>(
        "SELECT s.url, s.policy, s.added_at, s.issuer_pubkey, s.name,
                (SELECT COUNT(*) FROM federated_bans fb
                 WHERE fb.source_hub_pubkey = s.issuer_pubkey) AS entry_count
         FROM federated_ban_sources s ORDER BY s.added_at",
    )
    .fetch_all(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(rows
        .into_iter()
        .map(|r| BanSourceResponse {
            url: r.url,
            policy: r.policy,
            added_at: r.added_at,
            issuer_pubkey: r.issuer_pubkey,
            name: r.name,
            entry_count: r.entry_count,
        })
        .collect())
}

/// POST /admin/banlist/sources — add a source and trigger an immediate sync
/// (sync is fire-and-forget; the route returns after the DB insert).
pub async fn add_source(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<AddSourceRequest>,
) -> Result<(StatusCode, Json<BanSourceResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_SOURCES_MANAGE)?;

    validate_policy(&req.policy)?;

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at)
         VALUES ($1, $2, $3)
         ON CONFLICT(url) DO UPDATE SET policy = excluded.policy",
    )
    .bind(&req.url)
    .bind(&req.policy)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Fire immediate sync in background — fail-open if the fetch fails.
    {
        let state_c = state.clone();
        let url_c = req.url.clone();
        tokio::spawn(async move {
            crate::banlist_worker::sync_one_source(&state_c, &url_c).await;
        });
    }

    Ok((
        StatusCode::CREATED,
        Json(BanSourceResponse {
            url: req.url,
            policy: req.policy,
            added_at: now,
            issuer_pubkey: None,
            name: None,
            entry_count: 0,
        }),
    ))
}

/// DELETE /admin/banlist/sources — remove a source and its synced ban entries.
pub async fn delete_source(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<DeleteSourceRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_SOURCES_MANAGE)?;

    // Look up the issuer_pubkey so we can remove the matching federated_bans rows.
    let issuer: Option<String> =
        sqlx::query_scalar("SELECT issuer_pubkey FROM federated_ban_sources WHERE url = $1")
            .bind(&req.url)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .flatten();

    sqlx::query("DELETE FROM federated_ban_sources WHERE url = $1")
        .bind(&req.url)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(pubkey) = issuer {
        if !pubkey.is_empty() {
            let _ = sqlx::query("DELETE FROM federated_bans WHERE source_hub_pubkey = $1")
                .bind(&pubkey)
                .execute(&state.db)
                .await;
        }
    }

    Ok(StatusCode::NO_CONTENT)
}

/// PATCH /admin/banlist/sources — update the policy on an existing source.
pub async fn update_source(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<UpdateSourceRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_SOURCES_MANAGE)?;

    validate_policy(&req.policy)?;

    let updated = sqlx::query("UPDATE federated_ban_sources SET policy = $1 WHERE url = $2")
        .bind(&req.policy)
        .bind(&req.url)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if updated.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Source not found".to_string()));
    }
    crate::routes::moderation::close_sessions_of_federally_banned(&state).await;
    raise_soft_flags(&state.db, None).await;

    Ok(StatusCode::OK)
}

// ---------------------------------------------------------------------------
// Entries
// ---------------------------------------------------------------------------

#[derive(Debug, Deserialize)]
pub struct EntryFilter {
    pub source: Option<String>,
    pub limit: Option<i64>,
    /// `<source_hub_pubkey>:<target_master_pubkey>` of the previous page's
    /// last row: an entry is keyed by the pair.
    pub cursor: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct FederatedBanEntryResponse {
    pub source_hub_pubkey: String,
    /// Which policy this entry came from. Without it a moderator cannot tell
    /// an entry that blocks admission from one that only records history —
    /// the two look identical in this list and mean opposite things.
    ///
    /// `"unknown"` when the source that produced it is no longer subscribed.
    /// Such an entry is inert — admission only counts `hard-reject` sources —
    /// and it is listed rather than hidden: dropping rows would make this list
    /// quietly disagree with the table it claims to show.
    pub policy: String,
    pub target_master_pubkey: String,
    pub reason: Option<String>,
    pub added_at: i64,
    pub synced_at: i64,
}

#[derive(sqlx::FromRow)]
struct FederatedBanRow {
    source_hub_pubkey: String,
    policy: String,
    target_master_pubkey: String,
    reason: Option<String>,
    added_at: i64,
    synced_at: i64,
}

/// GET /admin/banlist/entries?source=<hub_pubkey>, newest sync first.
pub async fn list_entries(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(filter): Query<EntryFilter>,
) -> Result<Json<Vec<FederatedBanEntryResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_READ)?;

    let limit = filter
        .limit
        .unwrap_or(crate::routes::paging::DEFAULT_LIMIT)
        .clamp(1, crate::routes::paging::MAX_LIMIT);
    let (cursor_source, cursor_target) = match filter.cursor.as_deref() {
        Some(c) => match c.split_once(':') {
            Some((s, t)) => (Some(s), Some(t)),
            None => return Err((StatusCode::BAD_REQUEST, "invalid_cursor".to_string())),
        },
        None => (None, None),
    };

    let rows = sqlx::query_as::<_, FederatedBanRow>(
        "SELECT fb.source_hub_pubkey, COALESCE(fbs.policy, 'unknown') AS policy, fb.target_master_pubkey, fb.reason,
                fb.added_at, fb.synced_at
         FROM federated_bans fb
         LEFT JOIN federated_ban_sources fbs ON fbs.issuer_pubkey = fb.source_hub_pubkey
         WHERE ($1::text IS NULL OR fb.source_hub_pubkey = $1)
           AND ($2::text IS NULL OR (fb.synced_at, fb.source_hub_pubkey, fb.target_master_pubkey) <
                ((SELECT synced_at FROM federated_bans
                  WHERE source_hub_pubkey = $2 AND target_master_pubkey = $3), $2, $3))
         ORDER BY fb.synced_at DESC, fb.source_hub_pubkey DESC, fb.target_master_pubkey DESC
         LIMIT $4",
    )
    .bind(filter.source.as_deref())
    .bind(cursor_source)
    .bind(cursor_target)
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| FederatedBanEntryResponse {
                source_hub_pubkey: r.source_hub_pubkey,
                policy: r.policy,
                target_master_pubkey: r.target_master_pubkey,
                reason: r.reason,
                added_at: r.added_at,
                synced_at: r.synced_at,
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Overrides
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct BanOverrideResponse {
    pub target_pubkey: String,
    pub override_type: String,
    pub reason: Option<String>,
    pub created_at: i64,
}

#[derive(sqlx::FromRow)]
struct BanOverrideRow {
    target_pubkey: String,
    override_type: String,
    reason: Option<String>,
    created_at: i64,
}

#[derive(Debug, Deserialize)]
pub struct AddOverrideRequest {
    pub target_pubkey: String,
    pub override_type: String,
    #[serde(default)]
    pub reason: Option<String>,
}

/// POST /admin/banlist/overrides
pub async fn add_override(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<AddOverrideRequest>,
) -> Result<(StatusCode, Json<BanOverrideResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_OVERRIDES)?;

    if req.override_type != "whitelist" && req.override_type != "blacklist" {
        return Err((
            StatusCode::BAD_REQUEST,
            "override_type must be 'whitelist' or 'blacklist'".to_string(),
        ));
    }

    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO federated_ban_overrides (target_pubkey, override_type, reason, created_at)
         VALUES ($1, $2, $3, $4)
         ON CONFLICT(target_pubkey) DO UPDATE
            SET override_type = excluded.override_type,
                reason = excluded.reason,
                created_at = excluded.created_at",
    )
    .bind(&req.target_pubkey)
    .bind(&req.override_type)
    .bind(&req.reason)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    crate::routes::moderation::close_sessions_of_federally_banned(&state).await;

    Ok((
        StatusCode::CREATED,
        Json(BanOverrideResponse {
            target_pubkey: req.target_pubkey,
            override_type: req.override_type,
            reason: req.reason,
            created_at: now,
        }),
    ))
}

/// DELETE /admin/banlist/overrides/:pubkey
pub async fn delete_override(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(pubkey): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_OVERRIDES)?;

    sqlx::query("DELETE FROM federated_ban_overrides WHERE target_pubkey = $1")
        .bind(&pubkey)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Lifting a whitelist uncovers whatever a source says.
    crate::routes::moderation::close_sessions_of_federally_banned(&state).await;
    raise_soft_flags(&state.db, None).await;

    Ok(StatusCode::NO_CONTENT)
}

/// GET /admin/banlist/overrides
pub async fn list_overrides(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<BanOverrideResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_READ)?;

    let rows = sqlx::query_as::<_, BanOverrideRow>(
        "SELECT target_pubkey, override_type, reason, created_at
         FROM federated_ban_overrides ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| BanOverrideResponse {
                target_pubkey: r.target_pubkey,
                override_type: r.override_type,
                reason: r.reason,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

// ---------------------------------------------------------------------------
// Publish-banlist setting
// ---------------------------------------------------------------------------

#[derive(Debug, Serialize, Deserialize)]
pub struct BanlistSettingsResponse {
    pub publish_banlist: bool,
    pub sources: Vec<BanSourceResponse>,
}

#[derive(Debug, Deserialize)]
pub struct PatchBanlistSettingsRequest {
    pub publish_banlist: bool,
}

/// PATCH /admin/settings/banlist
pub async fn patch_banlist_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<PatchBanlistSettingsRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_SETTINGS)?;

    upsert_setting(
        &state.db,
        "publish_banlist",
        if req.publish_banlist { "true" } else { "false" },
    )
    .await?;

    Ok(StatusCode::OK)
}

/// GET /admin/settings/banlist
pub async fn get_banlist_settings(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<BanlistSettingsResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BANLIST_SETTINGS)?;

    let publish_banlist: bool = sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'publish_banlist'",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .map(|v| v == "true")
    .unwrap_or(false);

    let sources = load_sources(&state.db).await?;

    Ok(Json(BanlistSettingsResponse {
        publish_banlist,
        sources,
    }))
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn validate_policy(policy: &str) -> Result<(), (StatusCode, String)> {
    if policy == "hard-reject" || policy == "soft-flag" {
        Ok(())
    } else {
        Err((
            StatusCode::BAD_REQUEST,
            "policy must be 'hard-reject' or 'soft-flag'".to_string(),
        ))
    }
}

// ---------------------------------------------------------------------------
// GET /moderation/history/{pubkey}
// ---------------------------------------------------------------------------

#[derive(Serialize)]
pub struct HistoryEntry {
    pub source_hub_pubkey: String,
    /// `hard-reject` (this entry would refuse admission) or `soft-flag` (it
    /// would not — it is here to be read).
    pub policy: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    pub added_at: i64,
}

#[derive(Serialize)]
pub struct HistoryResponse {
    pub entries: Vec<HistoryEntry>,
}

/// What other hubs have said about this member.
///
/// `soft-flag` is the policy that lets someone in and records that a hub we
/// subscribe to had banned them. It has been selectable in the admin UI since
/// federated ban lists shipped, and the admission check correctly ignores it —
/// but there was no way to ask "does this person have history?", and the raw
/// entries list did not say which policy an entry came from, so a moderator
/// could not tell an advisory entry from a blocking one. Choosing `soft-flag`
/// was therefore indistinguishable from not subscribing at all.
///
/// Deliberately not a judgement. Another hub's ban is another hub's decision,
/// made for reasons this one cannot see; the moderator gets the source, the
/// reason and the date, and makes their own.
///
/// Resolved against the member's master pubkey where they have one, matching
/// admission — otherwise a paired device would show a clean record.
pub async fn user_history(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(pubkey): Path<String>,
) -> Result<Json<HistoryResponse>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::MODERATION_BAN_PERMANENT)?;

    let master: Option<String> =
        sqlx::query_scalar("SELECT master_pubkey FROM users WHERE public_key = $1")
            .bind(&pubkey)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .flatten();
    let target = master.unwrap_or_else(|| pubkey.clone());

    let rows: Vec<(String, String, Option<String>, i64)> = sqlx::query_as(
        // Joined on issuer_pubkey, matching `is_denied_by_federated_policy` —
        // a source is identified by the hub that signed it, not by the URL it
        // was fetched from, which can change.
        "SELECT fb.source_hub_pubkey, fbs.policy, fb.reason, fb.added_at
         FROM federated_bans fb
         JOIN federated_ban_sources fbs ON fbs.issuer_pubkey = fb.source_hub_pubkey
         WHERE fb.target_master_pubkey = $1
         ORDER BY fb.added_at DESC",
    )
    .bind(&target)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(HistoryResponse {
        entries: rows
            .into_iter()
            .map(
                |(source_hub_pubkey, policy, reason, added_at)| HistoryEntry {
                    source_hub_pubkey,
                    policy,
                    reason,
                    added_at,
                },
            )
            .collect(),
    }))
}

// ---------------------------------------------------------------------------
// Soft-flag matches (moderation-enhancements.md, Feature 1)
// ---------------------------------------------------------------------------

/// Raises a moderation item for every member a `soft-flag` source lists:
/// someone admitted while listed, or a member a sync newly finds listed.
/// One item per member and source, ever: a dismissed match is not raised
/// again at the next sync. A whitelist override means a moderator already
/// decided, so it raises nothing. `only` narrows to one member (admission).
pub async fn raise_soft_flags(db: &sqlx::PgPool, only: Option<&str>) {
    if let Err(e) = sqlx::query(
        "INSERT INTO banlist_flags
             (id, subject_pubkey, source_hub_pubkey, reason, listed_at, raised_at)
         SELECT gen_random_uuid()::text, u.public_key, fb.source_hub_pubkey, fb.reason,
                fb.added_at, $2
         FROM federated_bans fb
         JOIN federated_ban_sources fbs
           ON fbs.issuer_pubkey = fb.source_hub_pubkey AND fbs.policy = 'soft-flag'
         JOIN users u
           ON COALESCE(u.master_pubkey, u.public_key) = fb.target_master_pubkey AND u.is_member
         WHERE ($1::text IS NULL OR u.public_key = $1)
           AND NOT EXISTS (SELECT 1 FROM federated_ban_overrides o
                           WHERE o.target_pubkey = fb.target_master_pubkey
                             AND o.override_type = 'whitelist')
         ON CONFLICT (subject_pubkey, source_hub_pubkey) DO NOTHING",
    )
    .bind(only)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(db)
    .await
    {
        tracing::warn!("raising soft-flag items failed: {e}");
    }
}

#[derive(Deserialize)]
pub struct FlagsQuery {
    /// `pending` (default) or `dismissed`.
    pub status: Option<String>,
    pub limit: Option<i64>,
    pub cursor: Option<String>,
}

#[derive(Serialize, sqlx::FromRow)]
pub struct BanlistFlag {
    pub id: String,
    pub subject_pubkey: String,
    pub source_hub_pubkey: String,
    /// The followed list's hub name, while the list is still followed and a
    /// sync has reached it.
    pub source_name: Option<String>,
    pub reason: Option<String>,
    /// When the source listed them.
    pub listed_at: i64,
    pub raised_at: i64,
    pub status: String,
}

/// GET /moderation/banlist-flags — members a `soft-flag` source lists,
/// newest first. Advisory: nothing happens to the member. Same permission as
/// `GET /moderation/history/{pubkey}`.
pub async fn list_flags(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(q): Query<FlagsQuery>,
) -> Result<Json<Vec<BanlistFlag>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::MODERATION_BAN_PERMANENT)?;

    let rows = sqlx::query_as::<_, BanlistFlag>(
        "SELECT f.id, f.subject_pubkey, f.source_hub_pubkey,
                (SELECT s.name FROM federated_ban_sources s
                 WHERE s.issuer_pubkey = f.source_hub_pubkey LIMIT 1) AS source_name,
                f.reason, f.listed_at, f.raised_at, f.status
         FROM banlist_flags f
         WHERE f.status = $1
           AND ($2::text IS NULL OR (f.raised_at, f.id) <
                ((SELECT raised_at FROM banlist_flags WHERE id = $2), $2))
         ORDER BY f.raised_at DESC, f.id DESC
         LIMIT $3",
    )
    .bind(q.status.as_deref().unwrap_or("pending"))
    .bind(q.cursor.as_deref())
    .bind(q.limit.unwrap_or(50).clamp(1, 200))
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(Json(rows))
}

/// POST /moderation/banlist-flags/{id}/dismiss — the moderator has seen it.
pub async fn dismiss_flag(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::MODERATION_BAN_PERMANENT)?;

    let done = sqlx::query(
        "UPDATE banlist_flags SET status = 'dismissed', reviewed_by = $2 WHERE id = $1",
    )
    .bind(&id)
    .bind(&user.public_key)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if done.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "No such item".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}
