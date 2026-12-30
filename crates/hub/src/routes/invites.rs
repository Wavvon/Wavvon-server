use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::RngCore;

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, INVITES_CREATE, INVITES_REVOKE, ROLES_MANAGE};
use crate::routes::invite_models::{invite_status, CreateInviteRequest, InviteResponse};
use crate::routes::paging::PageQuery;
use crate::state::AppState;

/// Short expiry forced onto invites that grant a takeover role (see
/// `role_is_a_takeover_token`) when the creator didn't already ask for something
/// shorter. A role-granting invite is a takeover token — it shouldn't sit
/// around unused indefinitely (task #34).
const TAKEOVER_GRANT_DEFAULT_EXPIRY_SECS: i64 = 24 * 3600;

/// Does this role amount to a takeover if handed out on a bearer code?
///
/// It used to ask whether the role carried `admin`, and with the wildcard gone
/// that has nothing to look for. What it was really protecting against is a
/// code that lets whoever holds it rewrite the hub's permissions, and that is
/// now `roles.manage`: mint a role carrying anything you hold, assign it.
/// Ownership itself counts for the obvious reason.
///
/// The subset ceiling already stops a delegate minting *above* themselves
/// (permissions.md §1.6). This is the second half: bounding how long and how
/// widely such a code can travel, because an invite is a bearer token and the
/// ceiling says nothing about who ends up holding it.
pub(crate) async fn role_is_a_takeover_token(
    db: &sqlx::PgPool,
    role_id: &str,
) -> Result<bool, (StatusCode, String)> {
    if role_id == crate::permissions::BUILTIN_OWNER_ROLE_ID {
        return Ok(true);
    }
    sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM role_permissions WHERE role_id = $1 AND permission = $2)",
    )
    .bind(role_id)
    .bind(crate::permissions::ROLES_MANAGE)
    .fetch_one(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

pub async fn create_invite(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateInviteRequest>,
) -> Result<(StatusCode, Json<InviteResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(INVITES_CREATE)?;
    if req.grant_role_id.is_some() {
        perms.require(ROLES_MANAGE)?;
    }

    let now = crate::auth::handlers::unix_timestamp();
    // Absent means unlimited. Zero or negative minted a code that was dead on
    // arrival ("0/-5 uses", "expired 10s ago"), and a huge expiry overflowed
    // `now + s`: a panic in debug, a timestamp in the past in release.
    if req.max_uses.is_some_and(|m| m < 1) {
        return Err((
            StatusCode::BAD_REQUEST,
            "max_uses must be at least 1".to_string(),
        ));
    }
    let mut expires_at = match req.expires_in_seconds {
        None => None,
        Some(s) if s < 1 => {
            return Err((
                StatusCode::BAD_REQUEST,
                "expires_in_seconds must be at least 1".to_string(),
            ))
        }
        Some(s) => Some(now.checked_add(s).ok_or((
            StatusCode::BAD_REQUEST,
            "expires_in_seconds is too large".to_string(),
        ))?),
    };
    let mut max_uses = req.max_uses;

    // A bound invite names its recipient, so it is single-use by definition
    // and the key had better be a key: a typo mints a code nobody on earth
    // can redeem, and the admin finds out when the person they invited says
    // it did not work.
    if let Some(bound) = req.bound_pubkey.as_deref() {
        if bound.len() != 64 || hex::decode(bound).is_err() {
            return Err((
                StatusCode::BAD_REQUEST,
                "bound_pubkey must be 64 hex characters".to_string(),
            ));
        }
        max_uses = Some(1);
    }

    if let Some(role_id) = req.grant_role_id.as_deref() {
        // Can't mint an invite that grants a role at or above your own —
        // same rule used for direct role assignment (routes/roles.rs).
        let role_priority: i64 = sqlx::query_scalar("SELECT priority FROM roles WHERE id = $1")
            .bind(role_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .ok_or((
                StatusCode::BAD_REQUEST,
                "grant_role_id does not reference an existing role".to_string(),
            ))?;

        if role_priority >= perms.max_priority {
            return Err((
                StatusCode::FORBIDDEN,
                "Cannot create an invite that grants a role at or above your own priority"
                    .to_string(),
            ));
        }

        // An invite that grants a role is deferred role assignment, so it
        // needs the same escalation ceiling (permissions.md §1.6): without it
        // a role manager could mint a code for a role above what they hold and
        // redeem it as a second identity.
        // The admin-takeover clamp below is not a substitute — it only looks
        // for `roles.manage`, while ~40 other named permissions remain
        // that this ceiling covers.
        let carried: Vec<String> =
            sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
                .bind(role_id)
                .fetch_all(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        perms.require_can_grant(carried.iter().map(String::as_str))?;

        // Cap a takeover-shaped grant to a single use and a short expiry,
        // unless the creator already asked for something stricter.
        if role_is_a_takeover_token(&state.db, role_id).await? {
            max_uses = Some(max_uses.map_or(1, |m| m.min(1)));
            let forced_expiry = now + TAKEOVER_GRANT_DEFAULT_EXPIRY_SECS;
            expires_at = Some(match expires_at {
                Some(existing) if existing < forced_expiry => existing,
                _ => forced_expiry,
            });
        }
    }

    let code = match req.code.as_deref() {
        Some(chosen) => {
            let c = normalize_code(chosen);
            let ok_len = (3..=32).contains(&c.len());
            let ok_chars = c
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_');
            if !ok_len || !ok_chars {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "code must be 3–32 of a-z, 0-9, - and _".to_string(),
                ));
            }
            c
        }
        None => generate_invite_code(),
    };

    let inserted = sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at, grant_role_id, bound_pubkey) VALUES ($1, $2, $3, 0, $4, $5, $6, $7)
         ON CONFLICT (code) DO NOTHING",
    )
    .bind(&code)
    .bind(&user.public_key)
    .bind(max_uses)
    .bind(expires_at)
    .bind(now)
    .bind(&req.grant_role_id)
    .bind(&req.bound_pubkey)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if inserted.rows_affected() == 0 {
        return Err((
            StatusCode::CONFLICT,
            "That invite code is taken".to_string(),
        ));
    }

    crate::apps::events::publish_hub_event(
        &state,
        "invite.created",
        Some(&user.public_key),
        req.bound_pubkey.as_deref(),
        None,
        serde_json::json!({
            "code": code,
            "max_uses": max_uses,
            "expires_at": expires_at,
            "grant_role_id": req.grant_role_id,
        }),
    )
    .await;

    Ok((
        StatusCode::CREATED,
        Json(InviteResponse {
            status: invite_status(0, max_uses, expires_at, now).to_string(),
            code,
            created_by: user.public_key,
            max_uses,
            uses: 0,
            expires_at,
            created_at: now,
            grant_role_id: req.grant_role_id,
            bound_pubkey: req.bound_pubkey,
        }),
    ))
}

/// `GET /invites` query: the shared paging keys plus one filter.
///
/// The paging keys are spelled out rather than `#[serde(flatten)]`-ed in from
/// `PageQuery`, because `Query` deserializes with `serde_urlencoded`, which
/// hands a flattened struct every value as a string and then fails to parse
/// `limit` as an integer. The failure only shows when `limit` or `cursor` is
/// actually present, so a flattened version looks fine until someone pages.
#[derive(serde::Deserialize)]
pub struct ListInvitesQuery {
    pub limit: Option<i64>,
    pub cursor: Option<String>,
    /// Include the invites that can no longer admit anyone. Off by default:
    /// the list is the answer to "which way in is open right now", and an
    /// invite that burned its one use in July answers nothing while pushing a
    /// live one off the page.
    #[serde(default)]
    pub include_inactive: bool,
}

pub async fn list_invites(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Query(query): Query<ListInvitesQuery>,
) -> Result<Json<Vec<InviteResponse>>, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    if !perms.has(INVITES_REVOKE) {
        perms.require(INVITES_CREATE)?;
    }
    let only_by = (!perms.has(INVITES_REVOKE)).then_some(user.public_key.as_str());

    let page = PageQuery {
        limit: query.limit,
        cursor: query.cursor.clone(),
    };
    let now = crate::auth::handlers::unix_timestamp();

    // The filter is in SQL rather than over the fetched rows because it has to
    // happen before `LIMIT`: dropping dead rows afterwards would hand back a
    // short page, and a client paging to exhaustion would read that as the end
    // of the list.
    let rows = sqlx::query_as::<_, InviteRow>(
        "SELECT code, created_by, max_uses, uses, expires_at, created_at, grant_role_id, bound_pubkey FROM invites
         WHERE ($1::text IS NULL OR (created_at, code) <
                ((SELECT created_at FROM invites WHERE code = $1), $1))
           AND ($3 OR ((max_uses IS NULL OR uses < max_uses)
                       AND (expires_at IS NULL OR expires_at > $4)))
           AND ($5::text IS NULL OR created_by = $5)
         ORDER BY created_at DESC, code DESC
         LIMIT $2",
    )
    .bind(page.cursor())
    .bind(page.limit())
    .bind(query.include_inactive)
    .bind(now)
    .bind(only_by)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| InviteResponse {
                status: invite_status(r.uses, r.max_uses, r.expires_at, now).to_string(),
                code: r.code,
                created_by: r.created_by,
                max_uses: r.max_uses,
                uses: r.uses,
                expires_at: r.expires_at,
                created_at: r.created_at,
                grant_role_id: r.grant_role_id,
                bound_pubkey: r.bound_pubkey,
            })
            .collect(),
    ))
}

pub async fn revoke_invite(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(code): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(INVITES_REVOKE)?;

    sqlx::query("DELETE FROM invites WHERE code = $1")
        .bind(&code)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(StatusCode::NO_CONTENT)
}

/// May this invite be redeemed by the identity now presenting it?
///
/// A bearer invite says yes to everyone — that is what a bearer code is. A
/// bound one says yes to one identity, and the subtlety is which key that
/// identity shows up as. The admin binds whatever key they were handed, and
/// that is not always what arrives:
///
/// - a program has one keypair and presents it directly;
/// - a person may arrive on a **paired device**, whose roster pubkey is a
///   subkey that resolves to a canonical identity — a third value;
/// - a key copied out of an invite-directory listing is the **master**.
///
/// All three are already resolved before either redemption path runs, so a
/// bound invite answers to any of them. Binding to one would refuse a
/// legitimate holder for a reason nobody could see, which is the failure
/// shape this repo keeps finding. See the wiki's `pubkey-bound-invites.md`.
pub(crate) fn redeemable_by(bound_pubkey: Option<&str>, candidates: &[&str]) -> bool {
    match bound_pubkey {
        None => true,
        Some(bound) => candidates.contains(&bound),
    }
}

/// What a redeemed invite tells the caller.
pub struct InviteRedemption {
    /// The invite's minter — `apply_invite_role_grant` re-checks priority
    /// against them at redemption time.
    pub created_by: String,
    /// The role (if any) to assign alongside `builtin-everyone` (task #34).
    pub grant_role_id: Option<String>,
    /// Bound to the redeeming key: the admin named this identity, which seats
    /// it approved and lets it declare an app profile (apps.md §1).
    pub bound: bool,
}

/// Called during auth to validate and consume an invite code, for the
/// identity in `candidates` — the presented key, the canonical identity it
/// resolves to, and the master its cert names (see [`redeemable_by`]).
///
/// `Err` if the code is invalid, expired, exhausted, or issued to somebody
/// else.
///
/// Uses a single atomic UPDATE with the guard conditions so that
/// concurrent registrations cannot over-consume a limited invite.
pub async fn validate_and_use_invite(
    db: &sqlx::PgPool,
    code: &str,
    candidates: &[&str],
) -> Result<InviteRedemption, (StatusCode, String)> {
    let code = &normalize_code(code);
    let now = crate::auth::handlers::unix_timestamp();

    // First verify the code exists and hasn't expired (expiry is checked here
    // because SQLite doesn't have a clean way to distinguish "not found" from
    // "max_uses exceeded" without a separate read).
    let invite = sqlx::query_as::<_, InviteRow>(
        "SELECT code, created_by, max_uses, uses, expires_at, created_at, grant_role_id, bound_pubkey FROM invites WHERE code = $1",
    )
    .bind(code)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::FORBIDDEN, "Invalid invite code".to_string()))?;

    if let Some(expires_at) = invite.expires_at {
        if now > expires_at {
            return Err((StatusCode::FORBIDDEN, "Invite code has expired".to_string()));
        }
    }

    // Its own message rather than "invalid code". The code is high-entropy
    // and this path already distinguishes invalid from expired from used-up;
    // an operator debugging a program that will not join deserves the real
    // answer, and refusing before the increment means a wrong holder cannot
    // burn the single use the right one is waiting for.
    if !redeemable_by(invite.bound_pubkey.as_deref(), candidates) {
        return Err((
            StatusCode::FORBIDDEN,
            "This invite was issued to a different key".to_string(),
        ));
    }

    // Atomic conditional increment: only increments when uses < max_uses (or max_uses is NULL).
    // rows_affected == 0 means the race was lost and the invite is now exhausted.
    let result = sqlx::query(
        "UPDATE invites SET uses = uses + 1
         WHERE code = $1 AND (max_uses IS NULL OR uses < max_uses)",
    )
    .bind(code)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if result.rows_affected() == 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "Invite code has been used up".to_string(),
        ));
    }

    Ok(InviteRedemption {
        created_by: invite.created_by,
        grant_role_id: invite.grant_role_id,
        bound: invite.bound_pubkey.is_some(),
    })
}

/// Applies an invite's `grant_role_id` (if any) — or, absent an explicit
/// grant, the hub-level `default_invite_role_id` setting (invite role
/// policies, hub-level default) — to a newly admitted user. Shared by both
/// invite-redemption paths — new-registration via `/auth/verify` and
/// existing-session via `/join/:code` — so the grant logic (and its guards)
/// lives in exactly one place (task #34 follow-on).
///
/// `grant_role_id: None` means the invite itself didn't request a role; this
/// function then looks up `default_invite_role_id` in `hub_settings` and
/// falls back to that instead. An explicit invite grant always wins over the
/// default — the default is never consulted when `grant_role_id` is `Some`.
///
/// Explicit-grant guard: re-validates the priority guard at redemption time.
/// `create_invite` already rejects minting an invite that grants a role at or
/// above the creator's priority, but the creator's own priority (or the
/// role's priority) can change between mint and redemption, and a stale
/// invite otherwise stays live at a would-be-blocked-if-minted-today grant.
/// On a guard failure this withholds the bonus role rather than failing the
/// caller's request — the join/registration has already succeeded by this
/// point. The first-boot owner invite's `created_by = 'system'` sentinel is
/// exempt, matching `maybe_mint_first_boot_owner_invite`'s documented
/// exception (no real user holds a priority to compare against yet).
///
/// Default-role guard: no inviter priority is meaningful here (a hub-level
/// setting has no "creator"), so instead this defends against the role
/// having been deleted, or having become a takeover role, since the
/// setting was configured — either silently skips the default rather than
/// failing the redemption.
pub async fn apply_invite_role_grant(
    db: &sqlx::PgPool,
    invite_created_by: &str,
    grant_role_id: Option<&str>,
    user_public_key: &str,
    now: i64,
) -> Result<(), (StatusCode, String)> {
    let role_id: String = match grant_role_id {
        Some(role_id) => {
            if invite_created_by != "system" {
                let role_priority: Option<i64> =
                    sqlx::query_scalar("SELECT priority FROM roles WHERE id = $1")
                        .bind(role_id)
                        .fetch_optional(db)
                        .await
                        .map_err(|e| {
                            (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                        })?;

                let role_priority = match role_priority {
                    Some(p) => p,
                    None => return Ok(()), // the role was deleted since the invite was minted
                };

                let creator_perms = permissions::user_permissions(db, invite_created_by).await?;
                if role_priority >= creator_perms.max_priority || !creator_perms.has(ROLES_MANAGE) {
                    // The creator may no longer give this role (demoted, or
                    // the role's own priority changed since the invite was
                    // minted) — withhold the grant instead of failing the
                    // redemption.
                    return Ok(());
                }
            }
            role_id.to_string()
        }
        None => {
            let default_role_id: Option<String> = sqlx::query_scalar(
                "SELECT value FROM hub_settings WHERE key = 'default_invite_role_id'",
            )
            .fetch_optional(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .filter(|v: &String| !v.is_empty());

            let Some(default_role_id) = default_role_id else {
                return Ok(()); // no default configured — nothing to grant
            };

            let exists: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM roles WHERE id = $1)")
                    .bind(&default_role_id)
                    .fetch_one(db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if !exists {
                return Ok(()); // the default role was deleted since it was configured
            }
            if role_is_a_takeover_token(db, &default_role_id).await? {
                // Defense in depth: the role became a takeover role since it was
                // set as the default — refuse to silently hand it out.
                return Ok(());
            }

            default_role_id
        }
    };

    sqlx::query(
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at)
         VALUES ($1, $2, $3)
         ON CONFLICT (user_public_key, role_id) DO NOTHING",
    )
    .bind(user_public_key)
    .bind(&role_id)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(())
}

/// Mints (or reuses) the single owner-granting invite for a brand-new hub
/// that has no users yet (task #31/#34). Fresh hubs default to
/// `invite_only=true`, which would otherwise leave no way for anyone —
/// including the intended owner — to ever register: creating an invite
/// requires `invites.create`, which requires already having a role, which
/// requires already having registered. This bypasses that deadlock by
/// minting the invite directly at the DB layer (not through
/// `create_invite`'s permission/priority-guarded HTTP path), which is also
/// why granting `builtin-owner` is allowed here and nowhere else.
///
/// Idempotent: the minted code is remembered in
/// `hub_settings['first_boot_owner_invite_code']` and reused as long as it
/// hasn't been exhausted or expired; a stale one is replaced with a fresh
/// mint. Returns `None` once the hub has any real user (the `'system'`
/// sentinel bootstrap inserts for template channels doesn't count — see
/// `auth::handlers::verify`'s `existing_users` query for the same
/// exclusion) — at that point ownership has already been claimed (or
/// seeded via `WAVVON_OWNER_PUBKEY`) and nothing is left to mint for.
pub async fn maybe_mint_first_boot_owner_invite(
    db: &sqlx::PgPool,
) -> Result<Option<String>, (StatusCode, String)> {
    let user_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE public_key <> 'system'")
            .fetch_one(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if user_count > 0 {
        return Ok(None);
    }

    let now = crate::auth::handlers::unix_timestamp();

    let existing_code: Option<String> = sqlx::query_scalar(
        "SELECT value FROM hub_settings WHERE key = 'first_boot_owner_invite_code'",
    )
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .filter(|v: &String| !v.is_empty());

    if let Some(code) = existing_code {
        let still_valid: Option<(Option<i64>, Option<i64>, i64)> =
            sqlx::query_as("SELECT expires_at, max_uses, uses FROM invites WHERE code = $1")
                .bind(&code)
                .fetch_optional(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if let Some((expires_at, max_uses, uses)) = still_valid {
            let not_expired = expires_at.map(|exp| now <= exp).unwrap_or(true);
            let not_exhausted = max_uses.map(|m| uses < m).unwrap_or(true);
            if not_expired && not_exhausted {
                return Ok(Some(code));
            }
        }
    }

    let code = generate_invite_code();
    let expires_at = now + TAKEOVER_GRANT_DEFAULT_EXPIRY_SECS;
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at, grant_role_id)
         VALUES ($1, 'system', 1, 0, $2, $3, 'builtin-owner')",
    )
    .bind(&code)
    .bind(expires_at)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('first_boot_owner_invite_code', $1)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(&code)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Some(code))
}

/// GET /join/:code — public; returns hub info so a visitor can preview before joining.
async fn get_join_info(
    State(state): State<Arc<AppState>>,
    Path(code): Path<String>,
) -> Result<Json<serde_json::Value>, (StatusCode, String)> {
    let code = normalize_code(&code);
    let invite = sqlx::query_as::<_, InviteRow>(
        "SELECT code, created_by, max_uses, uses, expires_at, created_at, grant_role_id, bound_pubkey FROM invites WHERE code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Invite not found".to_string()))?;

    // A retired code admits nobody, so it stops describing the hub too: an old
    // leaked link used to keep serving the landing and a live online count.
    let now = crate::auth::handlers::unix_timestamp();
    if invite_status(invite.uses, invite.max_uses, invite.expires_at, now) != "live" {
        return Err((
            StatusCode::NOT_FOUND,
            "This invite is no longer valid".to_string(),
        ));
    }

    // Note: grant_role_id is intentionally never surfaced here — a public
    // preview must not leak that an invite grants an elevated role.
    let (member_count, online_count) = public_counts(&state).await?;

    let hub_name =
        sqlx::query_scalar::<_, String>("SELECT value FROM hub_settings WHERE key = 'hub_name'")
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .filter(|v| !v.is_empty())
            .unwrap_or_else(|| state.hub_name.clone());

    let description = crate::routes::hub::read_setting(&state.db, "hub_description")
        .await
        .filter(|d| !d.is_empty());

    Ok(Json(serde_json::json!({
        "hub_name": hub_name,
        "description": description,
        "member_count": member_count,
        "online_count": online_count,
        "landing": crate::routes::hub::read_landing(&state.db).await,
        "code": invite.code,
    })))
}

/// POST /join/:code — requires a valid session token.
/// Validates the invite, increments use_count, and auto-approves the user
/// (bypasses the require_approval gate even when the hub has it enabled).
/// The same role grant applied on the `/auth/verify` registration path is
/// applied here too, via the shared `apply_invite_role_grant` helper (same
/// priority-guard re-check) — whether the invite carries an explicit
/// `grant_role_id` (task #34) or falls back to the hub-level
/// `default_invite_role_id` (invite role policies).
pub async fn join_with_invite(
    State(state): State<Arc<AppState>>,
    user: crate::auth::middleware::AuthUser,
    Path(code): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let code = normalize_code(&code);
    let now = crate::auth::handlers::unix_timestamp();

    let invite = sqlx::query_as::<_, InviteRow>(
        "SELECT code, created_by, max_uses, uses, expires_at, created_at, grant_role_id, bound_pubkey FROM invites WHERE code = $1",
    )
    .bind(&code)
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .ok_or((StatusCode::NOT_FOUND, "Invite not found".to_string()))?;

    // Note: this endpoint is the "existing session, auto-approve" join path,
    // distinct from new-registration invites handled in auth::handlers::verify.
    if let Some(expires_at) = invite.expires_at {
        if now > expires_at {
            return Err((StatusCode::GONE, "Invite has expired".to_string()));
        }
    }
    if let Some(max_uses) = invite.max_uses {
        if invite.uses >= max_uses {
            return Err((StatusCode::GONE, "Invite has been fully used".to_string()));
        }
    }

    // A bound invite names who may redeem it, on this path as on the other
    // one. This session already resolved to a canonical identity, and
    // `AuthUser` carries the master alongside it when one is known.
    let mut candidates = vec![user.public_key.as_str()];
    if let Some(master) = user.identity_id.as_deref() {
        candidates.push(master);
    }
    if !redeemable_by(invite.bound_pubkey.as_deref(), &candidates) {
        return Err((
            StatusCode::FORBIDDEN,
            "This invite was issued to a different key".to_string(),
        ));
    }

    // A farm-token caller who is not yet a member reaches this route past the
    // invite gate (the invite in the path is the gate), so the admission that
    // `/auth/verify` performs for a presented code happens here. A no-op for a
    // member.
    crate::auth::handlers::admit_member(&state, &user.public_key).await?;

    // Increment use count
    sqlx::query("UPDATE invites SET uses = uses + 1 WHERE code = $1")
        .bind(&code)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Auto-approve: an invite vouches for its holder, except where the hub
    // also asks for an application, which a moderator still reads
    // (join-forms.md: invite and application can both be required), or where
    // the ban-evasion flag holds them for review. An invite bound to this key
    // passes the application too: the admin who named the key has decided.
    let bound = invite.bound_pubkey.is_some();
    sqlx::query(
        "UPDATE users SET approval_status = 'approved',
            bound_invite_seat = bound_invite_seat OR $2
         WHERE public_key = $1
         AND NOT EXISTS (SELECT 1 FROM admission_flags WHERE public_key = $1)
         AND ($2 OR NOT EXISTS (SELECT 1 FROM surveys WHERE purpose = 'application' AND enabled = TRUE))",
    )
    .bind(&user.public_key)
    .bind(bound)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Always call the shared helper, even when the invite carries no
    // explicit `grant_role_id` — it falls back to `default_invite_role_id`
    // (hub-level invite role policy) in that case, and is itself a no-op
    // when neither an explicit grant nor a default is in play.
    apply_invite_role_grant(
        &state.db,
        &invite.created_by,
        invite.grant_role_id.as_deref(),
        &user.public_key,
        now,
    )
    .await?;

    Ok(StatusCode::NO_CONTENT)
}

/// Check if the hub requires invites
pub async fn is_invite_only(db: &sqlx::PgPool) -> Result<bool, (StatusCode, String)> {
    let value: Option<String> =
        sqlx::query_scalar("SELECT value FROM hub_settings WHERE key = 'invite_only'")
            .fetch_optional(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(value.as_deref() == Some("true"))
}

/// The refusal a first-contact identity gets on a closed hub when it presents
/// no invite. One copy, shared by `/auth/verify` and the farm-token path in
/// `AuthUser`, so the two doors cannot disagree about what "closed" means.
pub async fn refuse_if_invite_only(db: &sqlx::PgPool) -> Result<(), (StatusCode, String)> {
    if is_invite_only(db).await? {
        return Err((
            StatusCode::FORBIDDEN,
            "This hub requires an invite code".to_string(),
        ));
    }
    Ok(())
}

/// Codes are case-insensitive: stored lowercase (random ones are lowercase
/// hex already) and looked up the same way, so "GameNight" and "gamenight"
/// are one invite.
pub fn normalize_code(code: &str) -> String {
    code.trim().to_ascii_lowercase()
}

fn generate_invite_code() -> String {
    let mut bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut bytes);
    hex::encode(bytes)
}

#[derive(sqlx::FromRow)]
struct InviteRow {
    code: String,
    created_by: String,
    max_uses: Option<i64>,
    uses: i64,
    expires_at: Option<i64>,
    created_at: i64,
    grant_role_id: Option<String>,
    bound_pubkey: Option<String>,
}

/// GET /join/:code — the same URL for a person and for a program.
///
/// This is the link an operator pastes into a chat. A request that does not
/// accept HTML (every API caller) gets the preview JSON. A browser gets:
///
/// - the hosted web client straight away, when the hub hosts one and the admin
///   lists no other client (the client reads the code back out of the path), or
///   when it asks for it with `?client=hosted`;
/// - otherwise the hub's own "Open with..." page: the hosted client if there
///   is one, then the admin's entries, or the hub's address to enter in any
///   client when there is nothing to list.
///
/// `index_html` is `None` when the hub hosts no client.
pub async fn get_join_page_or_info(
    State(state): State<Arc<AppState>>,
    Path(code): Path<String>,
    Query(query): Query<std::collections::HashMap<String, String>>,
    headers: HeaderMap,
    index_html: Option<Arc<[u8]>>,
) -> Response {
    let wants_html = headers
        .get(header::ACCEPT)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|accept| accept.contains("text/html"));
    if !wants_html {
        return join_info_response(state, code).await;
    }

    let serve_client = |bytes: &Arc<[u8]>| {
        crate::web_client::with_html_csp(
            (
                [(header::CONTENT_TYPE, "text/html; charset=utf-8")],
                bytes.to_vec(),
            )
                .into_response(),
        )
    };
    if let Some(bytes) = &index_html {
        if query.get("client").map(String::as_str) == Some("hosted") {
            return serve_client(bytes);
        }
    }
    let entries = match crate::routes::invite_clients::list_entries(&state.db).await {
        Ok(entries) => entries,
        Err((status, message)) => return (status, message).into_response(),
    };
    if let Some(bytes) = &index_html {
        if entries.is_empty() {
            return serve_client(bytes);
        }
    }

    let info = match get_join_info(State(state.clone()), Path(code.clone())).await {
        Ok(json) => json.0,
        Err((status, message)) => return (status, message).into_response(),
    };
    let code = normalize_code(&code);
    let base = hub_base(&state, &headers).await;
    let hosted_href = index_html
        .is_some()
        .then(|| format!("{base}/join/{code}?client=hosted"));
    let page = crate::routes::join_page::render(
        info["hub_name"].as_str().unwrap_or_default(),
        &base,
        &code,
        hosted_href.as_deref(),
        &entries,
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (
                header::CONTENT_SECURITY_POLICY,
                crate::routes::join_page::PAGE_CSP,
            ),
        ],
        page,
    )
        .into_response()
}

async fn join_info_response(state: Arc<AppState>, code: String) -> Response {
    match get_join_info(State(state), Path(code)).await {
        Ok(json) => json.into_response(),
        Err((status, message)) => (status, message).into_response(),
    }
}

/// The hub's own address for the links the page builds: its public URL, else
/// what the browser reached it by.
async fn hub_base(state: &AppState, headers: &HeaderMap) -> String {
    let public = state.public_url().await;
    if !public.is_empty() {
        return public;
    }
    let header_str = |name: &str| headers.get(name).and_then(|v| v.to_str().ok());
    let host = header_str("host").unwrap_or("localhost");
    let scheme = header_str("x-forwarded-proto").unwrap_or("http");
    format!("{scheme}://{host}")
}

/// Members, and connected members minus the invisible ones as the roster
/// reports them: what a public face of the hub (invite preview, hub card) shows.
pub async fn public_counts(state: &AppState) -> Result<(i64, i64), (StatusCode, String)> {
    let db_err = |e: sqlx::Error| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    let members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE is_member")
        .fetch_one(&state.db)
        .await
        .map_err(db_err)?;
    let connected: Vec<String> = state.online_users.read().await.keys().cloned().collect();
    let online: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users WHERE public_key = ANY($1) AND is_member
         AND presence_status IS DISTINCT FROM 'invisible'",
    )
    .bind(&connected)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    Ok((members, online))
}
