use std::sync::Arc;

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::routes::role_models::RoleResponse;
use crate::state::AppState;

// Per-hub member profile field limits.
const BIO_MAX: usize = 500;
const PRONOUNS_MAX: usize = 40;
const STATUS_MESSAGE_MAX: usize = 140;
const ACTIVITIES_MAX: usize = 500;
const COVER_MAX: usize = 400_000;
const FAVORITE_HUBS_MAX: usize = 30;
const FAVORITE_HUB_NAME_MAX: usize = 100;
const FAVORITE_HUB_URL_MAX: usize = 512;
const FAVORITE_HUB_ICON_MAX: usize = 400_000;

/// A single entry in a member's opt-in favorite-hubs list, shown on their
/// profile when `show_hubs` is true. Stored as a JSON array in the nullable
/// `favorite_hubs` TEXT column.
#[derive(Serialize, Deserialize, Clone)]
pub struct FavoriteHub {
    pub url: String,
    pub name: String,
    #[serde(default)]
    pub icon: Option<String>,
}

/// Parse the stored `favorite_hubs` JSON column into a list, defaulting to
/// empty on NULL or malformed JSON (mirrors the old dormant `interests`
/// column's parsing convention).
pub fn parse_favorite_hubs(raw: &Option<String>) -> Vec<FavoriteHub> {
    raw.as_deref()
        .and_then(|s| serde_json::from_str::<Vec<FavoriteHub>>(s).ok())
        .unwrap_or_default()
}

/// Validate a favorite-hubs list against the PATCH /me limits.
const HIDDEN_BADGES_MAX: usize = 200;

fn validate_favorite_hubs(hubs: &[FavoriteHub]) -> Result<(), (StatusCode, String)> {
    if hubs.len() > FAVORITE_HUBS_MAX {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("favorite_hubs must have {FAVORITE_HUBS_MAX} entries or fewer"),
        ));
    }
    for hub in hubs {
        if hub.url.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "favorite_hubs entries must have a non-empty url".to_string(),
            ));
        }
        if hub.name.trim().is_empty() {
            return Err((
                StatusCode::BAD_REQUEST,
                "favorite_hubs entries must have a non-empty name".to_string(),
            ));
        }
        if hub.name.chars().count() > FAVORITE_HUB_NAME_MAX {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("favorite_hubs name must be {FAVORITE_HUB_NAME_MAX} characters or fewer"),
            ));
        }
        if hub.url.chars().count() > FAVORITE_HUB_URL_MAX {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("favorite_hubs url must be {FAVORITE_HUB_URL_MAX} characters or fewer"),
            ));
        }
        if let Some(ref icon) = hub.icon {
            if icon.chars().count() > FAVORITE_HUB_ICON_MAX {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!(
                        "favorite_hubs icon must be {FAVORITE_HUB_ICON_MAX} characters or fewer"
                    ),
                ));
            }
        }
    }
    Ok(())
}

/// Row shape shared by the GET and PATCH `/me` handlers: display_name,
/// approval_status, avatar, bio, pronouns, status_message, activities,
/// accent_color, cover, favorite_hubs, show_hubs, birthday, name_color.
#[allow(clippy::type_complexity)]
type MeProfileRow = (
    Option<String>,
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<bool>,
    Option<String>,
    Option<String>,
);

const ME_SELECT: &str = "SELECT display_name, approval_status, avatar, bio, pronouns, status_message, activities, accent_color, cover, favorite_hubs, show_hubs, birthday, name_color FROM users WHERE public_key = $1";

fn empty_row() -> MeProfileRow {
    (
        None,
        "approved".to_string(),
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
    )
}

async fn is_findable(db: &sqlx::PgPool, pk: &str) -> Result<(bool, bool), (StatusCode, String)> {
    sqlx::query_as("SELECT findable_by_allies, widget_hidden FROM users WHERE public_key = $1")
        .bind(pk)
        .fetch_optional(db)
        .await
        .map(|v| v.unwrap_or((false, false)))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

/// Matches "MM-DD" — month/day only, never a year (privacy). Month 01-12,
/// day 01-31 (02 allows up to 29; callers don't need real per-month/leap-year
/// day counts since no year is stored).
fn is_valid_birthday(s: &str) -> bool {
    let bytes = s.as_bytes();
    if bytes.len() != 5 || bytes[2] != b'-' {
        return false;
    }
    if !bytes[0..2].iter().all(u8::is_ascii_digit) || !bytes[3..5].iter().all(u8::is_ascii_digit) {
        return false;
    }
    let month: u32 = s[0..2].parse().unwrap_or(0);
    let day: u32 = s[3..5].parse().unwrap_or(0);
    if !(1..=12).contains(&month) {
        return false;
    }
    let max_day = match month {
        4 | 6 | 9 | 11 => 30,
        2 => 29,
        _ => 31,
    };
    (1..=max_day).contains(&day)
}

pub async fn me(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<MeResponse>, (StatusCode, String)> {
    let row: Option<MeProfileRow> = sqlx::query_as(ME_SELECT)
        .bind(&user.public_key)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (
        display_name,
        approval_status,
        avatar,
        bio,
        pronouns,
        status_message,
        activities,
        accent_color,
        cover,
        favorite_hubs,
        show_hubs,
        birthday,
        name_color,
    ) = row.unwrap_or_else(empty_row);

    let roles = fetch_user_roles(&state.db, &user.public_key).await?;

    let (findable_by_allies, widget_hidden) = is_findable(&state.db, &user.public_key).await?;
    let hidden_badges = fetch_hidden_badges(&state.db, &user.public_key).await?;
    Ok(Json(MeResponse {
        public_key: user.public_key,
        display_name,
        avatar,
        bio,
        pronouns,
        status_message,
        activities,
        accent_color,
        cover,
        favorite_hubs: parse_favorite_hubs(&favorite_hubs),
        show_hubs: show_hubs.unwrap_or(false),
        findable_by_allies,
        widget_hidden,
        approval_status,
        roles,
        birthday,
        name_color,
        hidden_badges,
    }))
}

pub async fn fetch_hidden_badges(
    db: &sqlx::PgPool,
    pk: &str,
) -> Result<Vec<String>, (StatusCode, String)> {
    let raw: Option<Option<String>> =
        sqlx::query_scalar("SELECT hidden_badges FROM users WHERE public_key = $1")
            .bind(pk)
            .fetch_optional(db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(raw
        .flatten()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default())
}

/// Update a single nullable text profile column with the shared "absent =
/// unchanged, empty string = clear to NULL" semantics, after an optional
/// length check (chars, not bytes).
async fn update_text_field(
    db: &sqlx::PgPool,
    public_key: &str,
    column: &str,
    value: &str,
    max: usize,
    label: &str,
) -> Result<(), (StatusCode, String)> {
    crate::routes::input::check_len(value, max, label)?;
    let stored = if value.is_empty() { None } else { Some(value) };
    // `column` is never user-supplied — it's a hardcoded literal from the
    // handler below — so this format! is not an injection vector.
    sqlx::query(&format!(
        "UPDATE users SET {column} = $1 WHERE public_key = $2"
    ))
    .bind(stored)
    .bind(public_key)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(())
}

/// Every refusal `update_me` can make, checked before the first write: a
/// request answered with a 400 must not have changed anything.
async fn validate_update_me(
    state: &AppState,
    req: &UpdateMeRequest,
) -> Result<(), (StatusCode, String)> {
    use crate::routes::input::check_len;
    if let Some(ref v) = req.bio {
        check_len(v, BIO_MAX, "bio")?;
    }
    if let Some(ref v) = req.pronouns {
        check_len(v, PRONOUNS_MAX, "pronouns")?;
    }
    if let Some(ref v) = req.status_message {
        check_len(v, STATUS_MESSAGE_MAX, "status_message")?;
    }
    if let Some(ref v) = req.activities {
        check_len(v, ACTIVITIES_MAX, "activities")?;
    }
    if let Some(ref v) = req.cover {
        check_len(v, COVER_MAX, "cover")?;
    }
    for (value, label) in [
        (&req.accent_color, "accent_color"),
        (&req.name_color, "name_color"),
    ] {
        if let Some(c) = value {
            if !c.is_empty() && !is_valid_hex_color(c) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    format!("{label} must match #rrggbb"),
                ));
            }
        }
    }
    if let Some(ref hubs) = req.favorite_hubs {
        validate_favorite_hubs(hubs)?;
    }
    if let Some(ref ids) = req.hidden_badges {
        if ids.len() > HIDDEN_BADGES_MAX || ids.iter().any(|i| i.is_empty() || i.len() > 128) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("hidden_badges must be {HIDDEN_BADGES_MAX} non-empty ids or fewer"),
            ));
        }
    }
    if let Some(ref birthday) = req.birthday {
        if !birthday.is_empty() {
            if !crate::routes::hub::birthdays_enabled(&state.db).await {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "birthdays are disabled on this hub".to_string(),
                ));
            }
            if !is_valid_birthday(birthday) {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "birthday must be MM-DD (no year)".to_string(),
                ));
            }
        }
    }
    Ok(())
}

pub async fn update_me(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<UpdateMeRequest>,
) -> Result<Json<MeResponse>, (StatusCode, String)> {
    let pk = &user.public_key;
    validate_update_me(&state, &req).await?;
    // The worn crest can still be refused by its own rules, so it is applied
    // before anything else is written.
    if let Some(ref url) = req.crest_hub_url {
        crate::routes::crest::set_worn(&state, pk, url).await?;
    }
    if let Some(ref name) = req.display_name {
        sqlx::query("UPDATE users SET display_name = $1 WHERE public_key = $2")
            .bind(name)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(ref avatar) = req.avatar {
        update_text_field(&state.db, pk, "avatar", avatar, usize::MAX, "avatar").await?;
    }
    if let Some(ref bio) = req.bio {
        update_text_field(&state.db, pk, "bio", bio, BIO_MAX, "bio").await?;
    }
    if let Some(ref pronouns) = req.pronouns {
        update_text_field(
            &state.db,
            pk,
            "pronouns",
            pronouns,
            PRONOUNS_MAX,
            "pronouns",
        )
        .await?;
    }
    if let Some(ref status) = req.status_message {
        update_text_field(
            &state.db,
            pk,
            "status_message",
            status,
            STATUS_MESSAGE_MAX,
            "status_message",
        )
        .await?;
    }
    if let Some(ref activities) = req.activities {
        update_text_field(
            &state.db,
            pk,
            "activities",
            activities,
            ACTIVITIES_MAX,
            "activities",
        )
        .await?;
    }
    if let Some(ref accent_color) = req.accent_color {
        update_text_field(
            &state.db,
            pk,
            "accent_color",
            accent_color,
            usize::MAX,
            "accent_color",
        )
        .await?;
    }
    if let Some(ref cover) = req.cover {
        update_text_field(&state.db, pk, "cover", cover, COVER_MAX, "cover").await?;
    }
    if let Some(ref name_color) = req.name_color {
        update_text_field(
            &state.db,
            pk,
            "name_color",
            name_color,
            usize::MAX,
            "name_color",
        )
        .await?;
    }
    if let Some(ref hubs) = req.favorite_hubs {
        let stored = if hubs.is_empty() {
            None
        } else {
            Some(serde_json::to_string(hubs).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("serialize error: {e}"),
                )
            })?)
        };
        sqlx::query("UPDATE users SET favorite_hubs = $1 WHERE public_key = $2")
            .bind(stored)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(ref ids) = req.hidden_badges {
        let mut unique: Vec<&String> = Vec::new();
        for id in ids {
            if !unique.contains(&id) {
                unique.push(id);
            }
        }
        let stored = if unique.is_empty() {
            None
        } else {
            Some(serde_json::to_string(&unique).map_err(|e| {
                (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!("serialize error: {e}"),
                )
            })?)
        };
        sqlx::query("UPDATE users SET hidden_badges = $1 WHERE public_key = $2")
            .bind(stored)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(show_hubs) = req.show_hubs {
        sqlx::query("UPDATE users SET show_hubs = $1 WHERE public_key = $2")
            .bind(show_hubs)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(hidden) = req.widget_hidden {
        sqlx::query("UPDATE users SET widget_hidden = $1 WHERE public_key = $2")
            .bind(hidden)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(findable) = req.findable_by_allies {
        sqlx::query("UPDATE users SET findable_by_allies = $1 WHERE public_key = $2")
            .bind(findable)
            .bind(pk)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(ref birthday) = req.birthday {
        update_text_field(&state.db, pk, "birthday", birthday, usize::MAX, "birthday").await?;
    }

    // Return fresh me
    let row: Option<MeProfileRow> = sqlx::query_as(ME_SELECT)
        .bind(pk)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (
        display_name,
        approval_status,
        avatar,
        bio,
        pronouns,
        status_message,
        activities,
        accent_color,
        cover,
        favorite_hubs,
        show_hubs,
        birthday,
        name_color,
    ) = row.unwrap_or_else(empty_row);

    let roles = fetch_user_roles(&state.db, &user.public_key).await?;

    // Roles are already ordered by priority DESC (fetch_user_roles), so the
    // first one carrying a color is the highest-priority role color.
    let role_color = roles.iter().find_map(|r| r.color.clone());
    let resolved_name_color = crate::routes::users::resolve_name_color(
        &crate::routes::users::name_color_mode(&state.db).await,
        role_color.as_deref(),
        name_color.as_deref(),
    );

    // Push the change hub-wide so other clients refresh this user's name/avatar
    // in the member list and on message authors without reconnecting. Only
    // name/avatar, the worn crest (+ the resolved name_color, cheap to
    // compute here) are mirrored elsewhere; the richer profile fields are fetched live when a
    // card opens, so they are deliberately not broadcast.
    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(
            &crate::routes::chat_models::WsServerMessage::MemberUpdated {
                public_key: user.public_key.clone(),
                display_name: display_name.clone(),
                avatar: avatar.clone(),
                name_color: resolved_name_color,
                crest: crate::routes::crest::worn_crests(
                    &state,
                    std::slice::from_ref(&user.public_key),
                )
                .await
                .remove(&user.public_key),
            },
        )
        .unwrap_or_default()
        .as_str(),
    );
    let _ = state.chat_tx.send((
        crate::routes::chat_models::ChatEvent::MemberUpdated {
            public_key: user.public_key.clone(),
        },
        json,
    ));

    let (findable_by_allies, widget_hidden) = is_findable(&state.db, &user.public_key).await?;
    let hidden_badges = fetch_hidden_badges(&state.db, pk).await?;
    Ok(Json(MeResponse {
        public_key: user.public_key,
        display_name,
        avatar,
        bio,
        pronouns,
        status_message,
        activities,
        accent_color,
        cover,
        favorite_hubs: parse_favorite_hubs(&favorite_hubs),
        show_hubs: show_hubs.unwrap_or(false),
        findable_by_allies,
        widget_hidden,
        approval_status,
        roles,
        birthday,
        name_color,
        hidden_badges,
    }))
}

/// Matches `#` followed by exactly 6 hex digits (e.g. `#7c5cff`).
fn is_valid_hex_color(s: &str) -> bool {
    let bytes = s.as_bytes();
    bytes.len() == 7 && bytes[0] == b'#' && bytes[1..].iter().all(|b| b.is_ascii_hexdigit())
}

/// Tells every open client how `pubkey` looks now (name, avatar, name colour,
/// crest), as a `member_updated` frame. For a change the member did not make
/// themselves, such as the hub redesigning the crest they wear (#699).
pub async fn announce_member_updated(state: &AppState, pubkey: &str) {
    let row: Option<(Option<String>, Option<String>, Option<String>)> =
        sqlx::query_as("SELECT display_name, avatar, name_color FROM users WHERE public_key = $1")
            .bind(pubkey)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some((display_name, avatar, name_color)) = row else {
        return;
    };
    let roles = fetch_user_roles(&state.db, pubkey)
        .await
        .unwrap_or_default();
    let role_color = roles.iter().find_map(|r| r.color.clone());
    let name_color = crate::routes::users::resolve_name_color(
        &crate::routes::users::name_color_mode(&state.db).await,
        role_color.as_deref(),
        name_color.as_deref(),
    );
    let pk = pubkey.to_string();
    let crest = crate::routes::crest::worn_crests(state, std::slice::from_ref(&pk))
        .await
        .remove(&pk);
    let json: std::sync::Arc<str> = std::sync::Arc::from(
        serde_json::to_string(
            &crate::routes::chat_models::WsServerMessage::MemberUpdated {
                public_key: pk.clone(),
                display_name,
                avatar,
                name_color,
                crest,
            },
        )
        .unwrap_or_default()
        .as_str(),
    );
    let _ = state.chat_tx.send((
        crate::routes::chat_models::ChatEvent::MemberUpdated { public_key: pk },
        json,
    ));
}

async fn fetch_user_roles(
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
        let perms: Vec<String> =
            sqlx::query_scalar("SELECT permission FROM role_permissions WHERE role_id = $1")
                .bind(&role.id)
                .fetch_all(db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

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

#[derive(Serialize, Deserialize)]
pub struct MeResponse {
    pub public_key: String,
    pub display_name: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub bio: Option<String>,
    #[serde(default)]
    pub pronouns: Option<String>,
    #[serde(default)]
    pub status_message: Option<String>,
    #[serde(default)]
    pub activities: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub cover: Option<String>,
    #[serde(default)]
    pub favorite_hubs: Vec<FavoriteHub>,
    #[serde(default)]
    pub show_hubs: bool,
    /// Ids of badges hidden from other members on this card.
    #[serde(default)]
    pub hidden_badges: Vec<String>,
    /// Listed to allied hubs' members (alliance-member-discovery.md). Off by default.
    #[serde(default)]
    pub findable_by_allies: bool,
    /// Left out of the hub's public online widget, whatever its mode.
    #[serde(default)]
    pub widget_hidden: bool,
    #[serde(default = "default_approval_status")]
    pub approval_status: String,
    #[serde(default)]
    pub roles: Vec<RoleResponse>,
    /// "MM-DD", never a year. `null` when unset. The owner's own GET /me
    /// always returns the stored value regardless of `birthdays_enabled`.
    #[serde(default)]
    pub birthday: Option<String>,
    /// "#rrggbb" nickname color override, or `null` when unset. This is the
    /// raw stored value, not the server-resolved color shown to other
    /// members — see `routes::users::resolve_name_color` for that.
    #[serde(default)]
    pub name_color: Option<String>,
}

fn default_approval_status() -> String {
    "approved".to_string()
}

#[derive(Deserialize)]
pub struct UpdateMeRequest {
    #[serde(default)]
    pub display_name: Option<String>,
    /// The hub whose crest this member wears here (hub-crest.md); empty
    /// to wear none.
    #[serde(default)]
    pub crest_hub_url: Option<String>,
    #[serde(default)]
    pub avatar: Option<String>,
    #[serde(default)]
    pub bio: Option<String>,
    #[serde(default)]
    pub pronouns: Option<String>,
    #[serde(default)]
    pub status_message: Option<String>,
    #[serde(default)]
    pub activities: Option<String>,
    #[serde(default)]
    pub accent_color: Option<String>,
    #[serde(default)]
    pub cover: Option<String>,
    #[serde(default)]
    pub favorite_hubs: Option<Vec<FavoriteHub>>,
    #[serde(default)]
    pub show_hubs: Option<bool>,
    /// Full replacement of the hidden-badge ids; `[]` unhides all.
    #[serde(default)]
    pub hidden_badges: Option<Vec<String>>,
    #[serde(default)]
    pub findable_by_allies: Option<bool>,
    #[serde(default)]
    pub widget_hidden: Option<bool>,
    /// "MM-DD", never a year. Empty string clears it. Rejected with 400 when
    /// `birthdays_enabled` is false hub-wide, or when the format doesn't
    /// match "MM-DD" with a valid month/day.
    #[serde(default)]
    pub birthday: Option<String>,
    /// "#rrggbb" nickname color override. Empty string clears it, same
    /// semantics as `accent_color`.
    #[serde(default)]
    pub name_color: Option<String>,
}

#[derive(sqlx::FromRow)]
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

/// Leave this hub: `DELETE /me`.
///
/// The same cleanup as a hub kick or a ban (`moderation::exit`): the name and
/// what the person wrote stay, everything else the hub held for them goes.
/// Self only; removing someone else is moderation's job.
///
/// Clearing `is_member` re-arms the invite gate, so on an invite-only hub a
/// return needs a new invite. That is intended, and the client says so before
/// asking.
pub async fn leave_hub(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<StatusCode, (StatusCode, String)> {
    let pk = &user.public_key;
    let db_err = |e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));

    // The owner cannot leave: the hub would have nobody who can administer it,
    // and unlike every other member there is no one left to let them back in.
    // Transferring ownership first is the documented path.
    let is_owner: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM user_roles WHERE user_public_key = $1 AND role_id = 'builtin-owner'",
    )
    .bind(pk)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    if is_owner > 0 {
        return Err((
            StatusCode::CONFLICT,
            "The owner cannot leave; transfer ownership first".to_string(),
        ));
    }

    crate::routes::moderation::exit::end_membership(
        &state,
        pk,
        crate::routes::moderation::exit::Exit::Left,
        Some(pk),
    )
    .await?;

    crate::apps::events::publish_hub_event(
        &state,
        "member.left",
        Some(pk),
        Some(pk),
        None,
        serde_json::json!({}),
    )
    .await;

    Ok(StatusCode::NO_CONTENT)
}
