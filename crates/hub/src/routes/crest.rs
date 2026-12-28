//! The hub crest (hub-crest.md): the mark this hub gives its members, and the
//! crests its own members wear from other hubs.
//!
//! The crest's hub is the authority on it: another hub asks
//! `GET /crest/{pubkey}` for a member's level and `GET /crest` for the looks,
//! caches both, and serves the images itself so its members never contact the
//! crest's hub while reading a channel.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use axum::{
    extract::{Path, Query, State},
    http::{header, StatusCode},
    response::Response,
    Json,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::AuthUser;
use crate::permissions::{self, BADGES_MANAGE, HUB_SETTINGS};
use crate::routes::hub::{load_hub_url, read_setting, upsert_setting};
use crate::state::AppState;

type ApiResult<T> = Result<T, (StatusCode, String)>;

fn db_err(e: sqlx::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

fn bad(m: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, m.to_string())
}

const TEXT_MAX: usize = 10;
const ICON_MAX: usize = 16;
const ALT_MAX: usize = 120;
const IMAGE_MAX_BYTES: usize = 64 * 1024;
const IMAGE_HEIGHT: u32 = 72;
const URL_MAX: usize = 512;
const NAME_MAX: usize = 100;
/// Level 0 and a badge's ten levels.
const LEVELS_MAX: usize = 11;
const DEF_MAX_BYTES: usize = 64 * 1024;
const BLOCKLIST_MAX: usize = 200;
/// How long another hub's answer is trusted before it is asked again: leaving
/// that hub takes the crest off here within this long.
const REMOTE_TTL_SECS: i64 = 3600;
const FETCH_TIMEOUT: Duration = Duration::from_secs(4);
/// Members re-checked per worker tick, oldest first.
const REFRESH_BATCH: i64 = 200;

// ---------------------------------------------------------------------------
// This hub's own crest
// ---------------------------------------------------------------------------

/// One level's look as the public sees it.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct CrestLevel {
    pub level: i32,
    /// The badge level's name; empty for level 0, "member".
    #[serde(default)]
    pub name: String,
    /// `editor` or `image`.
    pub kind: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    /// One or two `#rrggbb` colours: a fill or a gradient.
    #[serde(default)]
    pub colors: Vec<String>,
    /// Path of the image on the crest's hub, relative to its URL.
    #[serde(default)]
    pub image_url: Option<String>,
    #[serde(default)]
    pub alt: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Crest {
    pub enabled: bool,
    pub hub_name: String,
    pub hub_public_key: String,
    pub badge_id: Option<String>,
    /// Whether the hub card opened from a crest invites to join.
    pub show_join_button: bool,
    pub levels: Vec<CrestLevel>,
    /// Members, rounded down to ten like the directory listing. Only on
    /// `GET /crest` of a hub that gives a crest: the hub card shows it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_count_approx: Option<i64>,
    /// Connected members, not counting invisible ones, under the same rule.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub online_count: Option<i64>,
}

#[derive(sqlx::FromRow)]
struct LevelRow {
    level: i32,
    kind: String,
    icon: Option<String>,
    text: Option<String>,
    colors: Option<String>,
    image_hash: Option<String>,
    alt: Option<String>,
}

async fn badge_level_names(db: &sqlx::PgPool, badge_id: &str) -> HashMap<i32, String> {
    sqlx::query_as::<_, (i32, String)>("SELECT level, name FROM badge_levels WHERE badge_id = $1")
        .bind(badge_id)
        .fetch_all(db)
        .await
        .unwrap_or_default()
        .into_iter()
        .collect()
}

async fn linked_badge(db: &sqlx::PgPool) -> Option<String> {
    read_setting(db, "crest_badge_id")
        .await
        .filter(|v| !v.is_empty())
}

pub async fn load_own(state: &AppState) -> ApiResult<Crest> {
    let db = &state.db;
    let enabled = read_setting(db, "crest_enabled").await.as_deref() == Some("true");
    let badge_id = linked_badge(db).await;
    let names = match &badge_id {
        Some(id) => badge_level_names(db, id).await,
        None => HashMap::new(),
    };
    let rows: Vec<LevelRow> = sqlx::query_as(
        "SELECT level, kind, icon, text, colors, image_hash, alt FROM crest_levels ORDER BY level",
    )
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    let levels = rows
        .into_iter()
        .map(|r| CrestLevel {
            level: r.level,
            name: names.get(&r.level).cloned().unwrap_or_default(),
            kind: r.kind,
            icon: r.icon,
            text: r.text,
            colors: r
                .colors
                .map(|c| c.split(',').map(str::to_string).collect())
                .unwrap_or_default(),
            image_url: r
                .image_hash
                .map(|h| format!("/crest/image/{}?v={}", r.level, &h[..12])),
            alt: r.alt,
        })
        .collect();
    Ok(Crest {
        enabled,
        hub_name: crate::routes::hub::current_hub_name(state).await,
        hub_public_key: state.hub_identity.public_key_hex(),
        badge_id,
        show_join_button: read_setting(db, "crest_show_join").await.as_deref() != Some("false"),
        levels,
        member_count_approx: None,
        online_count: None,
    })
}

/// GET /crest. Public: another hub reads it to draw this hub's crest.
pub async fn get_crest(State(state): State<Arc<AppState>>) -> ApiResult<Json<Crest>> {
    let mut crest = load_own(&state).await?;
    // The counts are the hub card's, so only a hub that gives a crest, and
    // so has a card, publishes them.
    if crest.enabled {
        let (members, online) = crate::routes::invites::public_counts(&state).await?;
        crest.member_count_approx = Some(members / 10 * 10);
        crest.online_count = Some(online);
    }
    Ok(Json(crest))
}

/// GET /crest/image/{level}. Public.
pub async fn get_image(
    State(state): State<Arc<AppState>>,
    Path(level): Path<i32>,
) -> ApiResult<Response> {
    let row: Option<(Vec<u8>, String)> = sqlx::query_as(
        "SELECT image, image_mime FROM crest_levels WHERE level = $1 AND image IS NOT NULL",
    )
    .bind(level)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let (bytes, mime) = row.ok_or((StatusCode::NOT_FOUND, "No such crest image".to_string()))?;
    image_response(bytes, &mime)
}

fn image_response(bytes: Vec<u8>, mime: &str) -> ApiResult<Response> {
    Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "public, max-age=86400")
        .body(bytes.into())
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

#[derive(Serialize)]
pub struct HeldLevel {
    pub level: i32,
}

/// The level a member of this hub holds, or `None` for anyone else or when
/// this hub gives no crest. `pubkey` may be the roster key or the master.
pub async fn held_level(state: &AppState, pubkey: &str) -> ApiResult<Option<i32>> {
    let db = &state.db;
    if read_setting(db, "crest_enabled").await.as_deref() != Some("true") {
        return Ok(None);
    }
    let member: Option<String> = sqlx::query_scalar(
        "SELECT public_key FROM users
         WHERE (public_key = $1 OR identity_id = $1) AND is_member
           AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.target_public_key = users.public_key)
         LIMIT 1",
    )
    .bind(pubkey)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    let Some(member) = member else {
        return Ok(None);
    };
    let earned: i32 = match linked_badge(db).await {
        Some(badge) => sqlx::query_scalar(
            "SELECT level FROM badge_awards WHERE badge_id = $1 AND subject_pubkey = $2",
        )
        .bind(badge)
        .bind(&member)
        .fetch_optional(db)
        .await
        .map_err(db_err)?
        .unwrap_or(0),
        None => 0,
    };
    // A level the admin has not drawn yet (a badge level added later) shows
    // the highest drawn one below it.
    let drawn: Option<i32> =
        sqlx::query_scalar("SELECT MAX(level) FROM crest_levels WHERE level <= $1")
            .bind(earned)
            .fetch_one(db)
            .await
            .map_err(db_err)?;
    Ok(drawn)
}

/// GET /crest/{pubkey}. Public, like `GET /identity/{pubkey}/certs`: whether
/// someone is a member here is already readable there.
pub async fn get_held(
    State(state): State<Arc<AppState>>,
    Path(pubkey): Path<String>,
) -> ApiResult<Json<HeldLevel>> {
    match held_level(&state, &pubkey).await? {
        Some(level) => Ok(Json(HeldLevel { level })),
        None => Err((
            StatusCode::NOT_FOUND,
            "No crest for this identity".to_string(),
        )),
    }
}

#[derive(Deserialize)]
pub struct LevelRequest {
    pub level: i32,
    pub kind: String,
    #[serde(default)]
    pub icon: Option<String>,
    #[serde(default)]
    pub text: Option<String>,
    #[serde(default)]
    pub colors: Vec<String>,
    /// A base64 `data:` URL. Absent on an `image` level keeps its image.
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub alt: Option<String>,
}

#[derive(Deserialize)]
pub struct CrestRequest {
    pub enabled: bool,
    #[serde(default)]
    pub badge_id: Option<String>,
    #[serde(default = "yes")]
    pub show_join_button: bool,
    pub levels: Vec<LevelRequest>,
}

fn yes() -> bool {
    true
}

fn is_hex_color(c: &str) -> bool {
    c.len() == 7 && c.starts_with('#') && c[1..].chars().all(|ch| ch.is_ascii_hexdigit())
}

struct Image {
    bytes: Vec<u8>,
    mime: &'static str,
    hash: String,
}

async fn ingest_image(data_url: &str) -> ApiResult<Image> {
    use base64::Engine;
    let (head, body) = data_url
        .split_once(',')
        .ok_or_else(|| bad("image must be a base64 data: URL"))?;
    if !(head.starts_with("data:") && head.ends_with(";base64")) {
        return Err(bad("image must be a base64 data: URL"));
    }
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body)
        .map_err(|_| bad("image must be a base64 data: URL"))?;
    let img =
        crate::sticker_image::canonicalize_with(raw, IMAGE_MAX_BYTES, crate::sticker_image::CREST)
            .await
            .map_err(|e| match e {
                crate::sticker_image::IngestError::TooLarge(m) => {
                    (StatusCode::PAYLOAD_TOO_LARGE, m)
                }
                crate::sticker_image::IngestError::NotAnImage(m) => (StatusCode::BAD_REQUEST, m),
            })?;
    if img.height != IMAGE_HEIGHT || img.width > 4 * IMAGE_HEIGHT {
        return Err(bad("a crest image is 72 px high and at most 288 px wide"));
    }
    let hash = hex::encode(Sha256::digest(&img.bytes));
    Ok(Image {
        bytes: img.bytes,
        mime: img.mime,
        hash,
    })
}

/// PUT /admin/crest: the whole definition at once. Requires `badges.manage`.
pub async fn put_crest(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CrestRequest>,
) -> ApiResult<Json<Crest>> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(BADGES_MANAGE)?;

    let badge_id = req.badge_id.filter(|b| !b.is_empty());
    let top = match &badge_id {
        Some(id) => {
            let names = badge_level_names(&state.db, id).await;
            if names.is_empty() {
                return Err(bad("badge_id names no badge with levels"));
            }
            names.keys().copied().max().unwrap_or(0)
        }
        None => 0,
    };
    let mut seen = std::collections::HashSet::new();
    let mut images: HashMap<i32, Image> = HashMap::new();
    for l in &req.levels {
        if l.level < 0 || l.level > top || !seen.insert(l.level) {
            return Err(bad("levels run from 0 to the badge's top level, once each"));
        }
        if !l.colors.iter().all(|c| is_hex_color(c)) || l.colors.len() > 2 {
            return Err(bad("colors are one or two #rrggbb values"));
        }
        match l.kind.as_str() {
            "editor" => {
                let text = l.text.as_deref().unwrap_or("").trim();
                let icon = l.icon.as_deref().unwrap_or("").trim();
                if text.chars().count() > TEXT_MAX || icon.chars().count() > ICON_MAX {
                    return Err(bad(
                        "a crest text is up to 10 characters, an icon one emoji",
                    ));
                }
                if text.is_empty() && icon.is_empty() {
                    return Err(bad("an editor crest needs a text or an icon"));
                }
                if l.colors.is_empty() {
                    return Err(bad("an editor crest needs a background colour"));
                }
            }
            "image" => {
                let alt = l.alt.as_deref().unwrap_or("").trim();
                if alt.is_empty() || alt.chars().count() > ALT_MAX {
                    return Err(bad("an image crest needs alt text of up to 120 characters"));
                }
                if let Some(data) = l.image.as_deref() {
                    images.insert(l.level, ingest_image(data).await?);
                }
            }
            _ => return Err(bad("kind is editor or image")),
        }
    }
    if req.enabled && !seen.contains(&0) {
        return Err(bad("a crest needs a look for level 0, every member's"));
    }

    let mut tx = state.db.begin().await.map_err(db_err)?;
    // Images not re-sent are carried over from the rows being replaced.
    let kept: Vec<(i32, Vec<u8>, String, String)> = sqlx::query_as(
        "SELECT level, image, image_mime, image_hash FROM crest_levels WHERE image IS NOT NULL",
    )
    .fetch_all(&mut *tx)
    .await
    .map_err(db_err)?;
    let mut kept: HashMap<i32, (Vec<u8>, String, String)> = kept
        .into_iter()
        .map(|(l, b, m, h)| (l, (b, m, h)))
        .collect();
    sqlx::query("DELETE FROM crest_levels")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for l in &req.levels {
        let (image, mime, hash) = if l.kind == "image" {
            match images.remove(&l.level) {
                Some(i) => (Some(i.bytes), Some(i.mime.to_string()), Some(i.hash)),
                None => match kept.remove(&l.level) {
                    Some((b, m, h)) => (Some(b), Some(m), Some(h)),
                    None => return Err(bad("an image crest needs an image")),
                },
            }
        } else {
            (None, None, None)
        };
        sqlx::query(
            "INSERT INTO crest_levels (level, kind, icon, text, colors, image, image_mime, image_hash, alt)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)",
        )
        .bind(l.level)
        .bind(&l.kind)
        .bind(l.icon.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .bind(l.text.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .bind(Some(l.colors.join(",")).filter(|s| !s.is_empty()))
        .bind(image)
        .bind(mime)
        .bind(hash)
        .bind(l.alt.as_deref().map(str::trim).filter(|s| !s.is_empty()))
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;

    upsert_setting(
        &state.db,
        "crest_enabled",
        if req.enabled { "true" } else { "false" },
    )
    .await?;
    upsert_setting(
        &state.db,
        "crest_badge_id",
        badge_id.as_deref().unwrap_or(""),
    )
    .await?;
    upsert_setting(
        &state.db,
        "crest_show_join",
        if req.show_join_button {
            "true"
        } else {
            "false"
        },
    )
    .await?;
    let own = load_own(&state).await?;
    // Members wearing this hub's crest read it from the cache: refresh every
    // copy that is this hub's own now, not at the next stale pass.
    let own_urls: Vec<String> =
        sqlx::query_scalar("SELECT hub_url FROM crest_remote WHERE is_self")
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    for url in &own_urls {
        let _ = cache_crest(&state, url, own.clone(), true).await;
    }
    // Open clients redraw every member wearing it (#699).
    let wearers: Vec<String> = sqlx::query_scalar(
        "SELECT public_key FROM users
          WHERE crest_level IS NOT NULL AND crest_hub_url = ANY($1)",
    )
    .bind(&own_urls)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let announce = state.clone();
    tokio::spawn(async move {
        for pk in wearers {
            crate::routes::me::announce_member_updated(&announce, &pk).await;
        }
    });
    Ok(Json(own))
}

// ---------------------------------------------------------------------------
// Which other hubs' crests this hub shows
// ---------------------------------------------------------------------------

#[derive(Serialize, Deserialize, Clone)]
pub struct CrestPolicy {
    /// `all`, `allies` or `none`.
    pub policy: String,
    #[serde(default)]
    pub blocklist: Vec<String>,
}

pub async fn load_policy(db: &sqlx::PgPool) -> CrestPolicy {
    CrestPolicy {
        policy: read_setting(db, "crest_policy")
            .await
            .unwrap_or_else(|| "all".to_string()),
        blocklist: read_setting(db, "crest_blocklist")
            .await
            .and_then(|v| serde_json::from_str(&v).ok())
            .unwrap_or_default(),
    }
}

/// GET /admin/crest/policy. Requires `hub.settings`.
pub async fn get_policy(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> ApiResult<Json<CrestPolicy>> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_SETTINGS)?;
    Ok(Json(load_policy(&state.db).await))
}

/// PUT /admin/crest/policy. Requires `hub.settings`.
pub async fn put_policy(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CrestPolicy>,
) -> ApiResult<Json<CrestPolicy>> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(HUB_SETTINGS)?;
    if !matches!(req.policy.as_str(), "all" | "allies" | "none") {
        return Err(bad("policy is all, allies or none"));
    }
    let blocklist: Vec<String> = req.blocklist.iter().map(|u| normalize_url(u)).collect();
    if blocklist.len() > BLOCKLIST_MAX || blocklist.iter().any(|u| !valid_url(u)) {
        return Err(bad("blocklist holds up to 200 hub URLs"));
    }
    upsert_setting(&state.db, "crest_policy", &req.policy).await?;
    upsert_setting(
        &state.db,
        "crest_blocklist",
        &serde_json::to_string(&blocklist).unwrap_or_else(|_| "[]".into()),
    )
    .await?;
    Ok(Json(load_policy(&state.db).await))
}

fn normalize_url(u: &str) -> String {
    u.trim().trim_end_matches('/').to_string()
}

fn valid_url(u: &str) -> bool {
    u.len() <= URL_MAX && (u.starts_with("https://") || u.starts_with("http://"))
}

// ---------------------------------------------------------------------------
// Crests worn here, from other hubs
// ---------------------------------------------------------------------------

/// A crest as members of this hub see it next to someone's name.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct WornCrest {
    pub hub_url: String,
    pub hub_name: String,
    pub level: i32,
    pub level_name: String,
    pub kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    pub colors: Vec<String>,
    /// The copy of the image on the hub that answers. `from` is the hub that
    /// made it: a hub allied with that one fetches it there on first use.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub image_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
    /// False while the crest's hub could not be asked: what is shown is what
    /// it last said.
    pub verified: bool,
}

/// Sets the crest `pubkey` wears here, or clears it with an empty URL, and
/// asks the crest's hub at once. Refused only when that hub answers that
/// they hold none; an unreachable hub leaves it pending, unverified.
pub async fn set_worn(state: &AppState, pubkey: &str, hub_url: &str) -> ApiResult<()> {
    let url = normalize_url(hub_url);
    if url.is_empty() {
        sqlx::query(
            "UPDATE users SET crest_hub_url = NULL, crest_level = NULL, crest_checked_at = NULL,
                              crest_verified = FALSE WHERE public_key = $1",
        )
        .bind(pubkey)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        return Ok(());
    }
    if !valid_url(&url) {
        return Err(bad(
            "crest_hub_url must be an http(s) URL of up to 512 characters",
        ));
    }
    match ask(state, &url, pubkey).await {
        Answer::Holds(level) => store(state, pubkey, Some(&url), Some(level), true).await,
        Answer::None => Err(bad("that hub gives you no crest")),
        Answer::Unreachable => store(state, pubkey, Some(&url), None, false).await,
    }
}

async fn store(
    state: &AppState,
    pubkey: &str,
    url: Option<&str>,
    level: Option<i32>,
    verified: bool,
) -> ApiResult<()> {
    sqlx::query(
        "UPDATE users SET crest_hub_url = $2, crest_level = COALESCE($3, crest_level),
                          crest_checked_at = $4, crest_verified = $5
         WHERE public_key = $1",
    )
    .bind(pubkey)
    .bind(url)
    .bind(level)
    .bind(unix_timestamp())
    .bind(verified)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

enum Answer {
    Holds(i32),
    None,
    Unreachable,
}

/// The member's level at `url`, refreshing that hub's crest in the cache.
/// This hub's own crest is answered locally.
async fn ask(state: &AppState, url: &str, pubkey: &str) -> Answer {
    if is_self(state, url).await {
        let crest = match load_own(state).await {
            Ok(c) => c,
            Err(_) => return Answer::Unreachable,
        };
        if cache_crest(state, url, crest, true).await.is_err() {
            return Answer::Unreachable;
        }
        return match held_level(state, pubkey).await {
            Ok(Some(l)) => Answer::Holds(l),
            Ok(None) => Answer::None,
            Err(_) => Answer::Unreachable,
        };
    }
    if refresh_remote(state, url).await.is_err() {
        return Answer::Unreachable;
    }
    match get_capped(state, &format!("{url}/crest/{pubkey}"), 1024).await {
        Some((status, _)) if status == reqwest::StatusCode::NOT_FOUND => Answer::None,
        Some((status, body)) if status.is_success() => {
            match serde_json::from_slice::<serde_json::Value>(&body) {
                Ok(v) => v["level"]
                    .as_i64()
                    .and_then(|l| i32::try_from(l).ok())
                    .map(Answer::Holds)
                    .unwrap_or(Answer::Unreachable),
                Err(_) => Answer::Unreachable,
            }
        }
        _ => Answer::Unreachable,
    }
}

/// Whether `url` is this hub: its configured `hub_url`, an address already
/// recognised, or one whose `/info` answers with this hub's key. The last
/// covers a hub with no `hub_url` setting, which would otherwise read its own
/// crest from a cache that the owner's changes never reach.
async fn is_self(state: &AppState, url: &str) -> bool {
    if url == normalize_url(&load_hub_url(state).await) {
        return true;
    }
    let known: Option<bool> =
        sqlx::query_scalar("SELECT is_self FROM crest_remote WHERE hub_url = $1")
            .bind(url)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    if known == Some(true) {
        return true;
    }
    let own = state.hub_identity.public_key_hex();
    match get_capped(state, &format!("{url}/info"), 64 * 1024).await {
        Some((status, body)) if status.is_success() => {
            serde_json::from_slice::<serde_json::Value>(&body)
                .ok()
                .is_some_and(|v| v["public_key"].as_str() == Some(own.as_str()))
        }
        _ => false,
    }
}

/// Fetches another hub's crest and its images when the cached copy is stale.
async fn refresh_remote(state: &AppState, url: &str) -> Result<(), ()> {
    let fetched_at: Option<i64> =
        sqlx::query_scalar("SELECT fetched_at FROM crest_remote WHERE hub_url = $1")
            .bind(url)
            .fetch_optional(&state.db)
            .await
            .map_err(|_| ())?;
    if fetched_at.is_some_and(|t| unix_timestamp() - t < REMOTE_TTL_SECS) {
        return Ok(());
    }
    let (status, body) = get_capped(state, &format!("{url}/crest"), DEF_MAX_BYTES)
        .await
        .ok_or(())?;
    if !status.is_success() {
        return Err(());
    }
    let crest: Crest = serde_json::from_slice(&body).map_err(|_| ())?;
    cache_crest(state, url, sanitize(crest), false).await
}

/// Stores a crest definition, with its images copied here and each level's
/// `image_url` pointing at the copy.
async fn cache_crest(state: &AppState, url: &str, mut crest: Crest, local: bool) -> Result<(), ()> {
    for level in crest.levels.iter_mut() {
        let Some(path) = level.image_url.take() else {
            continue;
        };
        let bytes = if local {
            sqlx::query_scalar::<_, Vec<u8>>("SELECT image FROM crest_levels WHERE level = $1")
                .bind(level.level)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten()
        } else {
            fetch_image(state, url, &path).await
        };
        let Some(bytes) = bytes else {
            continue;
        };
        let hash = hex::encode(Sha256::digest(&bytes));
        keep_image(state, &hash, &bytes).await;
        level.image_url = Some(format!("/crests/image/{hash}"));
    }
    let def = serde_json::to_value(&crest).map_err(|_| ())?;
    sqlx::query(
        "INSERT INTO crest_remote (hub_url, def, fetched_at, is_self) VALUES ($1, $2, $3, $4)
         ON CONFLICT (hub_url) DO UPDATE SET def = excluded.def, fetched_at = excluded.fetched_at,
                                             is_self = excluded.is_self",
    )
    .bind(url)
    .bind(def)
    .bind(unix_timestamp())
    .bind(local)
    .execute(&state.db)
    .await
    .map_err(|_| ())?;
    Ok(())
}

/// Caches an image under its hash; answers its type.
async fn keep_image(state: &AppState, hash: &str, bytes: &[u8]) -> &'static str {
    let mime = if bytes.starts_with(b"\x89PNG") {
        "image/png"
    } else {
        "image/webp"
    };
    let _ = sqlx::query(
        "INSERT INTO crest_remote_images (hash, mime, data) VALUES ($1, $2, $3)
         ON CONFLICT (hash) DO NOTHING",
    )
    .bind(hash)
    .bind(mime)
    .bind(bytes)
    .execute(&state.db)
    .await;
    mime
}

async fn fetch_image(state: &AppState, url: &str, path: &str) -> Option<Vec<u8>> {
    if !path.starts_with('/') {
        return None;
    }
    let (status, bytes) = get_capped(state, &format!("{url}{path}"), IMAGE_MAX_BYTES).await?;
    // Served again from here: only a PNG or WebP is kept.
    let known = matches!(
        image::guess_format(&bytes),
        Ok(image::ImageFormat::Png | image::ImageFormat::WebP)
    );
    (status.is_success() && known).then_some(bytes)
}

/// A GET to another hub through the SSRF check, its body read up to `max`
/// bytes; `None` when it fails or the body is larger.
async fn get_capped(
    state: &AppState,
    url: &str,
    max: usize,
) -> Option<(reqwest::StatusCode, Vec<u8>)> {
    let mut resp =
        crate::routes::preview::fetch_checked(url, state.allow_private_webhooks, FETCH_TIMEOUT)
            .await
            .ok()?;
    let status = resp.status();
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.ok()? {
        body.extend_from_slice(&chunk);
        if body.len() > max {
            return None;
        }
    }
    Some((status, body))
}

/// Another hub's definition held to the limits this hub would accept itself,
/// since its members will see it.
fn sanitize(mut crest: Crest) -> Crest {
    let cut = |s: &mut Option<String>, n: usize| {
        if let Some(v) = s {
            *v = v.chars().take(n).collect();
        }
    };
    crest.hub_name = crest.hub_name.chars().take(100).collect();
    crest.levels.truncate(LEVELS_MAX);
    for l in crest.levels.iter_mut() {
        l.name = l.name.chars().take(64).collect();
        cut(&mut l.text, TEXT_MAX);
        cut(&mut l.icon, ICON_MAX);
        cut(&mut l.alt, ALT_MAX);
        l.colors.retain(|c| is_hex_color(c));
        l.colors.truncate(2);
        if l.kind != "image" {
            l.kind = "editor".to_string();
        }
    }
    crest
}

/// GET /crests/image/{hash}: this hub's copy of another hub's crest image.
/// Public like a sticker: an `<img>` sends no token, the bytes are a public
/// crest, and the hash names content rather than anybody.
pub async fn get_cached_image(
    State(state): State<Arc<AppState>>,
    Path(hash): Path<String>,
    Query(q): Query<ImageQuery>,
) -> ApiResult<Response> {
    let row: Option<(Vec<u8>, String)> =
        sqlx::query_as("SELECT data, mime FROM crest_remote_images WHERE hash = $1")
            .bind(&hash)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    if let Some((bytes, mime)) = row {
        return image_response(bytes, &mime);
    }
    let none = || (StatusCode::NOT_FOUND, "No such crest image".to_string());
    let from = q.from.filter(|_| is_hash(&hash)).ok_or_else(none)?;
    let ally: String = sqlx::query_scalar(
        "SELECT hub_url FROM alliance_members WHERE hub_public_key = $1 LIMIT 1",
    )
    .bind(&from)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .filter(|_| from != state.hub_identity.public_key_hex())
    .ok_or_else(none)?;
    let bytes = fetch_image(
        &state,
        &normalize_url(&ally),
        &format!("/crests/image/{hash}"),
    )
    .await
    .filter(|b| hex::encode(Sha256::digest(b)) == hash)
    .ok_or_else(none)?;
    let mime = keep_image(&state, &hash, &bytes).await;
    image_response(bytes, mime)
}

#[derive(Deserialize)]
pub struct ImageQuery {
    /// Public key of the hub that made the copy.
    pub from: Option<String>,
}

fn is_hash(h: &str) -> bool {
    h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())
}

/// A crest an ally says one of its members wears: held to this hub's limits
/// and policy, its image nowhere but on a hub.
pub fn from_ally(mut crest: WornCrest, shown: &Shown) -> Option<WornCrest> {
    crest.hub_url = normalize_url(&crest.hub_url);
    if !valid_url(&crest.hub_url) || !shown.allows(&crest.hub_url, false) {
        return None;
    }
    crest.hub_name = crest.hub_name.chars().take(NAME_MAX).collect();
    crest.level_name = crest.level_name.chars().take(NAME_MAX).collect();
    let cut = |s: &mut Option<String>, n: usize| {
        if let Some(v) = s {
            *v = v.chars().take(n).collect();
        }
    };
    cut(&mut crest.icon, ICON_MAX);
    cut(&mut crest.text, TEXT_MAX);
    cut(&mut crest.alt, ALT_MAX);
    crest.colors.truncate(2);
    let ours = |u: &String| {
        let rest = u.strip_prefix("/crests/image/").unwrap_or_default();
        let (hash, from) = rest.split_once("?from=").unwrap_or((rest, ""));
        is_hash(hash) && is_hash(from)
    };
    crest.image_url = crest.image_url.filter(ours);
    Some(crest)
}

/// Which crests this hub lets show.
pub struct Shown {
    policy: CrestPolicy,
    own: String,
    allies: Vec<String>,
}

impl Shown {
    pub async fn load(state: &AppState) -> Self {
        let policy = load_policy(&state.db).await;
        let allies = if policy.policy == "allies" {
            sqlx::query_scalar::<_, String>("SELECT DISTINCT hub_url FROM alliance_members")
                .fetch_all(&state.db)
                .await
                .unwrap_or_default()
                .iter()
                .map(|u| normalize_url(u))
                .collect()
        } else {
            Vec::new()
        };
        Self {
            policy,
            own: normalize_url(&load_hub_url(state).await),
            allies,
        }
    }

    fn allows(&self, url: &str, is_self: bool) -> bool {
        // This hub's own crest is always one of "allies", hub_url or not.
        let near = || is_self || url == self.own || self.allies.iter().any(|a| a == url);
        self.policy.policy != "none"
            && !self.policy.blocklist.iter().any(|b| b == url)
            && (self.policy.policy != "allies" || near())
    }
}

/// The crests `pubkeys` wear here, as this hub's policy lets them show.
pub async fn worn_crests(state: &AppState, pubkeys: &[String]) -> HashMap<String, WornCrest> {
    let mut out = HashMap::new();
    if pubkeys.is_empty() {
        return out;
    }
    let shown = Shown::load(state).await;
    if shown.policy.policy == "none" {
        return out;
    }
    let rows: Vec<(String, String, i32, bool, serde_json::Value, bool)> = sqlx::query_as(
        "SELECT u.public_key, u.crest_hub_url, u.crest_level, u.crest_verified, r.def, r.is_self
         FROM users u JOIN crest_remote r ON r.hub_url = u.crest_hub_url
         WHERE u.public_key = ANY($1) AND u.crest_level IS NOT NULL",
    )
    .bind(pubkeys)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    for (pk, url, level, verified, def, is_self) in rows {
        if !shown.allows(&url, is_self) {
            continue;
        }
        let Ok(crest) = serde_json::from_value::<Crest>(def) else {
            continue;
        };
        if !crest.enabled {
            continue;
        }
        let Some(look) = crest
            .levels
            .iter()
            .filter(|l| l.level <= level)
            .max_by_key(|l| l.level)
        else {
            continue;
        };
        out.insert(
            pk,
            WornCrest {
                hub_url: url,
                hub_name: crest.hub_name.clone(),
                level: look.level,
                level_name: look.name.clone(),
                kind: look.kind.clone(),
                icon: look.icon.clone(),
                text: look.text.clone(),
                colors: look.colors.clone(),
                image_url: look
                    .image_url
                    .as_ref()
                    .map(|u| format!("{u}?from={}", state.hub_identity.public_key_hex())),
                alt: look.alt.clone(),
                verified,
            },
        );
    }
    out
}

/// Re-asks the crests' hubs for the members whose answer is oldest. Rides
/// the cert worker's tick.
pub async fn refresh_stale(state: &AppState) -> anyhow::Result<()> {
    let stale: Vec<(String, String)> = sqlx::query_as(
        "SELECT public_key, crest_hub_url FROM users
         WHERE crest_hub_url IS NOT NULL AND is_member
           AND COALESCE(crest_checked_at, 0) < $1
         ORDER BY COALESCE(crest_checked_at, 0) LIMIT $2",
    )
    .bind(unix_timestamp() - REMOTE_TTL_SECS)
    .bind(REFRESH_BATCH)
    .fetch_all(&state.db)
    .await?;
    for (pk, url) in stale {
        match ask(state, &url, &pk).await {
            Answer::Holds(level) => {
                let _ = store(state, &pk, Some(&url), Some(level), true).await;
            }
            // Left that hub, or it stopped giving a crest: it comes off here.
            Answer::None => {
                let _ = set_worn(state, &pk, "").await;
            }
            Answer::Unreachable => {
                let _ = store(state, &pk, Some(&url), None, false).await;
            }
        }
    }
    Ok(())
}
