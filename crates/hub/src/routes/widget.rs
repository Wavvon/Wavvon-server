//! The public online widget (Wavvon-server#341, saved widgets #551): who is
//! online, for a community's own website. The first thing a hub shows to
//! non-members, so: nothing exists until an admin saves a widget, the admin
//! picks how much each one shows, an invisible member or one who opted out
//! never appears, and a widget carries display names and avatars, never a
//! public key.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::{Path, State};
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use rand::Rng;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_SETTINGS};
use crate::state::AppState;

/// How much a widget shows. There is no "off": a widget that should not show
/// is deleted.
const MODES: &[&str] = &["counts", "names", "voice"];
const THEMES: &[&str] = &["light", "dark", "auto"];
/// The widget's three parts, in the order an admin may arrange them.
const PARTS: &[&str] = &["header", "who", "button"];
const ALIGNS: &[&str] = &["left", "center"];
/// Where the Join button sits: under the parts at full width or at its own
/// width, or on the header row beside the hub's name.
const BUTTON_PLACES: &[&str] = &["below_full", "below_compact", "header"];
const DENSITIES: &[&str] = &["compact", "normal", "roomy"];

/// Saved widgets per hub. The admin list is therefore a plain array with no
/// paging (the repo rule is that list endpoints page; this one is bounded by
/// this cap instead, so there is never a second page to lose).
pub const MAX_WIDGETS: i64 = 50;

const NAME_MAX: usize = 64;
const LABEL_MAX: usize = 32;
const NOTE_MAX: usize = 200;
const VOICE_ROOMS_MAX: usize = 100;
const DEFAULT_ACCENT: &str = "#d99a2b";
const ID_LEN: usize = 10;
const ID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

/// The page's own words. They are English: an admin who wants others writes
/// the labels (online, more, the button), which cover what a visitor reads.
const UNNAMED: &str = "Member";
const ONLINE: &str = "online";
const MORE: &str = "more";
const JOIN: &str = "Join";
const NOT_FOUND: &str = "Not found";

/// Where the hub serves its landing image, the hub card's banner.
const BANNER_PATH: &str = "/hub/landing-image";

/// A saved widget: one full configuration, as stored and as the admin API
/// speaks it.
#[derive(Serialize, Clone, sqlx::FromRow)]
pub struct Widget {
    pub id: String,
    pub name: String,
    /// "counts", "names" or "voice" (names plus who is in which voice room).
    pub mode: String,
    /// The hub card's banner behind the header, if the hub has one.
    pub show_banner: bool,
    pub avatars: bool,
    /// Names listed before the page says "+N more" (1..=100).
    pub max_names: i32,
    /// `None`: every room a plain member could see. Otherwise only these
    /// channel ids, still filtered by that same visibility rule.
    pub voice_rooms: Option<Vec<String>>,
    /// The invite code the Join button opens; `None` shows no button.
    pub invite_code: Option<String>,
    /// `None`: "Join".
    pub button_label: Option<String>,
    /// The word after the online count; `None`: "online".
    pub online_label: Option<String>,
    /// The word after "+N" when names are left out; `None`: "more".
    pub more_label: Option<String>,
    /// `#rrggbb`; `None`: the default amber.
    pub accent: Option<String>,
    /// "light", "dark" or "auto" (CSS `prefers-color-scheme`).
    pub theme: String,
    /// The three parts top to bottom: a permutation of `PARTS`.
    #[serde(rename = "order")]
    pub part_order: Vec<String>,
    /// "left" or "center".
    pub align: String,
    /// One of `BUTTON_PLACES`.
    pub button_place: String,
    /// "compact", "normal" or "roomy": the space between the parts.
    pub density: String,
    /// The admin's own note on what the widget is for. Admin API only: the
    /// public page and data never carry it.
    pub note: Option<String>,
    /// Frame size the client's embed code uses (160..=1200).
    pub width: i32,
    pub height: i32,
    /// Unix seconds.
    pub created_at: i64,
    pub updated_at: i64,
}

const COLUMNS: &str = "id, name, mode, show_banner, avatars, max_names, voice_rooms, invite_code, \
                       button_label, online_label, more_label, accent, theme, part_order, align, \
                       button_place, density, note, width, height, created_at, updated_at";

fn d_max_names() -> i32 {
    10
}
fn d_theme() -> String {
    "light".to_string()
}
fn d_order() -> Vec<String> {
    PARTS.iter().map(|p| p.to_string()).collect()
}
fn d_align() -> String {
    "left".to_string()
}
fn d_button_place() -> String {
    "below_compact".to_string()
}
fn d_density() -> String {
    "normal".to_string()
}
fn d_width() -> i32 {
    320
}
fn d_height() -> i32 {
    240
}

/// A widget's configuration as a client sends it (create, replace, preview).
/// Replace is a full replacement: a field left out takes its default.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WidgetInput {
    /// Required to save; a preview needs none.
    #[serde(default)]
    pub name: String,
    pub mode: String,
    #[serde(default)]
    pub show_banner: bool,
    #[serde(default)]
    pub avatars: bool,
    #[serde(default = "d_max_names")]
    pub max_names: i32,
    #[serde(default)]
    pub voice_rooms: Option<Vec<String>>,
    #[serde(default)]
    pub invite_code: Option<String>,
    #[serde(default)]
    pub button_label: Option<String>,
    #[serde(default)]
    pub online_label: Option<String>,
    #[serde(default)]
    pub more_label: Option<String>,
    #[serde(default)]
    pub accent: Option<String>,
    #[serde(default = "d_theme")]
    pub theme: String,
    #[serde(rename = "order", default = "d_order")]
    pub part_order: Vec<String>,
    #[serde(default = "d_align")]
    pub align: String,
    #[serde(default = "d_button_place")]
    pub button_place: String,
    #[serde(default = "d_density")]
    pub density: String,
    #[serde(default)]
    pub note: Option<String>,
    #[serde(default = "d_width")]
    pub width: i32,
    #[serde(default = "d_height")]
    pub height: i32,
}

fn bad(msg: &str) -> (StatusCode, String) {
    (StatusCode::BAD_REQUEST, msg.to_string())
}

/// Trimmed, empty as `None`, and at most `max` characters.
fn optional_text(
    v: Option<String>,
    max: usize,
    field: &str,
) -> Result<Option<String>, (StatusCode, String)> {
    let v = v.map(|t| t.trim().to_string()).filter(|t| !t.is_empty());
    if v.as_ref().is_some_and(|t| t.chars().count() > max) {
        return Err(bad(&format!("{field} must be {max} characters or fewer")));
    }
    Ok(v)
}

fn is_hex_colour(s: &str) -> bool {
    s.len() == 7 && s.starts_with('#') && s[1..].chars().all(|c| c.is_ascii_hexdigit())
}

impl WidgetInput {
    /// Checks and normalises the configuration (trimmed text, empty optional
    /// text becomes `None`, lowercase accent). Pure: whether the chosen voice
    /// rooms exist is checked separately, against the database.
    pub fn validate(mut self, need_name: bool) -> Result<Self, (StatusCode, String)> {
        self.name = self.name.trim().to_string();
        let name_len = self.name.chars().count();
        if need_name && !(1..=NAME_MAX).contains(&name_len) {
            return Err(bad("name must be 1 to 64 characters"));
        }
        if name_len > NAME_MAX {
            return Err(bad("name must be 1 to 64 characters"));
        }
        if !MODES.contains(&self.mode.as_str()) {
            return Err(bad("mode must be counts, names or voice"));
        }
        if !THEMES.contains(&self.theme.as_str()) {
            return Err(bad("theme must be light, dark or auto"));
        }
        let mut parts = self.part_order.clone();
        parts.sort();
        let mut want = d_order();
        want.sort();
        if parts != want {
            return Err(bad("order must hold header, who and button once each"));
        }
        if !ALIGNS.contains(&self.align.as_str()) {
            return Err(bad("align must be left or center"));
        }
        if !BUTTON_PLACES.contains(&self.button_place.as_str()) {
            return Err(bad(
                "button_place must be below_full, below_compact or header",
            ));
        }
        if !DENSITIES.contains(&self.density.as_str()) {
            return Err(bad("density must be compact, normal or roomy"));
        }
        if !(1..=100).contains(&self.max_names) {
            return Err(bad("max_names must be 1 to 100"));
        }
        for (v, what) in [(self.width, "width"), (self.height, "height")] {
            if !(160..=1200).contains(&v) {
                return Err(bad(&format!("{what} must be 160 to 1200")));
            }
        }
        self.invite_code = self
            .invite_code
            .map(|c| c.trim().to_string())
            .filter(|c| !c.is_empty());
        if let Some(code) = &self.invite_code {
            if code.len() > 64
                || !code
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(bad("invalid invite_code"));
            }
        }
        self.button_label = optional_text(self.button_label, LABEL_MAX, "button_label")?;
        self.online_label = optional_text(self.online_label, LABEL_MAX, "online_label")?;
        self.more_label = optional_text(self.more_label, LABEL_MAX, "more_label")?;
        self.note = optional_text(self.note, NOTE_MAX, "note")?;
        self.accent = self
            .accent
            .map(|a| a.trim().to_ascii_lowercase())
            .filter(|a| !a.is_empty());
        if self.accent.as_ref().is_some_and(|a| !is_hex_colour(a)) {
            return Err(bad("accent must be #rrggbb"));
        }
        if let Some(rooms) = &mut self.voice_rooms {
            rooms.sort();
            rooms.dedup();
            if rooms.len() > VOICE_ROOMS_MAX {
                return Err(bad("voice_rooms holds at most 100 channels"));
            }
        }
        Ok(self)
    }

    fn into_widget(self, id: String, now: i64) -> Widget {
        Widget {
            id,
            name: self.name,
            mode: self.mode,
            show_banner: self.show_banner,
            avatars: self.avatars,
            max_names: self.max_names,
            voice_rooms: self.voice_rooms,
            invite_code: self.invite_code,
            button_label: self.button_label,
            online_label: self.online_label,
            more_label: self.more_label,
            accent: self.accent,
            theme: self.theme,
            part_order: self.part_order,
            align: self.align,
            button_place: self.button_place,
            density: self.density,
            note: self.note,
            width: self.width,
            height: self.height,
            created_at: now,
            updated_at: now,
        }
    }
}

fn now_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn new_id() -> String {
    let mut rng = rand::thread_rng();
    (0..ID_LEN)
        .map(|_| ID_ALPHABET[rng.gen_range(0..ID_ALPHABET.len())] as char)
        .collect()
}

async fn require_settings(state: &AppState, user: &AuthUser) -> Result<(), (StatusCode, String)> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    Ok(())
}

/// Every chosen voice room must be a channel of this hub.
async fn check_rooms(
    db: &sqlx::PgPool,
    rooms: &Option<Vec<String>>,
) -> Result<(), (StatusCode, String)> {
    let Some(rooms) = rooms.as_ref().filter(|r| !r.is_empty()) else {
        return Ok(());
    };
    let known: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channels WHERE id = ANY($1)")
        .bind(rooms)
        .fetch_one(db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if known != rooms.len() as i64 {
        return Err(bad("voice_rooms holds an unknown channel id"));
    }
    Ok(())
}

fn db_err(e: sqlx::Error) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// GET /admin/widgets — every saved widget, oldest first. Not paged: see
/// `MAX_WIDGETS`.
pub async fn list_widgets(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<Widget>>, (StatusCode, String)> {
    require_settings(&state, &user).await?;
    let rows = sqlx::query_as::<_, Widget>(&format!(
        "SELECT {COLUMNS} FROM widgets ORDER BY created_at, id"
    ))
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(rows))
}

/// POST /admin/widgets
pub async fn create_widget(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<WidgetInput>,
) -> Result<(StatusCode, Json<Widget>), (StatusCode, String)> {
    require_settings(&state, &user).await?;
    let w = req.validate(true)?;
    check_rooms(&state.db, &w.voice_rooms).await?;
    let w = w.into_widget(new_id(), now_secs());
    // The count and the insert are one statement, so two concurrent creates
    // cannot both slip under the cap.
    let row = sqlx::query_as::<_, Widget>(&format!(
        "INSERT INTO widgets ({COLUMNS})
         SELECT $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16,
                $17, $18, $19, $20, $21, $21
         WHERE (SELECT COUNT(*) FROM widgets) < $22
         RETURNING {COLUMNS}"
    ))
    .bind(&w.id)
    .bind(&w.name)
    .bind(&w.mode)
    .bind(w.show_banner)
    .bind(w.avatars)
    .bind(w.max_names)
    .bind(&w.voice_rooms)
    .bind(&w.invite_code)
    .bind(&w.button_label)
    .bind(&w.online_label)
    .bind(&w.more_label)
    .bind(&w.accent)
    .bind(&w.theme)
    .bind(&w.part_order)
    .bind(&w.align)
    .bind(&w.button_place)
    .bind(&w.density)
    .bind(&w.note)
    .bind(w.width)
    .bind(w.height)
    .bind(w.created_at)
    .bind(MAX_WIDGETS)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    match row {
        Some(row) => Ok((StatusCode::CREATED, Json(row))),
        None => Err((
            StatusCode::CONFLICT,
            format!("a hub holds at most {MAX_WIDGETS} widgets; delete one first"),
        )),
    }
}

/// PUT /admin/widgets/{id} — replaces the whole configuration.
pub async fn update_widget(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<WidgetInput>,
) -> Result<Json<Widget>, (StatusCode, String)> {
    require_settings(&state, &user).await?;
    let w = req.validate(true)?;
    check_rooms(&state.db, &w.voice_rooms).await?;
    let row = sqlx::query_as::<_, Widget>(&format!(
        "UPDATE widgets SET name = $2, mode = $3, show_banner = $4, avatars = $5,
             max_names = $6, voice_rooms = $7, invite_code = $8, button_label = $9,
             online_label = $10, more_label = $11, accent = $12, theme = $13,
             part_order = $14, align = $15, button_place = $16, density = $17,
             note = $18, width = $19, height = $20, updated_at = $21
         WHERE id = $1
         RETURNING {COLUMNS}"
    ))
    .bind(&id)
    .bind(&w.name)
    .bind(&w.mode)
    .bind(w.show_banner)
    .bind(w.avatars)
    .bind(w.max_names)
    .bind(&w.voice_rooms)
    .bind(&w.invite_code)
    .bind(&w.button_label)
    .bind(&w.online_label)
    .bind(&w.more_label)
    .bind(&w.accent)
    .bind(&w.theme)
    .bind(&w.part_order)
    .bind(&w.align)
    .bind(&w.button_place)
    .bind(&w.density)
    .bind(&w.note)
    .bind(w.width)
    .bind(w.height)
    .bind(now_secs())
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or((StatusCode::NOT_FOUND, "Widget not found".to_string()))?;
    forget(&id);
    Ok(Json(row))
}

/// DELETE /admin/widgets/{id}
pub async fn delete_widget(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    require_settings(&state, &user).await?;
    let done = sqlx::query("DELETE FROM widgets WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    forget(&id);
    if done.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Widget not found".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// POST /admin/widgets/preview — the exact page `GET /widget/{id}` would
/// serve for this configuration, from the same renderer, uncached. Needs
/// `hub.settings` because the names and voice modes show who is online.
pub async fn preview_widget(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<WidgetInput>,
) -> Result<Response, (StatusCode, String)> {
    require_settings(&state, &user).await?;
    let w = req.validate(false)?;
    check_rooms(&state.db, &w.voice_rooms).await?;
    let w = w.into_widget("preview".to_string(), 0);
    let data = compute(&state, &w).await;
    Ok(page_response(render_page(&w, &data), "no-store"))
}

#[derive(Serialize, Clone)]
pub struct WidgetMember {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub avatar: Option<String>,
}

#[derive(Serialize, Clone)]
pub struct WidgetVoiceRoom {
    pub channel: String,
    pub members: Vec<String>,
}

#[derive(Serialize, Clone)]
pub struct WidgetData {
    pub name: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub icon: Option<String>,
    /// The hub card's banner, when the widget shows it and the hub has one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub banner: Option<String>,
    pub online_count: usize,
    /// At most the widget's `max_names`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub members: Option<Vec<WidgetMember>>,
    /// Names left out beyond `max_names`; omitted when none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub more: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub voice: Option<Vec<WidgetVoiceRoom>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invite_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub button_label: Option<String>,
    pub accent: String,
}

/// The last answer per widget, reused for a few seconds: the endpoint is
/// public, and a popular community's page would otherwise query the hub per
/// visitor. Dropped on update and delete; only existing widgets are cached,
/// so the map is bounded by `MAX_WIDGETS`.
type CacheEntry = (Instant, Arc<(Widget, WidgetData)>);
static CACHE: Mutex<Option<HashMap<String, CacheEntry>>> = Mutex::new(None);
const CACHE_TTL: Duration = Duration::from_secs(10);

fn forget(id: &str) {
    if let Some(map) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).as_mut() {
        map.remove(id);
    }
}

fn cached(id: &str) -> Option<Arc<(Widget, WidgetData)>> {
    let guard = CACHE.lock().unwrap_or_else(|e| e.into_inner());
    let (at, entry) = guard.as_ref()?.get(id)?;
    (at.elapsed() < CACHE_TTL).then(|| entry.clone())
}

/// A widget and what it shows now, or None when there is no such widget.
async fn widget_with_data(state: &AppState, id: &str) -> Option<Arc<(Widget, WidgetData)>> {
    if let Some(hit) = cached(id) {
        return Some(hit);
    }
    let widget =
        sqlx::query_as::<_, Widget>(&format!("SELECT {COLUMNS} FROM widgets WHERE id = $1"))
            .bind(id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()?;
    let data = compute(state, &widget).await;
    let entry = Arc::new((widget, data));
    CACHE
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get_or_insert_with(HashMap::new)
        .insert(id.to_string(), (Instant::now(), entry.clone()));
    Some(entry)
}

async fn compute(state: &AppState, widget: &Widget) -> WidgetData {
    let online: Vec<String> = state.online_users.read().await.keys().cloned().collect();
    // Invisible stays invisible, an opted-out member is left out, and only
    // members count at all.
    let rows: Vec<(String, Option<String>, Option<String>)> = sqlx::query_as(
        "SELECT public_key, display_name, avatar FROM users
         WHERE public_key = ANY($1) AND is_member
           AND NOT widget_hidden
           AND COALESCE(presence_status, '') <> 'invisible'
         ORDER BY LOWER(COALESCE(display_name, ''))",
    )
    .bind(&online)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let name_of = |pk: &str| -> Option<String> {
        rows.iter().find(|(k, _, _)| k == pk).map(|(_, n, _)| {
            n.clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| UNNAMED.to_string())
        })
    };
    let branding = crate::routes::hub::read_branding(state).await;
    let shows_names = matches!(widget.mode.as_str(), "names" | "voice");
    let cap = widget.max_names.max(1) as usize;
    let members = shows_names.then(|| {
        rows.iter()
            .take(cap)
            .map(|(_, n, a)| WidgetMember {
                name: n
                    .clone()
                    .filter(|n| !n.trim().is_empty())
                    .unwrap_or_else(|| UNNAMED.to_string()),
                avatar: a.clone().filter(|a| widget.avatars && is_image_data_url(a)),
            })
            .collect()
    });
    let more = (shows_names && rows.len() > cap).then(|| rows.len() - cap);
    let voice = if widget.mode == "voice" {
        let rooms: Vec<(String, Vec<String>)> = state
            .voice_channels
            .read()
            .await
            .iter()
            .filter(|(id, _)| {
                widget
                    .voice_rooms
                    .as_ref()
                    .is_none_or(|chosen| chosen.contains(id))
            })
            .map(|(id, parts)| (id.clone(), parts.keys().cloned().collect()))
            .collect();
        let names: Vec<(String, String)> = sqlx::query_as("SELECT id, name FROM channels")
            .fetch_all(&state.db)
            .await
            .unwrap_or_default();
        // A public page shows only the rooms a plain member could see (#474),
        // whatever the admin chose.
        let mut visible = Vec::with_capacity(rooms.len());
        for (id, pks) in rooms {
            let open = crate::permissions::everyone_channel_permissions(&state.db, &id)
                .await
                .is_ok_and(|p| {
                    p.has(crate::permissions::VOICE_JOIN)
                        || p.has(crate::permissions::MESSAGES_READ)
                });
            if open {
                visible.push((id, pks));
            }
        }
        let mut out: Vec<WidgetVoiceRoom> = visible
            .into_iter()
            .filter_map(|(id, pks)| {
                let members: Vec<String> = pks.iter().filter_map(|pk| name_of(pk)).collect();
                let channel = names.iter().find(|(c, _)| *c == id)?.1.clone();
                (!members.is_empty()).then_some(WidgetVoiceRoom { channel, members })
            })
            .collect();
        out.sort_by(|a, b| a.channel.cmp(&b.channel));
        Some(out)
    } else {
        None
    };
    let public_url = state
        .canonical_url
        .read()
        .await
        .clone()
        .map(|u| u.trim_end_matches('/').to_string());
    let banner = if widget.show_banner
        && crate::routes::hub::read_landing(&state.db)
            .await
            .image
            .is_some()
    {
        Some(match &public_url {
            Some(url) => format!("{url}{BANNER_PATH}"),
            None => BANNER_PATH.to_string(),
        })
    } else {
        None
    };
    WidgetData {
        name: branding.name,
        icon: branding.icon.filter(|i| is_image_data_url(i)),
        banner,
        online_count: rows.len(),
        members,
        more,
        voice,
        invite_url: widget
            .invite_code
            .as_ref()
            .zip(public_url)
            .map(|(code, url)| format!("{url}/join/{code}")),
        button_label: widget.button_label.clone(),
        accent: widget
            .accent
            .clone()
            .unwrap_or_else(|| DEFAULT_ACCENT.to_string()),
    }
}

/// Avatars and the hub icon are free text a member or admin typed; only an
/// inline image is ever put in an `<img src>`, so the page needs no remote
/// image source and a hostile value cannot make a visitor's browser call out.
fn is_image_data_url(s: &str) -> bool {
    s.starts_with("data:image/")
}

fn cors_json(data: &WidgetData) -> Response {
    let mut resp = Json(data).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::ACCESS_CONTROL_ALLOW_ORIGIN,
        HeaderValue::from_static("*"),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=10"),
    );
    resp
}

/// GET /widget/{id} (the page) and GET /widget/{id}.json (the data). One
/// route, because a path segment cannot be both `{id}` and `{id}.json`; ids
/// never contain a dot. An unknown or deleted id answers 404 on both.
pub async fn widget_public(State(state): State<Arc<AppState>>, Path(id): Path<String>) -> Response {
    let (id, json) = match id.strip_suffix(".json") {
        Some(id) => (id, true),
        None => (id.as_str(), false),
    };
    let Some(entry) = widget_with_data(&state, id).await else {
        return (StatusCode::NOT_FOUND, NOT_FOUND).into_response();
    };
    let (widget, data) = entry.as_ref();
    if json {
        cors_json(data)
    } else {
        page_response(render_page(widget, data), "public, max-age=10")
    }
}

fn esc(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

/// The one renderer behind `GET /widget/{id}` and the preview. The three
/// parts (header with the online count, who is there, the Join button) are
/// stacked in the admin's order, with the density's spacing between them.
fn render_page(w: &Widget, data: &WidgetData) -> String {
    let button = data.invite_url.as_ref().map(|url| {
        format!(
            "<a class=j href=\"{}\" target=_blank rel=noopener>{}</a>",
            esc(url),
            esc(data.button_label.as_deref().unwrap_or(JOIN))
        )
    });
    let in_header = w.button_place == "header";

    let mut head = String::new();
    if let Some(icon) = &data.icon {
        head.push_str(&format!("<img class=i src=\"{}\" alt=\"\">", esc(icon)));
    }
    head.push_str(&format!("<h1>{}</h1>", esc(&data.name)));
    if in_header {
        head.push_str(button.as_deref().unwrap_or_default());
    }
    let header_row = if data.banner.is_some() {
        format!("<div class=b><img src=\"{BANNER_PATH}\" alt=\"\"><header>{head}</header></div>")
    } else {
        format!("<header>{head}</header>")
    };
    let header = format!(
        "<section class=h>{header_row}<p class=m>{} {}</p></section>",
        data.online_count,
        esc(w.online_label.as_deref().unwrap_or(ONLINE))
    );

    let mut who = String::new();
    if let Some(voice) = &data.voice {
        for room in voice {
            who.push_str(&format!(
                "<h2>{}</h2><ul>{}</ul>",
                esc(&room.channel),
                room.members
                    .iter()
                    .map(|m| format!("<li>{}</li>", esc(m)))
                    .collect::<String>()
            ));
        }
    }
    if let Some(members) = &data.members {
        who.push_str(&format!(
            "<ul>{}</ul>",
            members
                .iter()
                .map(|m| {
                    let avatar = m
                        .avatar
                        .as_ref()
                        .map(|a| format!("<img class=a src=\"{}\" alt=\"\">", esc(a)))
                        .unwrap_or_default();
                    format!("<li>{avatar}{}</li>", esc(&m.name))
                })
                .collect::<String>()
        ));
    }
    if let Some(more) = data.more {
        who.push_str(&format!(
            "<p class=m>+{more} {}</p>",
            esc(w.more_label.as_deref().unwrap_or(MORE))
        ));
    }

    let mut body = String::new();
    for part in &w.part_order {
        match part.as_str() {
            "header" => body.push_str(&header),
            "who" if !who.is_empty() => body.push_str(&format!("<section>{who}</section>")),
            "button" if !in_header => body.push_str(button.as_deref().unwrap_or_default()),
            _ => {}
        }
    }

    const LIGHT: &str = "--bg:#ffffff;--fg:#1b1c1f;--mu:#6b6c72";
    const DARK: &str = "--bg:#16171a;--fg:#e8e8ea;--mu:#9a9ba1";
    let scheme = match w.theme.as_str() {
        "dark" => format!(":root{{{DARK}}}"),
        "auto" => format!(":root{{{LIGHT}}}@media (prefers-color-scheme:dark){{:root{{{DARK}}}}}"),
        _ => format!(":root{{{LIGHT}}}"),
    };
    let (pad, gap) = match w.density.as_str() {
        "compact" => (10, 6),
        "roomy" => (20, 20),
        _ => (14, 14),
    };
    let center = w.align == "center";
    let align_css = if center {
        "main{align-items:center;text-align:center}header{justify-content:center}\
         ul{list-style:none;padding:0}li:has(.a){margin-left:0}"
    } else {
        ""
    };
    let button_css = match (w.button_place.as_str(), center) {
        ("below_full", _) => "main>.j{align-self:stretch;text-align:center}",
        ("header", _) => "header>.j{margin-left:auto;padding:4px 10px}",
        (_, true) => "main>.j{align-self:center}",
        _ => "main>.j{align-self:flex-start}",
    };
    // The accent was validated as #rrggbb on save, so it is safe in CSS.
    let accent = &data.accent;
    format!(
        "<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content=\"width=device-width\">\
         <style>{scheme}:root{{--p:{pad}px;--g:{gap}px}}\
         body{{margin:0;padding:var(--p);font:14px/1.4 system-ui,sans-serif;background:var(--bg);color:var(--fg)}}\
         main{{display:flex;flex-direction:column;gap:var(--g)}}section{{min-width:0}}\
         header{{display:flex;align-items:center;gap:8px}}.i{{width:24px;height:24px;border-radius:6px;flex:none}}\
         .b{{position:relative;margin:0 calc(-1*var(--p)) 8px;min-height:56px;color:#fff}}\
         main>.h:first-child .b{{margin-top:calc(-1*var(--p))}}\
         .b>img{{position:absolute;inset:0;width:100%;height:100%;object-fit:cover}}\
         .b>header{{position:relative;padding:var(--p);background:linear-gradient(transparent,rgba(0,0,0,.6));min-height:32px}}\
         h1{{font-size:16px;margin:0;overflow-wrap:anywhere}}h2{{font-size:13px;margin:0 0 4px}}\
         ul+h2{{margin-top:var(--g)}}.m{{color:var(--mu);margin:4px 0 0}}section>.m{{margin-top:6px}}\
         ul{{margin:0;padding-left:18px}}li{{padding:2px 0;overflow-wrap:anywhere}}\
         li:has(.a){{list-style:none;margin-left:-18px}}\
         .a{{width:18px;height:18px;border-radius:50%;vertical-align:middle;margin-right:6px}}\
         .j{{display:inline-block;padding:8px 14px;border-radius:6px;\
         background:{accent};color:#111;text-decoration:none;font-weight:600;white-space:nowrap}}\
         {align_css}{button_css}</style></head><body><main>{body}</main></body></html>"
    )
}

/// The framable page response. Images the page shows are inline (avatars,
/// icon: `data:`) or the hub's own landing image (`'self'`: the page is
/// served from the hub); no script, no other source.
fn page_response(html: String, cache_control: &'static str) -> Response {
    let mut resp = (StatusCode::OK, html).into_response();
    let h = resp.headers_mut();
    h.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    h.insert(
        header::CONTENT_SECURITY_POLICY,
        HeaderValue::from_static(
            "default-src 'none'; style-src 'unsafe-inline'; img-src data: 'self'; frame-ancestors *",
        ),
    );
    h.insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static(cache_control),
    );
    resp
}

#[cfg(test)]
mod tests {
    use super::*;

    fn input() -> WidgetInput {
        serde_json::from_value(serde_json::json!({ "name": "Site", "mode": "names" })).unwrap()
    }

    #[test]
    fn a_minimal_config_takes_the_defaults() {
        let w = input().validate(true).unwrap();
        assert_eq!((w.max_names, w.theme.as_str()), (10, "light"));
        assert_eq!(w.part_order, ["header", "who", "button"]);
        assert_eq!(
            (
                w.align.as_str(),
                w.button_place.as_str(),
                w.density.as_str()
            ),
            ("left", "below_compact", "normal")
        );
        assert_eq!((w.width, w.height), (320, 240));
    }

    #[test]
    fn validation_rejects_each_bad_field() {
        fn refused(mutate: impl FnOnce(&mut WidgetInput)) -> bool {
            let mut w = input();
            mutate(&mut w);
            w.validate(true).is_err()
        }
        assert!(refused(|w| w.name = "  ".into()));
        assert!(refused(|w| w.name = "x".repeat(65)));
        assert!(refused(|w| w.mode = "off".into()));
        assert!(refused(|w| w.theme = "sepia".into()));
        assert!(refused(
            |w| w.part_order = vec!["header".into(), "who".into()]
        ));
        assert!(refused(
            |w| w.part_order = vec!["header".into(), "who".into(), "who".into()]
        ));
        assert!(refused(|w| w.align = "right".into()));
        assert!(refused(|w| w.button_place = "top".into()));
        assert!(refused(|w| w.density = "airy".into()));
        assert!(refused(|w| w.online_label = Some("x".repeat(33))));
        assert!(refused(|w| w.more_label = Some("x".repeat(33))));
        assert!(refused(|w| w.note = Some("x".repeat(201))));
        assert!(!refused(
            |w| w.part_order = vec!["button".into(), "header".into(), "who".into()]
        ));
        assert!(refused(|w| w.max_names = 0));
        assert!(refused(|w| w.max_names = 101));
        assert!(refused(|w| w.width = 159));
        assert!(refused(|w| w.height = 1201));
        assert!(refused(|w| w.invite_code = Some("a b".into())));
        assert!(refused(|w| w.button_label = Some("x".repeat(33))));
        assert!(refused(|w| w.accent = Some("red".into())));
        assert!(refused(|w| w.accent = Some("#12345".into())));
        assert!(refused(|w| w.accent = Some("#12345g".into())));
        assert!(refused(
            |w| w.voice_rooms = Some((0..101).map(|i| i.to_string()).collect())
        ));
        assert!(!refused(|w| w.accent = Some("#12345F".into())));
    }

    #[test]
    fn validation_normalises_and_a_preview_needs_no_name() {
        let mut w = input();
        w.name = String::new();
        w.accent = Some(" #AABBCC ".into());
        w.button_label = Some("  ".into());
        w.invite_code = Some("".into());
        assert!(w.validate(true).is_err());
        let mut w = input();
        w.name = String::new();
        w.accent = Some(" #AABBCC ".into());
        w.button_label = Some("  ".into());
        w.invite_code = Some("".into());
        w.online_label = Some(" peons ".into());
        w.note = Some("   ".into());
        let w = w.validate(false).unwrap();
        assert_eq!(w.accent.as_deref(), Some("#aabbcc"));
        assert_eq!(w.online_label.as_deref(), Some("peons"));
        assert!(w.note.is_none());
        assert!(w.button_label.is_none() && w.invite_code.is_none());
    }

    #[test]
    fn ids_are_short_and_url_safe() {
        let id = new_id();
        assert_eq!(id.len(), ID_LEN);
        assert!(id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'));
    }

    #[test]
    fn only_inline_images_reach_an_img_tag() {
        assert!(is_image_data_url("data:image/png;base64,AAAA"));
        assert!(!is_image_data_url("https://tracker.example/a.png"));
        assert!(!is_image_data_url("javascript:alert(1)"));
    }
}
