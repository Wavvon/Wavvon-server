//! The hub's themes (themes.md §4): a collection of `.wavvontheme` packages an
//! admin keeps, one of them in use. Each is checked with the client's own
//! rules; the one in use is served publicly at a URL carrying its hash so a
//! browser caches it for good.

use std::sync::Arc;

use axum::body::Bytes;
use axum::extract::{Path, State};
use axum::http::{header, StatusCode};
use axum::response::Response;
use rand::Rng;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_APPEARANCE};
use crate::state::AppState;
use crate::theme_package;

/// Room for the 8 MB package plus framing.
pub const BODY_LIMIT: usize = theme_package::MAX_ZIP_BYTES + 64 * 1024;

/// What `/info` says about the hub theme. The client builds the URLs from the
/// hash: `/hub/theme/{sha256}` and, with a preview, `/hub/theme/{sha256}/preview`.
#[derive(Serialize, Deserialize, Clone)]
pub struct HubThemeInfo {
    pub sha256: String,
    pub has_preview: bool,
    /// RFC 3339, UTC.
    pub uploaded_at: String,
}

type ApiError = (StatusCode, String);

fn db_err(e: sqlx::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// The theme in use, as `/info` and the directory read it: only the one
/// marked in use, and nothing while none is.
pub async fn read_theme_info(db: &sqlx::PgPool) -> Option<HubThemeInfo> {
    sqlx::query_as::<_, (String, bool, i64)>(
        "SELECT sha256, preview IS NOT NULL, updated_at FROM hub_themes WHERE in_use",
    )
    .fetch_optional(db)
    .await
    .ok()
    .flatten()
    .map(|(sha256, has_preview, updated_at)| HubThemeInfo {
        sha256,
        has_preview,
        uploaded_at: crate::auth::handlers::iso_from_unix(updated_at),
    })
}

/// Themes a hub keeps. The admin list is therefore a plain array with no
/// paging (the repo rule is that list endpoints page; this one is bounded by
/// this cap instead, so there is never a second page to lose).
pub const MAX_THEMES: i64 = 50;

const ID_LEN: usize = 10;
const ID_ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-";

fn new_id() -> String {
    let mut rng = rand::thread_rng();
    (0..ID_LEN)
        .map(|_| ID_ALPHABET[rng.gen_range(0..ID_ALPHABET.len())] as char)
        .collect()
}

/// One saved theme as the admin API lists it (never the package itself).
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct HubThemeEntry {
    pub id: String,
    /// The package manifest's name; the package stays the source of truth.
    pub name: String,
    pub sha256: String,
    pub has_preview: bool,
    pub in_use: bool,
    /// RFC 3339, UTC.
    pub uploaded_at: String,
    /// RFC 3339, UTC; moves when the package is replaced.
    pub updated_at: String,
}

const ENTRY_COLUMNS: &str =
    "id, name, sha256, preview IS NOT NULL, in_use, uploaded_at, updated_at";

type EntryRow = (String, String, String, bool, bool, i64, i64);

fn entry(r: EntryRow) -> HubThemeEntry {
    HubThemeEntry {
        id: r.0,
        name: r.1,
        sha256: r.2,
        has_preview: r.3,
        in_use: r.4,
        uploaded_at: crate::auth::handlers::iso_from_unix(r.5),
        updated_at: crate::auth::handlers::iso_from_unix(r.6),
    }
}

async fn require_appearance(state: &AppState, user: &AuthUser) -> Result<(), ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_APPEARANCE)?;
    Ok(())
}

fn unknown_theme() -> ApiError {
    (StatusCode::NOT_FOUND, "No theme with that id".into())
}

struct Checked {
    name: String,
    sha256: String,
    package: Bytes,
    preview: Option<Vec<u8>>,
    preview_mime: Option<&'static str>,
}

fn check_package(body: Bytes) -> Result<Checked, ApiError> {
    let check = theme_package::validate(&body).map_err(|m| (StatusCode::BAD_REQUEST, m))?;
    let (preview, preview_mime) = match check.preview {
        Some((bytes, mime)) => (Some(bytes), Some(mime)),
        None => (None, None),
    };
    Ok(Checked {
        name: check.name,
        sha256: hex::encode(Sha256::digest(&body)),
        package: body,
        preview,
        preview_mime,
    })
}

/// GET /hub/themes — every saved theme, oldest first.
pub async fn list_themes(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<axum::Json<Vec<HubThemeEntry>>, ApiError> {
    require_appearance(&state, &user).await?;
    let rows = sqlx::query_as::<_, EntryRow>(&format!(
        "SELECT {ENTRY_COLUMNS} FROM hub_themes ORDER BY seq"
    ))
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(axum::Json(rows.into_iter().map(entry).collect()))
}

/// POST /hub/themes — the raw package as the body. Saved, not put in use.
pub async fn create_theme(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    body: Bytes,
) -> Result<(StatusCode, axum::Json<HubThemeEntry>), ApiError> {
    require_appearance(&state, &user).await?;
    let c = check_package(body)?;
    let now = crate::auth::handlers::unix_timestamp();
    // The count and the insert are one statement, so two concurrent uploads
    // cannot both slip under the cap.
    let row = sqlx::query_as::<_, EntryRow>(&format!(
        "INSERT INTO hub_themes
           (id, name, sha256, package, preview, preview_mime, in_use, uploaded_by, uploaded_at, updated_at)
         SELECT $1, $2, $3, $4, $5, $6, FALSE, $7, $8, $8
         WHERE (SELECT COUNT(*) FROM hub_themes) < $9
         RETURNING {ENTRY_COLUMNS}"
    ))
    .bind(new_id())
    .bind(&c.name)
    .bind(&c.sha256)
    .bind(c.package.as_ref())
    .bind(&c.preview)
    .bind(c.preview_mime)
    .bind(&user.public_key)
    .bind(now)
    .bind(MAX_THEMES)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    match row {
        Some(r) => Ok((StatusCode::CREATED, axum::Json(entry(r)))),
        None => Err((
            StatusCode::CONFLICT,
            format!("a hub holds at most {MAX_THEMES} themes; delete one first"),
        )),
    }
}

/// PUT /hub/themes/{id} — replaces that theme's package (the editor's
/// Publish). Whether it is in use is left as it was.
pub async fn replace_theme(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
    body: Bytes,
) -> Result<axum::Json<HubThemeEntry>, ApiError> {
    require_appearance(&state, &user).await?;
    let c = check_package(body)?;
    let row = sqlx::query_as::<_, EntryRow>(&format!(
        "UPDATE hub_themes SET name = $2, sha256 = $3, package = $4, preview = $5,
             preview_mime = $6, uploaded_by = $7, updated_at = $8
         WHERE id = $1
         RETURNING {ENTRY_COLUMNS}"
    ))
    .bind(&id)
    .bind(&c.name)
    .bind(&c.sha256)
    .bind(c.package.as_ref())
    .bind(&c.preview)
    .bind(c.preview_mime)
    .bind(&user.public_key)
    .bind(crate::auth::handlers::unix_timestamp())
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or_else(unknown_theme)?;
    Ok(axum::Json(entry(row)))
}

/// DELETE /hub/themes/{id} — deleting the one in use leaves none in use.
pub async fn delete_theme(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    require_appearance(&state, &user).await?;
    let rows = sqlx::query("DELETE FROM hub_themes WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    if rows.rows_affected() == 0 {
        return Err(unknown_theme());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// PUT /hub/themes/{id}/use — makes it the one in use (no body).
pub async fn use_theme(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<axum::Json<HubThemeEntry>, ApiError> {
    require_appearance(&state, &user).await?;
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM hub_themes WHERE id = $1 FOR UPDATE")
            .bind(&id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(db_err)?;
    if exists.is_none() {
        return Err(unknown_theme());
    }
    sqlx::query("UPDATE hub_themes SET in_use = FALSE WHERE in_use AND id <> $1")
        .bind(&id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let row = sqlx::query_as::<_, EntryRow>(&format!(
        "UPDATE hub_themes SET in_use = TRUE WHERE id = $1 RETURNING {ENTRY_COLUMNS}"
    ))
    .bind(&id)
    .fetch_one(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok(axum::Json(entry(row)))
}

/// GET /hub/themes/{id}/package — any saved theme's package, for the editor
/// and for export. Admin only: a theme not in use is not public.
pub async fn get_package(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<Response, ApiError> {
    require_appearance(&state, &user).await?;
    let package: Vec<u8> = sqlx::query_scalar("SELECT package FROM hub_themes WHERE id = $1")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
        .map_err(db_err)?
        .ok_or_else(unknown_theme)?;
    Response::builder()
        .header(header::CONTENT_TYPE, "application/zip")
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "no-store")
        .body(axum::body::Body::from(package))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn immutable(mime: &str, bytes: Vec<u8>) -> Result<Response, ApiError> {
    Response::builder()
        .header(header::CONTENT_TYPE, mime)
        .header(
            header::CONTENT_SECURITY_POLICY,
            "default-src 'none'; sandbox",
        )
        .header(header::X_CONTENT_TYPE_OPTIONS, "nosniff")
        .header(header::CACHE_CONTROL, "public, max-age=31536000, immutable")
        .body(axum::body::Body::from(bytes))
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

fn not_found() -> ApiError {
    (StatusCode::NOT_FOUND, "No hub theme with that hash".into())
}

/// GET /hub/theme/{sha256} — public. Only the theme in use answers: a theme
/// replaced, deleted or no longer in use is gone, and its old URL with it.
pub async fn get_theme(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> Result<Response, ApiError> {
    let package: Vec<u8> =
        sqlx::query_scalar("SELECT package FROM hub_themes WHERE sha256 = $1 AND in_use")
            .bind(&sha256)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .ok_or_else(not_found)?;
    immutable("application/zip", package)
}

/// GET /hub/theme/{sha256}/preview — public; the image a directory listing shows.
pub async fn get_theme_preview(
    State(state): State<Arc<AppState>>,
    Path(sha256): Path<String>,
) -> Result<Response, ApiError> {
    let (bytes, mime): (Vec<u8>, String) = sqlx::query_as(
        "SELECT preview, preview_mime FROM hub_themes
         WHERE sha256 = $1 AND in_use AND preview IS NOT NULL",
    )
    .bind(&sha256)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or_else(not_found)?;
    immutable(&mime, bytes)
}
