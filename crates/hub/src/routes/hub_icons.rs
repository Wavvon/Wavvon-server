use crate::auth::middleware::AuthUser;
use crate::permissions;
use crate::state::AppState;
use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use uuid::Uuid;

const MAX_SVG_BYTES: usize = 50 * 1024;

const ALLOWED_ELEMENTS: &[&str] = &[
    "svg",
    "g",
    "defs",
    "title",
    "desc",
    "path",
    "circle",
    "ellipse",
    "line",
    "polyline",
    "polygon",
    "rect",
    "text",
    "tspan",
    "use",
    "symbol",
    "clippath",
    "mask",
    "lineargradient",
    "radialgradient",
    "stop",
];

/// Refuses anything that could run script or pull in outside content when the
/// icon is rendered inline: only a fixed set of drawing elements is accepted,
/// no event handlers, and links may only point inside the document.
fn validate_svg(svg: &str) -> Result<(), String> {
    let bytes = svg.as_bytes();
    let mut i = 0;
    let mut saw_root = false;
    while let Some(off) = svg[i..].find('<') {
        i += off + 1;
        let rest = &svg[i..];
        if rest.starts_with("!--") {
            match rest.find("-->") {
                Some(end) => {
                    i += end + 3;
                    continue;
                }
                None => return Err("unterminated comment".into()),
            }
        }
        if rest.starts_with('?') {
            match rest.find("?>") {
                Some(end) => {
                    i += end + 2;
                    continue;
                }
                None => return Err("unterminated declaration".into()),
            }
        }
        if rest.starts_with('!') {
            return Err("DOCTYPE and CDATA sections are not allowed".into());
        }
        let closing = rest.starts_with('/');
        let mut j = i + usize::from(closing);
        let name_start = j;
        while j < bytes.len()
            && !bytes[j].is_ascii_whitespace()
            && bytes[j] != b'>'
            && bytes[j] != b'/'
        {
            j += 1;
        }
        let name = svg[name_start..j].to_ascii_lowercase();
        if !ALLOWED_ELEMENTS.contains(&name.as_str()) {
            return Err(format!("element <{name}> is not allowed in an icon"));
        }
        if !saw_root {
            if closing || name != "svg" {
                return Err("the root element must be <svg>".into());
            }
            saw_root = true;
        }
        loop {
            while j < bytes.len() && (bytes[j].is_ascii_whitespace() || bytes[j] == b'/') {
                j += 1;
            }
            if j >= bytes.len() {
                return Err("unterminated tag".into());
            }
            if bytes[j] == b'>' {
                j += 1;
                break;
            }
            let attr_start = j;
            while j < bytes.len()
                && !bytes[j].is_ascii_whitespace()
                && bytes[j] != b'='
                && bytes[j] != b'>'
                && bytes[j] != b'/'
            {
                j += 1;
            }
            let attr = svg[attr_start..j].to_ascii_lowercase();
            let mut value = String::new();
            while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                j += 1;
            }
            if j < bytes.len() && bytes[j] == b'=' {
                j += 1;
                while j < bytes.len() && bytes[j].is_ascii_whitespace() {
                    j += 1;
                }
                if j < bytes.len() && (bytes[j] == b'"' || bytes[j] == b'\'') {
                    let q = bytes[j];
                    let vs = j + 1;
                    match bytes[vs..].iter().position(|&b| b == q) {
                        Some(len) => {
                            value = svg[vs..vs + len].to_string();
                            j = vs + len + 1;
                        }
                        None => return Err("unterminated attribute value".into()),
                    }
                } else {
                    let vs = j;
                    while j < bytes.len() && !bytes[j].is_ascii_whitespace() && bytes[j] != b'>' {
                        j += 1;
                    }
                    value = svg[vs..j].to_string();
                }
            }
            let lower = value.to_ascii_lowercase();
            if attr.starts_with("on") {
                return Err(format!("event handler attribute {attr} is not allowed"));
            }
            if attr == "href" || attr == "xlink:href" {
                if !value.trim_start().starts_with('#') {
                    return Err("links must point inside the icon".into());
                }
            } else if lower.contains("javascript:")
                || lower.contains("data:")
                || lower.contains("expression(")
                || (lower.contains("url(") && !lower.contains("url(#"))
            {
                return Err(format!("attribute {attr} has a disallowed value"));
            }
        }
        i = j;
    }
    if !saw_root {
        return Err("content is not an SVG document".into());
    }
    Ok(())
}

#[derive(Serialize, Deserialize, Clone)]
pub struct HubIconResponse {
    pub id: String,
    pub name: String,
    pub svg_content: String,
    pub uploaded_by: String,
    pub created_at: i64,
}

#[derive(Deserialize)]
pub struct CreateIconRequest {
    pub name: String,
    pub svg_content: String,
}

#[derive(Deserialize)]
pub struct RenameIconRequest {
    pub name: String,
}

#[derive(sqlx::FromRow)]
struct IconRow {
    id: String,
    name: String,
    svg_content: String,
    uploaded_by: String,
    created_at: i64,
}

pub async fn list_icons(
    State(state): State<Arc<AppState>>,
    _user: AuthUser,
) -> Result<Json<Vec<HubIconResponse>>, (StatusCode, String)> {
    let rows = sqlx::query_as::<_, IconRow>(
        "SELECT id, name, svg_content, uploaded_by, created_at FROM hub_icons ORDER BY created_at",
    )
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok(Json(
        rows.into_iter()
            .map(|r| HubIconResponse {
                id: r.id,
                name: r.name,
                svg_content: r.svg_content,
                uploaded_by: r.uploaded_by,
                created_at: r.created_at,
            })
            .collect(),
    ))
}

pub async fn create_icon(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateIconRequest>,
) -> Result<(StatusCode, Json<HubIconResponse>), (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::HUB_APPEARANCE)?;

    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Icon name cannot be empty".into()));
    }
    if req.svg_content.len() > MAX_SVG_BYTES {
        return Err((
            StatusCode::BAD_REQUEST,
            "SVG content exceeds 50 KB limit".into(),
        ));
    }
    validate_svg(&req.svg_content).map_err(|e| {
        (
            StatusCode::BAD_REQUEST,
            format!("Unsafe or invalid SVG: {e}"),
        )
    })?;

    let id = Uuid::new_v4().to_string();
    let now = crate::auth::handlers::unix_timestamp();

    sqlx::query(
        "INSERT INTO hub_icons (id, name, svg_content, uploaded_by, created_at) VALUES ($1, $2, $3, $4, $5)",
    )
    .bind(&id)
    .bind(&name)
    .bind(&req.svg_content)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    Ok((
        StatusCode::CREATED,
        Json(HubIconResponse {
            id,
            name,
            svg_content: req.svg_content,
            uploaded_by: user.public_key,
            created_at: now,
        }),
    ))
}

pub async fn rename_icon(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(icon_id): Path<String>,
    Json(req): Json<RenameIconRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::HUB_APPEARANCE)?;

    let name = req.name.trim().to_string();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, "Name cannot be empty".into()));
    }

    let rows = sqlx::query("UPDATE hub_icons SET name = $1 WHERE id = $2")
        .bind(&name)
        .bind(&icon_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if rows.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Icon not found".into()));
    }
    Ok(StatusCode::OK)
}

pub async fn delete_icon(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(icon_id): Path<String>,
) -> Result<StatusCode, (StatusCode, String)> {
    let perms = permissions::user_permissions(&state.db, &user.public_key).await?;
    perms.require(permissions::HUB_APPEARANCE)?;

    let rows = sqlx::query("DELETE FROM hub_icons WHERE id = $1")
        .bind(&icon_id)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if rows.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Icon not found".into()));
    }
    Ok(StatusCode::NO_CONTENT)
}
