//! The clients an invite offers ("Open with..."): a list the hub admin keeps,
//! public to read so other clients can show it too. The hosted client, if the
//! operator named one, is not in this list; it comes from the server's
//! configuration (`WAVVON_WEB_CLIENT`) and is added by the invite page itself.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::AuthUser;
use crate::permissions::{self, HUB_SETTINGS};
use crate::routes::input::{clean_name, ApiError};
use crate::state::AppState;

/// More than this is a page nobody reads; it also bounds the unpaginated list.
pub const MAX_ENTRIES: i64 = 20;
const MAX_ADDRESS_LEN: usize = 2048;

#[derive(Serialize, Deserialize, Clone, sqlx::FromRow)]
pub struct InviteClient {
    pub id: String,
    pub name: String,
    /// The client's address for a `web` entry; empty for an `app` entry.
    pub address: String,
    /// `web` opens `<address>?invite=<invite link>`; `app` opens the
    /// `wavvon://` invite link in an installed client.
    pub kind: String,
    pub recommended: bool,
    pub position: i64,
}

#[derive(Deserialize)]
pub struct CreateInviteClientRequest {
    pub name: String,
    #[serde(default)]
    pub address: String,
    pub kind: String,
    #[serde(default)]
    pub recommended: bool,
}

#[derive(Deserialize)]
pub struct UpdateInviteClientRequest {
    pub name: Option<String>,
    pub address: Option<String>,
    pub kind: Option<String>,
    pub recommended: Option<bool>,
}

#[derive(Deserialize)]
pub struct InviteClientOrderRequest {
    /// Every entry, in the order they should be offered.
    pub ids: Vec<String>,
}

fn db_err(e: sqlx::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

const COLUMNS: &str = "id, name, address, kind, recommended, position";

/// Every entry in the order the admin set. The invite page reads it too.
pub async fn list_entries(db: &sqlx::PgPool) -> Result<Vec<InviteClient>, ApiError> {
    sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM invite_clients ORDER BY position, created_at"
    ))
    .fetch_all(db)
    .await
    .map_err(db_err)
}

/// The address to store for an entry of this kind, or why it is refused.
fn clean_address(kind: &str, raw: &str) -> Result<String, ApiError> {
    let bad = |m: &str| (StatusCode::BAD_REQUEST, m.to_string());
    let address = raw.trim();
    match kind {
        "web" => {
            if address.chars().count() > MAX_ADDRESS_LEN {
                return Err(bad("address is too long"));
            }
            let url = url::Url::parse(address)
                .map_err(|_| bad("a web client needs an address like https://client.example"))?;
            if !matches!(url.scheme(), "http" | "https") || url.host_str().is_none() {
                return Err(bad("a web client address must be http:// or https://"));
            }
            if !url.username().is_empty() || url.password().is_some() {
                return Err(bad(
                    "a web client address cannot carry a user name or password",
                ));
            }
            Ok(address.to_string())
        }
        "app" => {
            if !address.is_empty() {
                return Err(bad(
                    "an app entry opens the wavvon:// invite link and takes no address",
                ));
            }
            Ok(String::new())
        }
        _ => Err(bad("kind must be 'web' or 'app'")),
    }
}

/// GET /invite-clients — public.
pub async fn list_public(
    State(state): State<Arc<AppState>>,
) -> Result<Json<Vec<InviteClient>>, ApiError> {
    list_entries(&state.db).await.map(Json)
}

/// GET /admin/invite-clients
pub async fn list_admin(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<InviteClient>>, ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    list_entries(&state.db).await.map(Json)
}

/// POST /admin/invite-clients — appended at the end of the list.
pub async fn create(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<CreateInviteClientRequest>,
) -> Result<(StatusCode, Json<InviteClient>), ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    let name = clean_name(&req.name, "Name")?;
    let address = clean_address(&req.kind, &req.address)?;

    let mut tx = state.db.begin().await.map_err(db_err)?;
    // Serialises concurrent adds so the cap and the position hold.
    sqlx::query("LOCK TABLE invite_clients IN SHARE ROW EXCLUSIVE MODE")
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    let (count, next): (i64, i64) =
        sqlx::query_as("SELECT COUNT(*), COALESCE(MAX(position) + 1, 0) FROM invite_clients")
            .fetch_one(&mut *tx)
            .await
            .map_err(db_err)?;
    if count >= MAX_ENTRIES {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("a hub lists at most {MAX_ENTRIES} clients"),
        ));
    }
    let entry = InviteClient {
        id: uuid::Uuid::new_v4().to_string(),
        name,
        address,
        kind: req.kind,
        recommended: req.recommended,
        position: next,
    };
    sqlx::query(
        "INSERT INTO invite_clients (id, name, address, kind, recommended, position, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)",
    )
    .bind(&entry.id)
    .bind(&entry.name)
    .bind(&entry.address)
    .bind(&entry.kind)
    .bind(entry.recommended)
    .bind(entry.position)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&mut *tx)
    .await
    .map_err(db_err)?;
    tx.commit().await.map_err(db_err)?;
    Ok((StatusCode::CREATED, Json(entry)))
}

/// PATCH /admin/invite-clients/{id}
pub async fn update(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
    Json(req): Json<UpdateInviteClientRequest>,
) -> Result<Json<InviteClient>, ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    let mut entry: InviteClient = sqlx::query_as(&format!(
        "SELECT {COLUMNS} FROM invite_clients WHERE id = $1"
    ))
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or((StatusCode::NOT_FOUND, "Client entry not found".to_string()))?;

    if let Some(name) = req.name.as_deref() {
        entry.name = clean_name(name, "Name")?;
    }
    if let Some(kind) = req.kind {
        entry.kind = kind;
        // Switching kind without an address: an app takes none, a web entry
        // must be given one in the same request.
        if req.address.is_none() && entry.kind == "app" {
            entry.address.clear();
        }
    }
    if let Some(address) = req.address {
        entry.address = address;
    }
    entry.address = clean_address(&entry.kind, &entry.address)?;
    if let Some(recommended) = req.recommended {
        entry.recommended = recommended;
    }

    sqlx::query(
        "UPDATE invite_clients SET name = $1, address = $2, kind = $3, recommended = $4
         WHERE id = $5",
    )
    .bind(&entry.name)
    .bind(&entry.address)
    .bind(&entry.kind)
    .bind(entry.recommended)
    .bind(&id)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(entry))
}

/// DELETE /admin/invite-clients/{id}
pub async fn remove(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(id): Path<String>,
) -> Result<StatusCode, ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    let done = sqlx::query("DELETE FROM invite_clients WHERE id = $1")
        .bind(&id)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    if done.rows_affected() == 0 {
        return Err((StatusCode::NOT_FOUND, "Client entry not found".to_string()));
    }
    Ok(StatusCode::NO_CONTENT)
}

/// PUT /admin/invite-clients/order — the whole list, in its new order. One
/// transaction, and a list that misses or repeats an entry is refused, so a
/// stale client cannot drop an entry it never saw.
pub async fn reorder(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<InviteClientOrderRequest>,
) -> Result<Json<Vec<InviteClient>>, ApiError> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(HUB_SETTINGS)?;
    let mut tx = state.db.begin().await.map_err(db_err)?;
    let mut have: Vec<String> = sqlx::query_scalar("SELECT id FROM invite_clients FOR UPDATE")
        .fetch_all(&mut *tx)
        .await
        .map_err(db_err)?;
    let mut wanted = req.ids.clone();
    have.sort_unstable();
    wanted.sort_unstable();
    if have != wanted {
        return Err((
            StatusCode::BAD_REQUEST,
            "ids must list every client entry exactly once".to_string(),
        ));
    }
    for (position, id) in req.ids.iter().enumerate() {
        sqlx::query("UPDATE invite_clients SET position = $1 WHERE id = $2")
            .bind(position as i64)
            .bind(id)
            .execute(&mut *tx)
            .await
            .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    list_entries(&state.db).await.map(Json)
}
