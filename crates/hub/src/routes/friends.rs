use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use crate::auth::middleware::{AuthUser, PeerHub};
use crate::routes::dms::{fetch_remote_designation, master_of};
use crate::state::AppState;

type ApiErr = (StatusCode, String);

fn db_err(e: sqlx::Error) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

// Friends are personal-axis state kept on each person's home hubs. A request,
// an acceptance and a removal are applied here and queued, like a DM, to the
// home hubs of both people (Wavvon-server#733): the other person reads their
// requests from their own home hubs, and one's own other home hubs keep the
// same list.

pub async fn send_friend_request(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Json(req): Json<FriendRequest>,
) -> Result<StatusCode, ApiErr> {
    let me = user.public_key.clone();
    let target = canonical(&state, &req.target_public_key).await;
    if target == me {
        return Err((
            StatusCode::BAD_REQUEST,
            "Cannot friend yourself".to_string(),
        ));
    }

    // Asking someone who already asked us is accepting them.
    let reverse: Option<String> =
        sqlx::query_scalar("SELECT status FROM friends WHERE user_a = $1 AND user_b = $2")
            .bind(&target)
            .bind(&me)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    if reverse.as_deref() == Some("pending") {
        accept(&state, &target, &me).await?;
        return Ok(StatusCode::CREATED);
    }

    // A request naming where the person was met must reach their home hubs:
    // when that hub cannot say which they are, nothing would carry it, so
    // the sender is told instead of reading "sent".
    let my_hubs = home_hubs_of(&state, &me, None).await;
    let mut target_hubs = home_hubs_of(&state, &target, req.hub_url.as_deref()).await;
    // Another home hub of the sender may hold the person's list: they share it.
    if target_hubs.is_empty() {
        let own = state.public_url().await;
        for hub in my_hubs
            .iter()
            .filter(|h| h.trim_end_matches('/') != own.trim_end_matches('/'))
        {
            if let Some(found) =
                fetch_remote_designation(&state, hub.trim_end_matches('/'), &target).await
            {
                if !found.is_empty() {
                    target_hubs = found;
                    break;
                }
            }
        }
    }
    if req.hub_url.as_deref().is_some_and(|u| !u.is_empty()) && target_hubs.is_empty() {
        return Err((
            StatusCode::UNPROCESSABLE_ENTITY,
            "Could not find this person's home hubs from the hub where you met them".to_string(),
        ));
    }

    let now = crate::auth::handlers::unix_timestamp();
    let my_name = display_name_of(&state, &me).await;
    let own_url = state.public_url().await;
    // Asking again refreshes where the person was met and their name, so a
    // later removal finds their home hubs from the newer address.
    sqlx::query(
        "INSERT INTO friends (user_a, user_b, status, created_at, hub_url, display_name,
                              requester_name, requester_hub_url)
         VALUES ($1, $2, 'pending', $3, $4, $5, $6, $7)
         ON CONFLICT (user_a, user_b) DO UPDATE SET
            hub_url = COALESCE(excluded.hub_url, friends.hub_url),
            display_name = COALESCE(excluded.display_name, friends.display_name)",
    )
    .bind(&me)
    .bind(&target)
    .bind(now)
    .bind(&req.hub_url)
    .bind(&req.display_name)
    .bind(&my_name)
    // The requester is local: no address to remember for them.
    .bind(None::<String>)
    .execute(&state.db)
    .await
    .map_err(db_err)?;

    let op = FederatedFriendOp {
        kind: FriendOpKind::Request,
        requester: me.clone(),
        target: target.clone(),
        actor_hub_url: own_url,
        requester_name: my_name,
        target_name: req.display_name.clone(),
        created_at: now,
    };
    let mut hubs = target_hubs;
    hubs.extend(my_hubs);
    queue(&state, &op, hubs).await?;
    Ok(StatusCode::CREATED)
}

pub async fn accept_friend_request(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(from_key): Path<String>,
) -> Result<StatusCode, ApiErr> {
    let from = canonical(&state, &from_key).await;
    accept(&state, &from, &user.public_key).await?;
    Ok(StatusCode::OK)
}

/// `target` accepts `requester`'s pending request, here and on both people's
/// home hubs.
async fn accept(state: &Arc<AppState>, requester: &str, target: &str) -> Result<(), ApiErr> {
    let hint: Option<Option<String>> = sqlx::query_scalar(
        "UPDATE friends SET status = 'accepted'
         WHERE user_a = $1 AND user_b = $2 AND status = 'pending'
         RETURNING requester_hub_url",
    )
    .bind(requester)
    .bind(target)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?;
    let Some(hint) = hint else {
        return Err((
            StatusCode::NOT_FOUND,
            "No pending request from this user".to_string(),
        ));
    };

    let op = FederatedFriendOp {
        kind: FriendOpKind::Accept,
        requester: requester.to_string(),
        target: target.to_string(),
        actor_hub_url: state.public_url().await,
        requester_name: None,
        target_name: display_name_of(state, target).await,
        created_at: crate::auth::handlers::unix_timestamp(),
    };
    let mut hubs = home_hubs_of(state, requester, hint.as_deref()).await;
    hubs.extend(home_hubs_of(state, target, None).await);
    queue(state, &op, hubs).await
}

pub async fn remove_friend(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(target_key): Path<String>,
) -> Result<StatusCode, ApiErr> {
    let me = user.public_key.clone();
    let other = canonical(&state, &target_key).await;
    // Where the other person was last seen, to find their home hubs.
    let hint: Option<String> = sqlx::query_scalar(
        "SELECT COALESCE(
                CASE WHEN user_a = $1 THEN hub_url ELSE requester_hub_url END, '')
         FROM friends
         WHERE (user_a = $1 AND user_b = $2) OR (user_a = $2 AND user_b = $1)
         LIMIT 1",
    )
    .bind(&me)
    .bind(&other)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .filter(|u: &String| !u.is_empty());
    delete_pair(&state, &me, &other).await?;

    let op = FederatedFriendOp {
        kind: FriendOpKind::Remove,
        requester: me.clone(),
        target: other.clone(),
        actor_hub_url: state.public_url().await,
        requester_name: None,
        target_name: None,
        created_at: crate::auth::handlers::unix_timestamp(),
    };
    let mut hubs = home_hubs_of(&state, &other, hint.as_deref()).await;
    hubs.extend(home_hubs_of(&state, &me, None).await);
    queue(&state, &op, hubs).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn delete_pair(state: &AppState, a: &str, b: &str) -> Result<(), ApiErr> {
    sqlx::query(
        "DELETE FROM friends WHERE (user_a = $1 AND user_b = $2) OR (user_a = $2 AND user_b = $1)",
    )
    .bind(a)
    .bind(b)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    Ok(())
}

pub async fn list_friends(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<FriendInfo>>, ApiErr> {
    // A row is (requester, target): the requester's side cached the target's
    // name and address, the target's side the requester's.
    let rows = sqlx::query_as::<_, FriendRow>(
        "SELECT
            CASE WHEN user_a = $1 THEN user_b ELSE user_a END AS friend_key,
            CASE WHEN user_a = $1 THEN hub_url ELSE requester_hub_url END AS friend_hub_url,
            CASE WHEN user_a = $1 THEN display_name ELSE requester_name END AS cached_name,
            created_at
         FROM friends
         WHERE (user_a = $1 OR user_b = $1) AND status = 'accepted'",
    )
    .bind(&user.public_key)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(with_names(&state, rows).await?))
}

pub async fn list_pending_requests(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<FriendInfo>>, ApiErr> {
    // Requests sent TO this user, wherever the requester's home hub is.
    let rows = sqlx::query_as::<_, FriendRow>(
        "SELECT user_a AS friend_key, requester_hub_url AS friend_hub_url,
                requester_name AS cached_name, created_at
         FROM friends
         WHERE user_b = $1 AND status = 'pending'",
    )
    .bind(&user.public_key)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(Json(with_names(&state, rows).await?))
}

async fn with_names(state: &AppState, rows: Vec<FriendRow>) -> Result<Vec<FriendInfo>, ApiErr> {
    let mut result = Vec::new();
    for row in rows {
        let display_name = match row.cached_name {
            Some(n) if !n.is_empty() => Some(n),
            _ => sqlx::query_scalar::<_, Option<String>>(
                "SELECT display_name FROM users WHERE public_key = $1",
            )
            .bind(&row.friend_key)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .flatten(),
        };
        result.push(FriendInfo {
            public_key: row.friend_key,
            display_name,
            hub_url: row.friend_hub_url,
            since: row.created_at,
        });
    }
    Ok(result)
}

/// `POST /federation/friends`: another hub hands on a friend operation it
/// accepted from one of its users. Applied only when this hub is a home hub
/// of one of the two people, and the calling hub is a home hub of the one
/// acting, by that person's signed home hub list.
pub async fn receive_friend_op(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    Json(op): Json<FederatedFriendOp>,
) -> Result<StatusCode, ApiErr> {
    if op.requester == op.target {
        return Err((
            StatusCode::BAD_REQUEST,
            "Cannot friend yourself".to_string(),
        ));
    }
    let actor = match op.kind {
        FriendOpKind::Request | FriendOpKind::Remove => &op.requester,
        FriendOpKind::Accept => &op.target,
    };
    let holds_requester = local_designation(&state, &op.requester).await?.is_some();
    let holds_target = local_designation(&state, &op.target).await?.is_some();
    if !holds_requester && !holds_target {
        return Err((
            StatusCode::NOT_FOUND,
            "This hub is not a home hub of either person".to_string(),
        ));
    }
    verify_actor_hub(&state, &peer, actor, &op.actor_hub_url).await?;

    match op.kind {
        FriendOpKind::Request => {
            sqlx::query(
                "INSERT INTO friends (user_a, user_b, status, created_at, hub_url, display_name,
                                      requester_name, requester_hub_url)
                 VALUES ($1, $2, 'pending', $3, NULL, $4, $5, $6)
                 ON CONFLICT (user_a, user_b) DO UPDATE SET
                    requester_hub_url = excluded.requester_hub_url,
                    requester_name = COALESCE(excluded.requester_name, friends.requester_name)",
            )
            .bind(&op.requester)
            .bind(&op.target)
            .bind(op.created_at)
            .bind(&op.target_name)
            .bind(&op.requester_name)
            .bind(&op.actor_hub_url)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
        }
        FriendOpKind::Accept => {
            // The accepting hub is a home hub of the target (verified above):
            // the address a removal later starts from, and their name.
            let updated = sqlx::query(
                "UPDATE friends SET status = 'accepted', hub_url = $3,
                        display_name = COALESCE($4, display_name)
                 WHERE user_a = $1 AND user_b = $2",
            )
            .bind(&op.requester)
            .bind(&op.target)
            .bind(&op.actor_hub_url)
            .bind(&op.target_name)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
            // Another home hub of the person who accepted may never have
            // seen the request; their list is the same everywhere. The
            // requester's side never gains a friend it did not ask for.
            if updated.rows_affected() == 0 && holds_target {
                sqlx::query(
                    "INSERT INTO friends (user_a, user_b, status, created_at, requester_name)
                     VALUES ($1, $2, 'accepted', $3, $4) ON CONFLICT (user_a, user_b) DO NOTHING",
                )
                .bind(&op.requester)
                .bind(&op.target)
                .bind(op.created_at)
                .bind(&op.requester_name)
                .execute(&state.db)
                .await
                .map_err(db_err)?;
            }
        }
        FriendOpKind::Remove => delete_pair(&state, &op.requester, &op.target).await?,
    }
    Ok(StatusCode::OK)
}

/// The calling hub must be the hub at `actor_hub_url`, and that address must
/// be on the actor's home hub list as the actor signed it.
async fn verify_actor_hub(
    state: &AppState,
    peer: &PeerHub,
    actor: &str,
    actor_hub_url: &str,
) -> Result<(), ApiErr> {
    let url = actor_hub_url.trim_end_matches('/');
    let refused = || {
        (
            StatusCode::FORBIDDEN,
            "The sending hub is not a home hub of the person acting".to_string(),
        )
    };
    if url.is_empty() {
        return Err(refused());
    }
    let hubs = match local_designation(state, actor).await? {
        Some(h) => Some(h),
        None => fetch_remote_designation(state, url, actor).await,
    };
    let listed = hubs
        .unwrap_or_default()
        .iter()
        .any(|h| h.trim_end_matches('/') == url);
    if !listed {
        return Err(refused());
    }
    let info = state.federation_client.get_info(url).await.map_err(|_| {
        (
            StatusCode::BAD_GATEWAY,
            "Could not reach the sending hub to check it".to_string(),
        )
    })?;
    if info.public_key != peer.public_key {
        return Err(refused());
    }
    Ok(())
}

/// The canonical identity a roster key stands for.
async fn canonical(state: &AppState, key: &str) -> String {
    master_of(state, key)
        .await
        .unwrap_or_else(|| key.to_string())
}

async fn display_name_of(state: &AppState, key: &str) -> Option<String> {
    sqlx::query_scalar::<_, Option<String>>("SELECT display_name FROM users WHERE public_key = $1")
        .bind(key)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .flatten()
}

async fn local_designation(
    state: &AppState,
    identity: &str,
) -> Result<Option<Vec<String>>, ApiErr> {
    let json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(identity)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
    Ok(json.and_then(|j| serde_json::from_str(&j).ok()))
}

/// The home hubs of `identity`: the list held here, else the signed list
/// read from `hint` (a hub where the person was met). Empty when neither
/// says, and the operation then stays on this hub, as before.
async fn home_hubs_of(state: &AppState, identity: &str, hint: Option<&str>) -> Vec<String> {
    if let Ok(Some(hubs)) = local_designation(state, identity).await {
        return hubs;
    }
    match hint.filter(|h| !h.is_empty()) {
        Some(url) => fetch_remote_designation(state, url.trim_end_matches('/'), identity)
            .await
            .unwrap_or_default(),
        None => Vec::new(),
    }
}

/// Writes one outbox row per hub (this one excluded), then tries each at once.
async fn queue(
    state: &Arc<AppState>,
    op: &FederatedFriendOp,
    hubs: Vec<String>,
) -> Result<(), ApiErr> {
    let own = state.public_url().await;
    let payload = serde_json::to_string(op).map_err(|e| {
        (
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("encode friend operation: {e}"),
        )
    })?;
    let now = crate::auth::handlers::unix_timestamp();
    let mut seen = std::collections::HashSet::new();
    for hub in hubs {
        let hub = hub.trim_end_matches('/').to_string();
        if hub.is_empty() || hub == own || !seen.insert(hub.clone()) {
            continue;
        }
        let id = uuid::Uuid::new_v4().to_string();
        sqlx::query(
            "INSERT INTO friend_outbox (id, recipient_hub_url, payload, attempts, next_attempt_at, created_at)
             VALUES ($1, $2, $3, 0, $4, $4)",
        )
        .bind(&id)
        .bind(&hub)
        .bind(&payload)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        let bg = state.clone();
        let op = op.clone();
        tokio::spawn(async move {
            let _ = crate::friend_worker::attempt(&bg, &id, &hub, &op, 0).await;
        });
    }
    Ok(())
}

#[derive(Deserialize)]
pub struct FriendRequest {
    pub target_public_key: String,
    /// A hub where the person was met. Their home hubs are read from it when
    /// this hub does not hold their list, and it is kept as their address.
    #[serde(default)]
    pub hub_url: Option<String>,
    /// Their display name, cached at add time.
    #[serde(default)]
    pub display_name: Option<String>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum FriendOpKind {
    Request,
    Accept,
    Remove,
}

/// A friend operation between home hubs. `requester` asked `target`; a
/// removal names the person removing as `requester`.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct FederatedFriendOp {
    pub kind: FriendOpKind,
    pub requester: String,
    pub target: String,
    /// The hub the person acting used: it must be on their home hub list.
    pub actor_hub_url: String,
    #[serde(default)]
    pub requester_name: Option<String>,
    #[serde(default)]
    pub target_name: Option<String>,
    pub created_at: i64,
}

#[derive(Serialize)]
pub struct FriendInfo {
    pub public_key: String,
    pub display_name: Option<String>,
    /// Where the friend can be reached, when known.
    pub hub_url: Option<String>,
    pub since: i64,
}

#[derive(sqlx::FromRow)]
struct FriendRow {
    friend_key: String,
    friend_hub_url: Option<String>,
    cached_name: Option<String>,
    created_at: i64,
}
