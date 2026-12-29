//! A request about an ally's channel, passed on to the hub that owns it. The
//! client uses the ordinary routes and does not know the difference.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::extract::{FromRequestParts, Request, State};
use axum::http::{header, HeaderMap, HeaderValue, Method, StatusCode};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::Value;

use super::{Access, ApiErr};
use crate::auth::middleware::AuthUser;
use crate::routes::alliances::{
    VOUCH_ALLIANCE_HEADER, VOUCH_MEMBER_HEADER, VOUCH_NAME_HEADER, VOUCH_ROLES_HEADER,
};
use crate::state::AppState;

/// A body up to this size is kept, so the call can be repeated with a fresh
/// session; a bigger one (a file) is streamed once.
const KEPT_BODY: usize = 1024 * 1024;
const MAX_JSON: usize = 16 * 1024 * 1024;
const TIMEOUT: Duration = Duration::from_secs(30);
const UPLOAD_TIMEOUT: Duration = Duration::from_secs(600);

fn query_channel(query: Option<&str>) -> Option<String> {
    url::form_urlencoded::parse(query?.as_bytes())
        .find(|(k, _)| k == "channel_id")
        .map(|(_, v)| v.into_owned())
}

/// The channel a request is about, when its path or query says so.
fn channel_of(path: &str, query: Option<&str>) -> Option<String> {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    match seg.as_slice() {
        // How a member lists a channel for themselves stays with their hub.
        ["channels", _, "visibility"] => None,
        ["channels", id, _, ..] => Some((*id).to_string()),
        ["polls" | "events", ..] | ["messages", _, "report"] | ["users", _, "profile"] => {
            query_channel(query)
        }
        _ => None,
    }
}

/// Whether a request can change what a link carries: shares, grants, roles and
/// who holds them, hubs in an alliance. The links send only what differs, so a
/// request that changed nothing costs a read.
fn changes_alliances(method: &Method, path: &str) -> bool {
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    *method != Method::GET
        && match seg.as_slice() {
            ["alliances" | "moderation", ..] | ["channels", _, "permissions" | "bans", ..] => true,
            ["federation", rest, ..] => rest.starts_with("alliance"),
            _ => false,
        }
}

pub async fn layer(State(state): State<Arc<AppState>>, mut req: Request, next: Next) -> Response {
    if changes_alliances(req.method(), req.uri().path()) {
        let resp = next.run(req).await;
        if resp.status().is_success() {
            state.allied.touch();
        }
        return resp;
    }
    let mut channel = channel_of(req.uri().path(), req.uri().query());
    // Creating an event names its channel in the body.
    if channel.is_none() && req.method() == Method::POST && req.uri().path() == "/events" {
        let (parts, body) = req.into_parts();
        let Ok(bytes) = axum::body::to_bytes(body, KEPT_BODY).await else {
            return StatusCode::PAYLOAD_TOO_LARGE.into_response();
        };
        channel = serde_json::from_slice::<Value>(&bytes)
            .ok()
            .and_then(|v| v["channel_id"].as_str().map(str::to_string));
        req = Request::from_parts(parts, Body::from(bytes));
    }
    let Some(channel) = channel else {
        return next.run(req).await;
    };
    if !state.allied.knows(&channel).await {
        return next.run(req).await;
    }
    forward(&state, &channel, req)
        .await
        .unwrap_or_else(IntoResponse::into_response)
}

async fn forward(state: &Arc<AppState>, channel: &str, req: Request) -> Result<Response, ApiErr> {
    let (mut parts, body) = req.into_parts();
    let user = AuthUser::from_request_parts(&mut parts, state).await?;
    // An ally's request about another ally's channel goes no further, and a
    // session confined to one thing has no business in a channel.
    if user.scope != "member" {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }
    let access = super::access(state, &user.public_key, channel)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "Channel not found".to_string()))?;

    let last = parts.uri.path().rsplit('/').next().unwrap_or("");
    if parts.method != Method::GET && last != "read" {
        // This hub answers for its members: whom it silenced stays silent.
        if crate::routes::moderation::is_muted(&state.db, &user.public_key).await? {
            return Err((StatusCode::FORBIDDEN, "You are muted".to_string()));
        }
        crate::routes::lockdown::refuse_if_frozen(&state.db, &user.public_key).await?;
    }

    let path = parts
        .uri
        .path_and_query()
        .map_or_else(|| parts.uri.path().to_string(), ToString::to_string);
    let small = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|v| v.to_str().ok()?.parse::<usize>().ok())
        .map_or(parts.method == Method::GET, |n| n <= KEPT_BODY);
    let marks = last == "read" && path.starts_with("/channels/");
    // The message "mark unread from here" names, if it is that.
    let mut from = None;
    let resp = if small {
        let bytes = axum::body::to_bytes(body, KEPT_BODY)
            .await
            .map_err(|_| (StatusCode::BAD_REQUEST, "Unreadable body".to_string()))?;
        if marks {
            from = serde_json::from_slice::<Value>(&bytes)
                .ok()
                .and_then(|v| v["message_id"].as_str().map(str::to_string));
        }
        call(
            state,
            &access,
            &user.public_key,
            &parts.method,
            &path,
            &parts.headers,
            bytes,
        )
        .await?
    } else {
        let stream = reqwest::Body::wrap_stream(body.into_data_stream());
        let token = session(state, &access).await?;
        let resp = request(
            state,
            &access,
            &token,
            &user.public_key,
            &parts.method,
            &path,
            &parts.headers,
        )
        .await?
        .timeout(UPLOAD_TIMEOUT)
        .body(stream)
        .send()
        .await
        .map_err(unreachable)?;
        // What was streamed is gone, so it is the next one that gets through.
        if resp.status() == StatusCode::UNAUTHORIZED {
            crate::federation::forget_peer_token(state, &access.remote.hub_url, &token).await;
        }
        resp
    };
    let marker = match from {
        _ if !(marks && resp.status().is_success()) => None,
        None => Some(crate::auth::handlers::unix_timestamp_ms()),
        Some(id) => {
            let path = format!("/channels/{channel}/messages/{id}");
            read(state, &access, &user.public_key, &path)
                .await
                .and_then(|m| Some(m["created_at"].as_i64()? - 1))
        }
    };
    if let Some(marker) = marker {
        // This hub's inbox and mention counts read the same marker.
        let _ = sqlx::query(
            "INSERT INTO channel_last_read (user_pubkey, channel_id, last_read_at)
             VALUES ($1, $2, $3)
             ON CONFLICT (user_pubkey, channel_id) DO UPDATE SET last_read_at = excluded.last_read_at",
        )
        .bind(&user.public_key)
        .bind(channel)
        .bind(marker)
        .execute(&state.db)
        .await;
    }
    answer(resp, &access).await
}

fn unreachable(e: reqwest::Error) -> ApiErr {
    tracing::debug!("an allied hub did not answer: {e}");
    (
        StatusCode::SERVICE_UNAVAILABLE,
        "allied_hub_unreachable".to_string(),
    )
}

/// This hub's own session with the owner.
async fn session(state: &AppState, access: &Access) -> Result<String, ApiErr> {
    crate::federation::peer_token(state, &access.remote.hub_url)
        .await
        .ok_or((
            StatusCode::SERVICE_UNAVAILABLE,
            "allied_hub_unreachable".to_string(),
        ))
}

/// The call as this hub makes it for `member`: its own session, and what it
/// vouches for. Nothing the client sent about itself is passed on.
async fn request(
    state: &AppState,
    access: &Access,
    token: &str,
    member: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
) -> Result<reqwest::RequestBuilder, ApiErr> {
    let name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
            .bind(member)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .flatten();
    let name = percent_encoding::utf8_percent_encode(
        name.as_deref().unwrap_or(""),
        percent_encoding::NON_ALPHANUMERIC,
    )
    .to_string();
    let mut rb = state
        .http_client
        .request(method.clone(), format!("{}{path}", access.remote.hub_url))
        .bearer_auth(token)
        .header(VOUCH_ALLIANCE_HEADER, &access.remote.alliance_id)
        .header(VOUCH_ROLES_HEADER, access.roles.join(","))
        .header(VOUCH_MEMBER_HEADER, member)
        .header(VOUCH_NAME_HEADER, name);
    if let Some(ct) = headers.get(header::CONTENT_TYPE) {
        rb = rb.header(header::CONTENT_TYPE, ct);
    }
    Ok(rb)
}

async fn call(
    state: &AppState,
    access: &Access,
    member: &str,
    method: &Method,
    path: &str,
    headers: &HeaderMap,
    body: Bytes,
) -> Result<reqwest::Response, ApiErr> {
    for attempt in 0..2 {
        let token = session(state, access).await?;
        let mut rb = request(state, access, &token, member, method, path, headers)
            .await?
            .timeout(TIMEOUT);
        if !body.is_empty() {
            rb = rb.body(body.clone());
        }
        let resp = rb.send().await.map_err(unreachable)?;
        if resp.status() != StatusCode::UNAUTHORIZED {
            return Ok(resp);
        }
        // Our session there ended, not the member's here: their client must
        // never take this for its own being refused.
        crate::federation::forget_peer_token(state, &access.remote.hub_url, &token).await;
        if attempt == 1 {
            break;
        }
    }
    Err((
        StatusCode::SERVICE_UNAVAILABLE,
        "allied_hub_unreachable".to_string(),
    ))
}

async fn answer(resp: reqwest::Response, access: &Access) -> Result<Response, ApiErr> {
    let status = resp.status();
    if status == StatusCode::UNAUTHORIZED {
        return Err((
            StatusCode::SERVICE_UNAVAILABLE,
            "allied_hub_unreachable".to_string(),
        ));
    }
    let ctype = resp.headers().get(header::CONTENT_TYPE).cloned();
    let retry = resp.headers().get(header::RETRY_AFTER).cloned();
    let json = ctype
        .as_ref()
        .and_then(|c| c.to_str().ok())
        .is_some_and(|c| c.starts_with("application/json"));
    let mut body = resp.bytes().await.map_err(unreachable)?;
    if body.len() > MAX_JSON {
        return Err((StatusCode::BAD_GATEWAY, "Answer too large".to_string()));
    }
    if json {
        if let Ok(mut v) = serde_json::from_slice::<Value>(&body) {
            super::via_this_hub(&mut v, &access.remote);
            body = Bytes::from(v.to_string());
        }
    }
    // Only data comes back this way, never something a browser would render.
    let ctype = if json {
        HeaderValue::from_static("application/json")
    } else {
        HeaderValue::from_static("text/plain; charset=utf-8")
    };
    let mut out = (status, [(header::CONTENT_TYPE, ctype)], body).into_response();
    if let Some(r) = retry {
        out.headers_mut().insert(header::RETRY_AFTER, r);
    }
    Ok(out)
}

/// A GET this hub makes for `member` on its own account, as JSON.
pub async fn read(state: &AppState, access: &Access, member: &str, path: &str) -> Option<Value> {
    let resp = call(
        state,
        access,
        member,
        &Method::GET,
        path,
        &HeaderMap::new(),
        Bytes::new(),
    )
    .await
    .ok()?;
    if !resp.status().is_success() {
        return None;
    }
    let mut v: Value = resp.json().await.ok()?;
    super::via_this_hub(&mut v, &access.remote);
    Some(v)
}

/// Whether this request comes from an allied hub speaking for a member. All of
/// that hub's members share its address, so the per-address limits do not fit;
/// the per-person ones behind them still apply.
pub async fn is_relayed(state: &AppState, headers: &HeaderMap) -> bool {
    if !headers.contains_key(VOUCH_MEMBER_HEADER) {
        return false;
    }
    let Some(token) = headers
        .get(header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok()?.strip_prefix("Bearer "))
    else {
        return false;
    };
    crate::auth::middleware::is_peer_token(state, token).await
}
