mod conn_state;
mod connection;
mod handlers;
mod voice;
pub(crate) use voice::hide_from_room;

use std::sync::Arc;

use axum::extract::WebSocketUpgrade;
use axum::extract::{Query, State};
use axum::http::StatusCode;
use axum::response::IntoResponse;

use crate::routes::chat_models::WsParams;
use crate::state::AppState;

const MAX_WS_MESSAGE_BYTES: usize = 4 * 1024 * 1024;

pub use connection::leave_voice;
pub use connection::leave_voice_for_test;
pub use voice::apply_pending_voice_move_assignment;
pub use voice::get_voice_participants;
pub use voice::get_voice_roster;
pub use voice::push_event_move;
pub use voice::voice_identity;

/// How long a WebSocket ticket is good for: long enough to open the socket
/// right after asking, not long enough to be worth lifting from a log.
const WS_TICKET_TTL: std::time::Duration = std::time::Duration::from_secs(30);

#[derive(serde::Serialize)]
pub struct WsTicket {
    pub ticket: String,
    pub expires_in: u64,
}

/// POST /ws/ticket — trade the bearer token for a single-use ticket to put
/// in the socket URL instead of the token. Browsers cannot set headers on a
/// WebSocket handshake, so the credential has to ride in the URL, and a URL
/// is what reverse proxies and request tracing write down.
pub async fn create_ws_ticket(
    State(state): State<Arc<AppState>>,
    _user: crate::auth::middleware::AuthUser,
    headers: axum::http::HeaderMap,
) -> Result<axum::Json<WsTicket>, (StatusCode, String)> {
    let token = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .ok_or((StatusCode::UNAUTHORIZED, "Missing bearer token".to_string()))?
        .to_string();
    let ticket = {
        use rand::RngCore;
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };
    let now = std::time::Instant::now();
    let mut tickets = state.ws_tickets.lock().unwrap_or_else(|e| e.into_inner());
    if tickets.len() > 10_000 {
        tickets.retain(|_, (_, exp)| *exp > now);
    }
    tickets.insert(ticket.clone(), (token, now + WS_TICKET_TTL));
    Ok(axum::Json(WsTicket {
        ticket,
        expires_in: WS_TICKET_TTL.as_secs(),
    }))
}

/// The session token a ticket stands for, consuming the ticket.
fn redeem_ws_ticket(state: &AppState, ticket: &str) -> Option<String> {
    let (token, exp) = state
        .ws_tickets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(ticket)?;
    (exp > std::time::Instant::now()).then_some(token)
}

pub async fn ws_handler(
    State(state): State<Arc<AppState>>,
    Query(params): Query<WsParams>,
    client_ip: Option<axum::Extension<crate::rate_limit::ClientIp>>,
    ws: WebSocketUpgrade,
) -> Result<impl IntoResponse, (StatusCode, String)> {
    // Delegate to the shared session-validity helper so the WS admission
    // checks never drift from what the HTTP AuthUser middleware enforces
    // (session expiry, revocation, approval_status, bans).
    let token = match (params.ticket.as_deref(), params.token.as_deref()) {
        (Some(ticket), _) => redeem_ws_ticket(&state, ticket).ok_or((
            StatusCode::UNAUTHORIZED,
            "Invalid or expired ticket".to_string(),
        ))?,
        (None, Some(token)) => token.to_string(),
        (None, None) => return Err((StatusCode::UNAUTHORIZED, "Missing token".to_string())),
    };
    let auth = crate::auth::handlers::validate_ws_token(&state, &token).await?;
    let public_key = auth.public_key;

    let open = state
        .ws_key_senders
        .read()
        .await
        .get(&public_key)
        .map_or(0, |sessions| sessions.len());
    if open >= crate::state::MAX_SOCKETS_PER_IDENTITY {
        return Err((
            StatusCode::TOO_MANY_REQUESTS,
            "Too many open connections for this identity".to_string(),
        ));
    }

    // An alliance-voice visitor is confined to the one channel their grant
    // admitted them to. Resolved here, once, rather than per message: an
    // expired visit then reads as "not a visitor and not a member", which the
    // dispatch confinement turns into a socket that can do nothing.
    let alliance_voice_channel = if auth.scope == "alliance_voice" {
        crate::routes::alliances::resolve_visitor_token(&state.db, &token)
            .await
            .map(|(_, channel)| channel)
    } else {
        None
    };

    // A token outlives many connections, so the sign-in alone would leave the
    // last-seen address weeks stale; every socket refreshes it.
    if let Some(hash) = client_ip.and_then(|axum::Extension(crate::rate_limit::ClientIp(ip))| {
        crate::ban_evasion::ip_hash(&state, ip)
    }) {
        let now = crate::auth::handlers::unix_timestamp();
        crate::ban_evasion::record_sighting(&state.db, &public_key, &hash, now).await;
    }

    tracing::info!(
        "WebSocket connected: {}",
        &public_key[..16.min(public_key.len())]
    );

    // The library default is 64 MiB a message. Every frame is JSON text now
    // (screen-share media left the socket for WebRTC); this is a ceiling, not
    // a size anything legitimate approaches.
    let ws = ws
        .max_message_size(MAX_WS_MESSAGE_BYTES)
        .max_frame_size(MAX_WS_MESSAGE_BYTES);
    Ok(ws.on_upgrade(move |socket| {
        connection::handle_socket(
            socket,
            state,
            public_key,
            crate::state::session_tag(&token),
            auth.mini_app_channel_id,
            alliance_voice_channel,
        )
    }))
}
