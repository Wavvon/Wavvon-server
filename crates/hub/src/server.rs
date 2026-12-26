use std::sync::Arc;

use axum::extract::DefaultBodyLimit;
use axum::middleware::from_fn;
use axum::routing::{delete, get, patch, post, put};
use axum::{extract::Request, middleware::Next, response::Response, Router};
use tower_http::cors::{AllowHeaders, AllowMethods, AllowOrigin, CorsLayer};
use tower_http::trace::TraceLayer;

use crate::auth;
use crate::federation;
use crate::rate_limit::{self, Config, RateLimiter};
use crate::routes;
use crate::state::AppState;
use crate::web_client::WebClientConfig;

async fn attach_request_id(req: Request, next: Next) -> Response {
    let id = uuid::Uuid::new_v4().to_string();
    tracing::trace!(request_id = %id, method = %req.method(), uri = %req.uri(), "request");
    let mut resp = next.run(req).await;
    if resp.status() == axum::http::StatusCode::INTERNAL_SERVER_ERROR {
        resp = scrub_internal_error(resp, &id).await;
    } else if resp.status().is_client_error() || resp.status().is_server_error() {
        resp = attach_refusal_code(resp).await;
    }
    if let Ok(v) = id.parse::<axum::http::HeaderValue>() {
        resp.headers_mut().insert("x-request-id", v);
    }
    resp
}

/// Handlers answer a failed query with the database's own error text, which
/// names tables, columns and constraints. That detail goes to the log under
/// the request id; the caller gets the id alone, which is enough to find it.
async fn scrub_internal_error(resp: Response, id: &str) -> Response {
    let (parts, body) = resp.into_parts();
    let detail = axum::body::to_bytes(body, 64 * 1024)
        .await
        .map(|b| String::from_utf8_lossy(&b).into_owned())
        .unwrap_or_default();
    tracing::error!(request_id = %id, %detail, "internal error");
    let mut resp = Response::from_parts(
        parts,
        axum::body::Body::from(format!("Internal server error (request {id})")),
    );
    resp.headers_mut().insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp.headers_mut()
        .remove(axum::http::header::CONTENT_LENGTH);
    resp
}

/// Names a refusal by its fixed code (`refusal_codes`), leaving the body as
/// it was. Only small text and JSON bodies are read; a longer one (the device
/// lists of a `devices_changed`) goes through untouched.
async fn attach_refusal_code(resp: Response) -> Response {
    let readable = resp
        .headers()
        .get(axum::http::header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_none_or(|ct| ct.starts_with("text/plain") || ct.starts_with("application/json"));
    if !readable {
        return resp;
    }
    const MAX: usize = 16 * 1024;
    let size = axum::body::HttpBody::size_hint(resp.body()).upper();
    if size.is_none_or(|n| n > MAX as u64) {
        return resp;
    }
    let (mut parts, body) = resp.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, MAX).await else {
        parts.headers.remove(axum::http::header::CONTENT_LENGTH);
        return Response::from_parts(parts, axum::body::Body::empty());
    };
    if let Some((code, args)) = crate::refusal_codes::classify(&String::from_utf8_lossy(&bytes)) {
        if let Ok(v) = code.parse::<axum::http::HeaderValue>() {
            parts.headers.insert(crate::refusal_codes::CODE_HEADER, v);
        }
        if !args.is_empty() {
            if let Ok(v) =
                crate::refusal_codes::args_header(&args).parse::<axum::http::HeaderValue>()
            {
                parts.headers.insert(crate::refusal_codes::ARGS_HEADER, v);
            }
        }
    }
    Response::from_parts(parts, axum::body::Body::from(bytes))
}

/// Build the CORS layer from the `cors_origins` setting string.
///
/// `"*"` → permissive any-origin.
/// Anything else is treated as a comma-separated list of exact origin strings
/// (e.g. `"https://app.example.com,https://other.io"`).
/// What a browser client may read off a response: the refusal code and its
/// values, so it can translate a refusal.
fn exposed() -> [axum::http::HeaderName; 2] {
    [
        axum::http::HeaderName::from_static(crate::refusal_codes::CODE_HEADER),
        axum::http::HeaderName::from_static(crate::refusal_codes::ARGS_HEADER),
    ]
}

pub fn build_cors_layer(cors_origins: &str) -> CorsLayer {
    let allow_methods = AllowMethods::list([
        axum::http::Method::GET,
        axum::http::Method::POST,
        axum::http::Method::PUT,
        axum::http::Method::PATCH,
        axum::http::Method::DELETE,
        axum::http::Method::OPTIONS,
    ]);
    let allow_headers = AllowHeaders::list([
        axum::http::header::AUTHORIZATION,
        axum::http::header::CONTENT_TYPE,
    ]);

    let cors = if cors_origins.trim() == "*" {
        CorsLayer::new()
            .allow_origin(AllowOrigin::any())
            .allow_methods(allow_methods)
            .allow_headers(allow_headers)
            .expose_headers(exposed())
            .max_age(std::time::Duration::from_secs(86400))
    } else {
        let mut origins: Vec<axum::http::HeaderValue> = Vec::new();
        for raw in cors_origins
            .split(',')
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
        {
            match raw.parse::<axum::http::HeaderValue>() {
                Ok(v) => origins.push(v),
                Err(_) => tracing::warn!(origin = raw, "CORS: invalid origin string ignored"),
            }
        }
        if origins.is_empty() {
            tracing::warn!(
                cors_origins,
                "CORS: no valid origins parsed — all browser cross-origin requests will be blocked"
            );
        }
        CorsLayer::new()
            .allow_origin(AllowOrigin::list(origins))
            .allow_methods(allow_methods)
            .allow_headers(allow_headers)
            .expose_headers(exposed())
            .max_age(std::time::Duration::from_secs(86400))
    };
    cors
}

pub fn create_router(state: Arc<AppState>) -> Router {
    create_router_with_cors(state, "*")
}

pub fn create_router_with_cors(state: Arc<AppState>, cors_origins: &str) -> Router {
    create_router_full(state, cors_origins, false, None)
}

/// Full constructor used by `main()` — exposes all knobs tests don't need.
pub fn create_router_full(
    state: Arc<AppState>,
    cors_origins: &str,
    trusted_proxy: bool,
    web_client: Option<Arc<WebClientConfig>>,
) -> Router {
    let auth_limiter = RateLimiter::new(Config::auth(), trusted_proxy);
    let write_limiter = RateLimiter::new(Config::WRITE, trusted_proxy);
    // Anyone may open a recovery request, and each one is a row and a notice
    // to the owner's devices: it costs what a sign-in costs.
    let recovery_open_limiter = RateLimiter::new(Config::auth(), trusted_proxy);
    // A running hub forwards every request opened there; its outbox retries
    // a 429, so a burst only delays it.
    let recovery_forward_limiter = RateLimiter::new(Config::INBOX, trusted_proxy);

    // `GET /join/{code}` answers a browser with the web client and a program
    // with JSON, so it needs the index bytes. Cloned out before the builder
    // chain consumes `web_client` for the SPA fallback at the end.
    let join_index_html = web_client.as_ref().map(|c| c.index_html.clone());

    // Rate-limited auth sub-router (strict, because anyone can hit these).
    // `/join/{code}` answers "is this a live invite" to anyone, and an admin
    // can choose a short code, so a guess costs what a sign-in costs (#471).
    let auth_routes = Router::new()
        .route("/auth/challenge", post(auth::handlers::challenge))
        // Anyone may start a passkey lookup, and each one is a row.
        .route(
            "/recovery/passkey/lookups",
            post(routes::recovery_passkey::post_lookup_start),
        )
        .route("/auth/verify", post(auth::handlers::verify))
        .route(
            "/join/{code}",
            get(
                move |state: axum::extract::State<Arc<AppState>>,
                      path: axum::extract::Path<String>,
                      query: axum::extract::Query<std::collections::HashMap<String, String>>,
                      headers: axum::http::HeaderMap| {
                    let index = join_index_html.clone();
                    async move {
                        routes::invites::get_join_page_or_info(state, path, query, headers, index)
                            .await
                    }
                },
            )
            .post(routes::invites::join_with_invite),
        )
        .layer(from_fn(move |req, next| {
            let l = auth_limiter.clone();
            async move { rate_limit::enforce(l, req, next).await }
        }));

    // Rate-limited write sub-router (channels, messages, DMs, etc.).
    let write_routes = Router::new()
        .route("/channels", post(routes::channels::create_channel))
        .route(
            "/channels/{channel_id}/messages",
            post(routes::messages::send_message)
                .layer(DefaultBodyLimit::max(routes::hub::MESSAGE_BODY_LIMIT)),
        )
        .route("/conversations", post(routes::dms::create_conversation))
        .route(
            "/conversations/{conversation_id}/messages",
            post(routes::dms::send_dm)
                .layer(DefaultBodyLimit::max(routes::hub::MESSAGE_BODY_LIMIT)),
        )
        .layer(from_fn(move |req, next| {
            let l = write_limiter.clone();
            async move { rate_limit::enforce(l, req, next).await }
        }));

    let inbox_limiter = RateLimiter::new(Config::INBOX, trusted_proxy);
    let inbox_routes = Router::new()
        .route(
            "/federation/alliance-invite",
            post(routes::alliances::receive_federation_alliance_invite),
        )
        .route(
            "/federation/badge-offer",
            post(federation::handlers::receive_badge_offer),
        )
        .layer(from_fn(move |req, next| {
            let l = inbox_limiter.clone();
            async move { rate_limit::enforce(l, req, next).await }
        }));

    let widget_limiter = RateLimiter::new(Config::WIDGET, trusted_proxy);
    let widget_routes = Router::new()
        .route("/widget/{id}", get(routes::widget::widget_public))
        .layer(from_fn(move |req, next| {
            let l = widget_limiter.clone();
            async move { rate_limit::enforce(l, req, next).await }
        }));

    let sticker_limiter = RateLimiter::new(Config::STICKER_FEDERATION, trusted_proxy);
    let sticker_federation_routes = Router::new()
        .route(
            "/federation/stickers/{sha256}",
            get(routes::stickers::federation_sticker),
        )
        .layer(from_fn(move |req, next| {
            let l = sticker_limiter.clone();
            async move { rate_limit::enforce(l, req, next).await }
        }));

    let api_router = Router::new()
        .route("/health", get(routes::health::get_health))
        .route("/info", get(routes::health::info))
        .route("/invite-clients", get(routes::invite_clients::list_public))
        .route("/metrics", get(routes::metrics::metrics))
        .route("/hub", axum::routing::patch(routes::hub::update_hub))
        .route("/hub/members", get(routes::hub::list_members))
        .route("/hub/settings", get(routes::hub::get_hub_settings))
        .route("/hub/landing-image", get(routes::hub::landing_image))
        .route("/hub/pending", get(routes::hub::list_pending))
        .route(
            "/hub/pending/{pubkey}/approve",
            post(routes::hub::approve_user),
        )
        .route(
            "/hub/icons",
            get(routes::hub_icons::list_icons).post(routes::hub_icons::create_icon),
        )
        .route(
            "/hub/icons/{icon_id}",
            axum::routing::patch(routes::hub_icons::rename_icon)
                .delete(routes::hub_icons::delete_icon),
        )
        .route(
            "/hub/themes",
            get(routes::hub_theme::list_themes)
                .post(routes::hub_theme::create_theme)
                .layer(DefaultBodyLimit::max(routes::hub_theme::BODY_LIMIT)),
        )
        .route(
            "/hub/themes/{id}",
            axum::routing::put(routes::hub_theme::replace_theme)
                .delete(routes::hub_theme::delete_theme)
                .layer(DefaultBodyLimit::max(routes::hub_theme::BODY_LIMIT)),
        )
        .route(
            "/hub/themes/{id}/use",
            axum::routing::put(routes::hub_theme::use_theme),
        )
        .route(
            "/hub/themes/{id}/package",
            get(routes::hub_theme::get_package),
        )
        .route("/hub/theme/{sha256}", get(routes::hub_theme::get_theme))
        .route(
            "/hub/languages",
            get(routes::hub_languages::list_languages)
                .put(routes::hub_languages::put_language)
                .layer(DefaultBodyLimit::max(routes::hub_languages::BODY_LIMIT)),
        )
        .route(
            "/hub/languages/{sha256}",
            get(routes::hub_languages::get_language).delete(routes::hub_languages::delete_language),
        )
        .route(
            "/hub/theme/{sha256}/preview",
            get(routes::hub_theme::get_theme_preview),
        )
        .route(
            "/admin/settings/lockdown",
            get(routes::lockdown::get_lockdown).put(routes::lockdown::put_lockdown),
        )
        .route(
            "/admin/widgets",
            get(routes::widget::list_widgets).post(routes::widget::create_widget),
        )
        .route(
            "/admin/widgets/preview",
            post(routes::widget::preview_widget),
        )
        .route(
            "/admin/widgets/{id}",
            axum::routing::put(routes::widget::update_widget).delete(routes::widget::delete_widget),
        )
        // ---- ME1: Federated ban list admin routes ----
        .route(
            "/admin/banlist/sources",
            get(routes::banlist::list_sources)
                .post(routes::banlist::add_source)
                .delete(routes::banlist::delete_source)
                .patch(routes::banlist::update_source),
        )
        .route("/admin/banlist/entries", get(routes::banlist::list_entries))
        // "Does this member have history elsewhere?" — the question the
        // soft-flag policy exists to answer, which nothing could ask before.
        .route(
            "/moderation/history/{pubkey}",
            get(routes::banlist::user_history),
        )
        // Soft-flag matches, raised by the hub rather than asked one member at
        // a time.
        .route(
            "/moderation/banlist-flags",
            get(routes::banlist::list_flags),
        )
        .route(
            "/moderation/banlist-flags/{id}/dismiss",
            post(routes::banlist::dismiss_flag),
        )
        .route(
            "/admin/banlist/overrides",
            get(routes::banlist::list_overrides).post(routes::banlist::add_override),
        )
        .route(
            "/admin/banlist/overrides/{pubkey}",
            delete(routes::banlist::delete_override),
        )
        .route(
            "/admin/settings/banlist",
            get(routes::banlist::get_banlist_settings)
                .patch(routes::banlist::patch_banlist_settings),
        )
        .route(
            "/admin/settings/listing",
            patch(routes::listing::patch_listing),
        )
        .route(
            "/admin/settings/tags",
            get(routes::tags::get_tags).patch(routes::tags::patch_tags),
        )
        .route(
            "/admin/directory-sign",
            post(routes::directory::sign_for_directory),
        )
        .route(
            "/profile/{pubkey}",
            get(routes::profile::get_profile).put(routes::profile::put_profile),
        )
        .merge(auth_routes)
        .merge(write_routes)
        .merge(sticker_federation_routes)
        .merge(widget_routes)
        .merge(inbox_routes)
        .route(
            "/me",
            get(routes::me::me)
                .patch(routes::me::update_me)
                .delete(routes::me::leave_hub),
        )
        .route("/channels", get(routes::channels::list_channels))
        .route(
            "/channels/{channel_id}",
            axum::routing::patch(routes::channels::update_channel)
                .delete(routes::channels::delete_channel),
        )
        .route(
            "/channels/reorder",
            post(routes::channels::reorder_channels),
        )
        // ---- Channel permission overwrites (Nested Channels §3.6) ----
        .route(
            "/channels/{channel_id}/permissions",
            get(routes::channel_permissions::get_channel_permissions),
        )
        .route(
            "/channels/{channel_id}/permissions/{role_id}",
            put(routes::channel_permissions::put_channel_permissions)
                .delete(routes::channel_permissions::delete_channel_permissions),
        )
        .route(
            "/channels/{channel_id}/my-permissions",
            get(routes::channel_permissions::get_my_channel_permissions),
        )
        .route(
            "/channels/{channel_id}/messages",
            get(routes::messages::get_messages),
        )
        .route(
            "/channels/{channel_id}/messages/{message_id}",
            axum::routing::patch(routes::messages::edit_message)
                .delete(routes::messages::delete_message),
        )
        .route(
            "/channels/{channel_id}/messages/{message_id}/reactions",
            post(routes::messages::add_reaction),
        )
        .route(
            "/channels/{channel_id}/messages/{message_id}/reactions/{emoji}",
            axum::routing::delete(routes::messages::remove_reaction),
        )
        // ---- Content reporting (Task #33) ----
        .route(
            "/messages/{id}/report",
            post(routes::reports::report_message),
        )
        .route("/admin/reports", get(routes::reports::list_reports))
        .route(
            "/admin/reports/{id}/review",
            post(routes::reports::review_report),
        )
        .route("/admin/audit-log", get(routes::apps::admin_audit_log))
        // ---- Apps: the hub-wide listing, then self-service registration ----
        .route("/apps", get(routes::apps::list_apps))
        .route("/admin/apps", get(routes::apps::admin_list_apps))
        .route(
            "/admin/apps/{pubkey}/needs/grant",
            post(routes::apps::grant_need),
        )
        .route(
            "/admin/apps/{pubkey}/needs/grant-all",
            post(routes::apps::grant_all_needs),
        )
        .route("/me/app", get(routes::apps::get_my_app))
        .route("/me/app/profile", put(routes::apps::put_my_app_profile))
        .route("/me/app/commands", put(routes::apps::put_my_app_commands))
        .route(
            "/me/app/subscriptions",
            put(routes::apps::put_my_app_subscriptions),
        )
        // ---- Event polling transport, for a client with no WebSocket ----
        .route("/me/events", get(routes::apps::poll_events))
        // ---- Voice over HTTP, same reason ----
        .route("/voice/leave", delete(routes::apps::voice::voice_leave))
        // ---- Incoming webhooks ----
        .route(
            "/admin/webhooks",
            get(routes::webhooks::list_webhooks).post(routes::webhooks::create_webhook),
        )
        .route(
            "/admin/webhooks/{id}",
            delete(routes::webhooks::delete_webhook).patch(routes::webhooks::regenerate_webhook),
        )
        .route(
            "/webhooks/{id}/{token}",
            post(routes::webhooks::post_webhook_message),
        )
        // ---- Outgoing webhooks (hub -> external URL push) ----
        .route(
            "/admin/outgoing-webhooks",
            get(crate::outgoing_webhooks::routes::list_webhooks)
                .post(crate::outgoing_webhooks::routes::create_webhook),
        )
        .route(
            "/admin/outgoing-webhooks/{id}",
            patch(crate::outgoing_webhooks::routes::update_webhook)
                .delete(crate::outgoing_webhooks::routes::delete_webhook),
        )
        .route(
            "/admin/outgoing-webhooks/{id}/subscriptions",
            get(crate::outgoing_webhooks::routes::list_subscriptions)
                .put(crate::outgoing_webhooks::routes::replace_subscriptions),
        )
        .route(
            "/admin/outgoing-webhooks/{id}/rotate-secret",
            post(crate::outgoing_webhooks::routes::rotate_secret),
        )
        .route(
            "/admin/outgoing-webhooks/{id}/enable",
            post(crate::outgoing_webhooks::routes::enable_webhook),
        )
        .route(
            "/admin/outgoing-webhooks/{id}/deliveries",
            get(crate::outgoing_webhooks::routes::list_deliveries),
        )
        .route("/users", get(routes::users::list_users))
        .route(
            "/users/{pubkey}/profile",
            get(routes::users::get_user_profile),
        )
        .route(
            "/voice/participants",
            get(routes::channels::voice_channel_participants),
        )
        .route("/ws", get(routes::ws::ws_handler))
        .route("/ws/ticket", post(routes::ws::create_ws_ticket))
        .route("/conversations", get(routes::dms::list_conversations))
        .route(
            "/conversations/{conversation_id}",
            get(routes::dms::get_conversation),
        )
        .route(
            "/conversations/{conversation_id}/messages",
            get(routes::dms::list_dm_messages),
        )
        .route("/federation/dm", post(routes::dms::receive_federated_dm))
        .route("/federation/friends", post(routes::friends::receive_friend_op))
        .route(
            "/federation/badge-revocations",
            get(routes::badges::federation_badge_revocations),
        )
        .route(
            "/federation/banlist",
            get(routes::moderation::get_federation_banlist),
        )
        .route("/federation/listing", get(routes::listing::get_listing))
        .route(
            "/friends",
            get(routes::friends::list_friends).post(routes::friends::send_friend_request),
        )
        .route(
            "/friends/pending",
            get(routes::friends::list_pending_requests),
        )
        .route(
            "/friends/{pubkey}/accept",
            post(routes::friends::accept_friend_request),
        )
        .route(
            "/friends/{pubkey}",
            axum::routing::delete(routes::friends::remove_friend),
        )
        .route(
            "/roles",
            get(routes::roles::list_roles).post(routes::roles::create_role),
        )
        .route(
            "/permissions",
            get(routes::permission_catalogue::get_catalogue),
        )
        .route(
            "/users/{pubkey}/permissions/why",
            get(routes::permission_catalogue::why),
        )
        .route(
            "/roles/order",
            axum::routing::put(routes::roles::reorder_roles),
        )
        .route(
            "/roles/{role_id}",
            axum::routing::patch(routes::roles::update_role).delete(routes::roles::delete_role),
        )
        .route(
            "/role-categories",
            get(routes::role_categories::list_role_categories)
                .post(routes::role_categories::create_role_category),
        )
        .route(
            "/role-categories/{category_id}",
            axum::routing::patch(routes::role_categories::update_role_category)
                .delete(routes::role_categories::delete_role_category),
        )
        .route(
            "/roles/{role_id}/members",
            get(routes::roles::list_role_members),
        )
        .route("/users/{pubkey}/roles", get(routes::roles::get_user_roles))
        .route(
            "/users/{pubkey}/roles/{role_id}",
            put(routes::roles::assign_role).delete(routes::roles::remove_role),
        )
        .route(
            "/admin/invite-clients",
            get(routes::invite_clients::list_admin).post(routes::invite_clients::create),
        )
        .route(
            "/admin/invite-clients/order",
            axum::routing::put(routes::invite_clients::reorder),
        )
        .route(
            "/admin/invite-clients/{id}",
            axum::routing::patch(routes::invite_clients::update)
                .delete(routes::invite_clients::remove),
        )
        .route(
            "/invites",
            get(routes::invites::list_invites).post(routes::invites::create_invite),
        )
        .route(
            "/invites/{code}",
            axum::routing::delete(routes::invites::revoke_invite),
        )
        // ---- Unread counts (Feature 2) ----
        // Must be registered before /channels/{channel_id} to avoid "unread" being matched as a path param.
        .route("/channels/unread", get(routes::channels::get_unread_counts))
        .route(
            "/notifications",
            get(routes::notifications::list_notifications),
        )
        // ---- Web Push (push.rs) ----
        .route("/push/vapid-key", get(routes::push::get_vapid_key))
        .route(
            "/push/subscriptions",
            axum::routing::put(routes::push::put_subscription)
                .delete(routes::push::delete_subscription),
        )
        .route(
            "/channels/{channel_id}/visibility",
            put(routes::channel_visibility::set_visibility)
                .delete(routes::channel_visibility::reset_visibility),
        )
        .route(
            "/channels/{channel_id}/read",
            post(routes::channels::mark_channel_read),
        )
        .route(
            "/moderation/bans",
            get(routes::moderation::list_bans).post(routes::moderation::ban_user),
        )
        .route(
            "/moderation/bans/{pubkey}",
            axum::routing::delete(routes::moderation::unban_user),
        )
        .route(
            "/moderation/mutes",
            get(routes::moderation::list_mutes).post(routes::moderation::mute_user),
        )
        .route(
            "/moderation/mutes/{pubkey}",
            axum::routing::delete(routes::moderation::unmute_user),
        )
        .route(
            "/moderation/timeout",
            post(routes::moderation::timeout_user),
        )
        .route("/moderation/kick", post(routes::moderation::kick_user))
        .route(
            "/moderation/voice-mutes",
            get(routes::moderation::list_voice_mutes).post(routes::moderation::voice_mute),
        )
        .route(
            "/moderation/voice-mutes/{pubkey}",
            axum::routing::delete(routes::moderation::voice_unmute),
        )
        .route(
            "/channels/{channel_id}/talk-power",
            get(routes::moderation::get_talk_power).post(routes::moderation::set_talk_power),
        )
        // ---- Channel-scoped moderation ----
        .route(
            "/channels/{channel_id}/bans",
            get(routes::moderation::list_channel_bans).post(routes::moderation::channel_ban),
        )
        .route(
            "/channels/{channel_id}/bans/{pubkey}",
            axum::routing::delete(routes::moderation::channel_unban),
        )
        .route(
            "/channels/{channel_id}/voice-mutes",
            get(routes::moderation::list_channel_voice_mutes)
                .post(routes::moderation::channel_voice_mute),
        )
        .route(
            "/channels/{channel_id}/voice-mutes/{pubkey}",
            axum::routing::delete(routes::moderation::channel_voice_unmute),
        )
        .route(
            "/channels/{channel_id}/raise-hand",
            post(routes::moderation::raise_hand),
        )
        .route(
            "/channels/{channel_id}/raise-hand/{pubkey}",
            axum::routing::delete(routes::moderation::lower_hand),
        )
        .route(
            "/channels/{channel_id}/raise-hands",
            get(routes::moderation::list_raise_hands),
        )
        .route(
            "/channels/{channel_id}/talk-grants/{pubkey}",
            post(routes::moderation::grant_talk),
        )
        .route(
            "/channels/{channel_id}/voice-pins",
            get(routes::moderation::list_voice_pins),
        )
        .route(
            "/channels/{channel_id}/voice-pins/{pubkey}",
            post(routes::moderation::pin_voice).delete(routes::moderation::unpin_voice),
        )
        .route(
            "/channels/{channel_id}/voice-kick/{pubkey}",
            post(routes::moderation::voice_kick),
        )
        .route(
            "/alliances",
            get(routes::alliances::list_alliances).post(routes::alliances::create_alliance),
        )
        .route(
            "/alliances/join",
            post(routes::alliances::join_alliance_local),
        )
        .route(
            "/alliances/pending-invites",
            get(routes::alliances::list_pending_invites),
        )
        .route(
            "/alliances/pending-invites/{invite_id}/accept",
            post(routes::alliances::accept_pending_invite),
        )
        .route(
            "/alliances/pending-invites/{invite_id}",
            axum::routing::delete(routes::alliances::decline_pending_invite),
        )
        .route(
            "/alliances/{alliance_id}",
            get(routes::alliances::get_alliance),
        )
        .route(
            "/alliances/{alliance_id}/invite",
            post(routes::alliances::create_invite),
        )
        .route(
            "/alliances/{alliance_id}/push-invite",
            post(routes::alliances::push_invite_handler),
        )
        .route(
            "/alliances/{alliance_id}/join",
            post(routes::alliances::join_alliance),
        )
        .route(
            "/alliances/{alliance_id}/leave",
            axum::routing::delete(routes::alliances::leave_alliance),
        )
        .route(
            "/alliances/{alliance_id}/managers",
            get(routes::alliances::list_alliance_managers),
        )
        .route(
            "/alliances/{alliance_id}/managers/{role_id}",
            axum::routing::put(routes::alliances::grant_alliance_manager)
                .delete(routes::alliances::revoke_alliance_manager),
        )
        .route(
            "/alliances/{alliance_id}/channels",
            get(routes::alliances::list_shared_channels).post(routes::alliances::share_channel),
        )
        .route(
            "/alliances/{alliance_id}/people",
            get(routes::alliances::get_alliance_people),
        )
        .route(
            "/alliances/{alliance_id}/people-visibility",
            axum::routing::put(routes::alliances::set_people_visibility),
        )
        .route(
            "/alliances/{alliance_id}/voice-grant",
            post(routes::alliances::mint_voice_grant),
        )
        .route(
            "/alliances/{alliance_id}/roles",
            get(routes::alliances::list_alliance_roles)
                .post(routes::alliances::create_alliance_role),
        )
        .route(
            "/alliances/{alliance_id}/roles/{role_id}",
            axum::routing::put(routes::alliances::update_alliance_role)
                .delete(routes::alliances::delete_alliance_role),
        )
        .route(
            "/alliances/{alliance_id}/roles/{role_id}/holders",
            get(routes::alliances::list_role_holders),
        )
        .route(
            "/alliances/{alliance_id}/roles/{role_id}/holders/{pubkey}",
            axum::routing::put(routes::alliances::add_role_holder)
                .delete(routes::alliances::remove_role_holder),
        )
        .route(
            "/federation/alliance-roles",
            get(routes::alliances::serve_alliance_roles)
                .post(routes::alliances::receive_alliance_roles),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}",
            axum::routing::delete(routes::alliances::unshare_channel),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/messages",
            get(routes::alliances::get_alliance_channel_messages)
                .post(routes::alliances::post_alliance_channel_message),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/stickers",
            post(routes::alliances::ensure_alliance_sticker),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/attachments",
            post(routes::alliances::upload_alliance_attachment)
                .layer(DefaultBodyLimit::max(routes::uploads::UPLOAD_BODY_LIMIT)),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/messages/{message_id}",
            axum::routing::delete(routes::alliances::delete_alliance_message),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts",
            get(routes::alliances::get_alliance_forum_posts)
                .post(routes::alliances::post_alliance_forum_post),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}",
            get(routes::alliances::get_alliance_forum_post)
                .delete(routes::alliances::delete_alliance_forum_post),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/replies",
            post(routes::alliances::post_alliance_forum_reply),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/replies/{reply_id}",
            delete(routes::alliances::delete_alliance_forum_reply),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/reactions",
            post(routes::alliances::react_alliance_forum),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/reactions/{emoji}",
            delete(routes::alliances::unreact_alliance_forum),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions",
            post(routes::alliances::react_alliance_forum_reply),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions/{emoji}",
            delete(routes::alliances::unreact_alliance_forum_reply),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/polls",
            get(routes::alliances::list_alliance_polls).post(routes::alliances::create_alliance_poll),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/polls/{poll_id}/vote",
            post(routes::alliances::vote_alliance_poll),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/events",
            get(routes::alliances::list_alliance_events).post(routes::alliances::create_alliance_event),
        )
        .route(
            "/alliances/{alliance_id}/channels/{channel_id}/events/{event_id}/rsvp",
            post(routes::alliances::rsvp_alliance_event),
        )
        .route(
            "/federation/events/channels/{channel_id}",
            post(routes::alliances::federated_create_event),
        )
        .route(
            "/federation/events/{event_id}/rsvp",
            post(routes::alliances::federated_rsvp_event),
        )
        .route(
            "/federation/polls/channels/{channel_id}",
            post(routes::alliances::federated_create_poll),
        )
        .route(
            "/federation/polls/{poll_id}/vote",
            post(routes::alliances::federated_vote_poll),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts",
            post(routes::posts::federated_create_post),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}",
            delete(routes::posts::federated_delete_post),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/replies",
            post(routes::posts::federated_create_reply),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/replies/{reply_id}",
            delete(routes::posts::federated_delete_reply),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/reactions",
            post(routes::posts::federated_add_post_reaction),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/reactions/{emoji}",
            delete(routes::posts::federated_remove_post_reaction),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions",
            post(routes::posts::federated_add_reply_reaction),
        )
        .route(
            "/federation/forum/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions/{emoji}",
            delete(routes::posts::federated_remove_reply_reaction),
        )
        .route(
            "/federation/alliance-member",
            post(routes::alliances::receive_alliance_member)
                .delete(routes::alliances::receive_alliance_member_left),
        )
        .route(
            "/identity/{pubkey}/control",
            get(routes::identity::get_control).post(routes::identity::post_control),
        )
        .route(
            "/identity/recovery-lookup",
            get(routes::recovery_policy::lookup),
        )
        .route(
            "/identity/{pubkey}/recovery-policy",
            get(routes::recovery_policy::get_policy).put(routes::recovery_policy::put_policy),
        )
        .route(
            "/identity/{pubkey}/recovery/earlier",
            get(routes::recovery_requests::list_earlier),
        )
        .route(
            "/identity/{pubkey}/recovery/requests",
            get(routes::recovery_requests::list_requests).merge(
                post(routes::recovery_requests::post_open).layer(from_fn(move |req, next| {
                    let l = recovery_open_limiter.clone();
                    async move { rate_limit::enforce(l, req, next).await }
                })),
            ),
        )
        .route(
            "/identity/{pubkey}/recovery/requests/{request_id}",
            get(routes::recovery_requests::get_request),
        )
        .route(
            "/identity/{pubkey}/recovery/requests/{request_id}/proofs",
            post(routes::recovery_requests::post_proof),
        )
        .route(
            "/identity/{pubkey}/recovery/cancel",
            post(routes::recovery_requests::post_cancel),
        )
        .route(
            "/federation/recovery/{pubkey}/request",
            // Anyone can post here too, naming another home hub as the running
            // hub: the same cost per IP as opening one directly.
            post(routes::recovery_requests::post_federated_request).layer(from_fn(
                move |req, next| {
                    let l = recovery_forward_limiter.clone();
                    async move { rate_limit::enforce(l, req, next).await }
                },
            )),
        )
        .route(
            "/federation/recovery/{pubkey}/request/{request_id}/proof",
            post(routes::recovery_requests::post_federated_proof),
        )
        .route(
            "/federation/recovery/{pubkey}/cancel",
            post(routes::recovery_requests::post_federated_cancel),
        )
        .route(
            "/identity/{pubkey}/recovery/guardians",
            get(routes::recovery_guardians::get_guardians),
        )
        .route(
            "/identity/{pubkey}/recovery/friends",
            get(routes::recovery_guardians::get_friends)
                .put(routes::recovery_guardians::put_friends),
        )
        .route(
            "/identity/{pubkey}/recovery/totp",
            post(routes::recovery_totp::post_enrol),
        )
        .route(
            "/identity/{pubkey}/recovery/totp/{factor_id}/confirm",
            post(routes::recovery_totp::post_confirm),
        )
        .route(
            "/identity/{pubkey}/recovery/totp/{factor_id}/replicate",
            post(routes::recovery_totp::post_replicate),
        )
        .route(
            "/identity/{pubkey}/recovery/requests/{request_id}/totp",
            post(routes::recovery_totp::post_code),
        )
        .route(
            "/federation/recovery-totp/{pubkey}",
            post(routes::recovery_totp::post_federated_copy),
        )
        .route(
            "/identity/{pubkey}/recovery/passkeys",
            get(routes::recovery_passkey::list_passkeys),
        )
        .route(
            "/identity/{pubkey}/recovery/passkeys/registrations",
            post(routes::recovery_passkey::post_start),
        )
        .route(
            "/identity/{pubkey}/recovery/requests/{request_id}/passkey-options",
            get(routes::recovery_passkey::get_prove_options),
        )
        .route("/recovery/passkey", get(routes::recovery_passkey::get_page))
        .route(
            "/recovery/passkey.js",
            get(routes::recovery_passkey::get_script),
        )
        .route(
            "/recovery/passkey/lookups/{token}",
            get(routes::recovery_passkey::get_lookup)
                .post(routes::recovery_passkey::post_lookup),
        )
        .route(
            "/recovery/passkey/registrations/{token}",
            get(routes::recovery_passkey::get_registration)
                .post(routes::recovery_passkey::post_registration),
        )
        .route(
            "/admin/identity-recovery",
            get(routes::recovery_guardians::admin_queue),
        )
        .route(
            "/admin/identity-recovery/{request_hash}/decision",
            post(routes::recovery_guardians::admin_decide),
        )
        .route(
            "/federation/recovery-approval-request",
            post(routes::recovery_guardians::post_approval_request),
        )
        .route(
            "/identity/{pubkey}/controller-candidates",
            get(routes::identity::list_candidates).post(routes::identity::post_candidate),
        )
        .route(
            "/federation/identity-control/{pubkey}",
            post(routes::identity::post_federated_control),
        )
        .route(
            "/identity/{pubkey}/designation",
            get(routes::identity::get_designation).post(routes::identity::put_designation),
        )
        .route(
            "/identity/{pubkey}/devices",
            get(routes::identity::list_devices).post(routes::identity::post_device),
        )
        .route(
            "/identity/{pubkey}/revocations",
            get(routes::identity::list_revocations).post(routes::identity::post_revocation),
        )
        .route(
            "/identity/{pubkey}/prefs",
            get(routes::identity::get_prefs).put(routes::identity::put_prefs),
        )
                .route(
            "/identity/{pubkey}/device-keys",
            get(routes::device_keys::get_device_keys).put(routes::device_keys::put_device_key),
        )
        .route(
            "/identity/{pubkey}/device-keys/{device_id}/retire",
            post(routes::device_keys::post_retire),
        )
        .route(
            "/identity/{pubkey}/device-keys/{device_id}/idle-policy",
            put(routes::device_keys::put_idle_policy),
        )
        .route(
            "/identity/{pubkey}/device-keys/{device_id}/seen",
            post(routes::device_keys::post_seen),
        )
        .route(
            "/federation/device-seen/{master}",
            get(routes::device_keys::get_device_seen),
        )
        .route(
            "/identity/pairing/history/{token}",
            post(routes::pairing::post_history)
                .get(routes::pairing::get_history)
                .layer(DefaultBodyLimit::max(routes::pairing::HISTORY_BODY_LIMIT)),
        )
        .route("/identity/pairing/offer", post(routes::pairing::post_offer))
        .route("/identity/pairing/claim", post(routes::pairing::post_claim))
        .route(
            "/identity/pairing/refuse",
            post(routes::pairing::post_refuse),
        )
        .route(
            "/identity/pairing/complete",
            post(routes::pairing::post_complete),
        )
        .route(
            "/identity/pairing/status/{token}",
            get(routes::pairing::get_status),
        )
        // ---- Certification routes (Task #20 / #21) ----
        .route("/admin/certs", get(routes::certs::admin_list))
        .route(
            "/admin/certs/{pubkey}",
            post(routes::certs::admin_issue).delete(routes::certs::admin_revoke),
        )
        .route(
            "/admin/certs/{pubkey}/badge",
            post(routes::certs::admin_grant_badge),
        )
        .route(
            "/admin/settings/certs",
            get(routes::certs::get_cert_settings).patch(routes::certs::patch_cert_settings),
        )
        .route(
            "/identity/{pubkey}/certs",
            get(routes::certs::list_user_certs),
        )
        .route("/certs/types", get(routes::certs::list_cert_types))
        // ---- Hub crest (hub-crest.md) ----
        .route("/crest", get(routes::crest::get_crest))
        .route("/crest/image/{level}", get(routes::crest::get_image))
        .route("/crest/{pubkey}", get(routes::crest::get_held))
        .route("/crests/image/{hash}", get(routes::crest::get_cached_image))
        .route("/admin/crest", axum::routing::put(routes::crest::put_crest))
        .route(
            "/admin/crest/policy",
            get(routes::crest::get_policy).put(routes::crest::put_policy),
        )
        // ---- Badge catalogue (achievement-badges.md) ----
        .route("/badges/defs", get(routes::badge_defs::list_defs))
        .route("/admin/badge-defs", post(routes::badge_defs::create_def))
        .route(
            "/admin/badge-defs/preview",
            post(routes::badge_defs::preview_def),
        )
        .route(
            "/admin/badge-defs/{id}",
            axum::routing::patch(routes::badge_defs::patch_def)
                .delete(routes::badge_defs::delete_def),
        )
        .route(
            "/admin/badge-defs/{id}/awards",
            get(routes::badge_defs::list_awards),
        )
        .route(
            "/admin/badge-defs/{id}/grant",
            post(routes::badge_defs::grant_manual),
        )
        .route(
            "/admin/badge-defs/{id}/awards/{pubkey}",
            axum::routing::delete(routes::badge_defs::revoke_manual),
        )
        .route("/badges/programs", post(routes::badge_defs::program_create))
        .route(
            "/badges/programs/{id}",
            axum::routing::delete(routes::badge_defs::program_delete),
        )
        .route(
            "/badges/programs/{id}/grant",
            post(routes::badge_defs::program_grant),
        )
        .route(
            "/badges/programs/{id}/awards/{pubkey}",
            axum::routing::delete(routes::badge_defs::program_revoke),
        )
        .route("/admin/cert-types", post(routes::certs::create_cert_type))
        .route(
            "/admin/cert-types/{id}",
            axum::routing::delete(routes::certs::delete_cert_type),
        )
        // ---- Badge admin routes ----
        .route("/badges/pending", get(routes::badges::list_pending))
        .route(
            "/badges/pending/{id}/accept",
            post(routes::badges::accept_pending),
        )
        .route(
            "/badges/pending/{id}/decline",
            post(routes::badges::decline_pending),
        )
        .route("/badges", get(routes::badges::list_badges))
        .route("/badges/{id}", delete(routes::badges::delete_badge))
        .route(
            "/admin/badges/issued",
            get(routes::badges::list_issued).post(routes::badges::issue_badge),
        )
        .route(
            "/admin/badges/issued/{id}",
            delete(routes::badges::revoke_issued_badge),
        )
        // ---- Lobby ----
        .route("/lobby/status", get(routes::lobby::get_status))
        .route("/lobby/submit-pow", post(routes::lobby::submit_pow))
        .route("/lobby/welcome", get(routes::lobby::get_welcome))
        .route(
            "/admin/settings/lobby",
            patch(routes::lobby::update_lobby_settings),
        )
        // ---- Bot Challenge ----
        .route("/challenge/new", get(routes::challenge::new_challenge))
        .route(
            "/challenge/verify",
            post(routes::challenge::verify_challenge),
        )
        .route(
            "/admin/settings/challenge",
            patch(routes::challenge::update_challenge_settings),
        )
        // ---- Survey ----
        .route("/survey/current", get(routes::survey::get_current))
        .route(
            "/application",
            get(routes::application::get_application).post(routes::application::submit),
        )
        .route("/application/status", get(routes::application::get_status))
        .route(
            "/admin/application",
            get(routes::application::admin_get).put(routes::application::admin_put),
        )
        .route(
            "/admin/application/responses/{pubkey}",
            get(routes::application::admin_get_response),
        )
        .route(
            "/hub/pending/{pubkey}/reject",
            post(routes::application::reject),
        )
        .route("/survey/submit", post(routes::survey::submit_survey))
        .route(
            "/admin/survey",
            get(routes::survey::admin_get_survey).put(routes::survey::admin_put_survey),
        )
        .route(
            "/admin/survey/responses",
            get(routes::survey::admin_list_responses),
        )
        .route(
            "/admin/survey/responses/{pubkey}",
            get(routes::survey::admin_get_response_for_pubkey),
        )
        // ---- Forum ----
        // Search must be registered before /:post_id so axum doesn't match "search"
        // as a path parameter.
        .route(
            "/channels/{channel_id}/posts/search",
            get(routes::posts::search_posts),
        )
        .route(
            "/channels/{channel_id}/posts",
            get(routes::posts::list_posts).post(routes::posts::create_post),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}",
            get(routes::posts::get_post)
                .patch(routes::posts::edit_post)
                .delete(routes::posts::delete_post),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/replies",
            post(routes::posts::create_reply),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}",
            patch(routes::posts::edit_reply).delete(routes::posts::delete_reply),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/pin",
            post(routes::posts::pin_post).delete(routes::posts::unpin_post),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/lock",
            post(routes::posts::lock_post).delete(routes::posts::unlock_post),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/read",
            post(routes::posts::mark_post_read),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/reactions",
            post(routes::posts::add_post_reaction),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/reactions/{emoji}",
            delete(routes::posts::remove_post_reaction),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions",
            post(routes::posts::add_reply_reaction),
        )
        .route(
            "/channels/{channel_id}/posts/{post_id}/replies/{reply_id}/reactions/{emoji}",
            delete(routes::posts::remove_reply_reaction),
        )
        // ---- Forum tags (forum.md §10.2) ----
        .route(
            "/channels/{channel_id}/tags",
            get(routes::posts::list_tags).post(routes::posts::create_tag),
        )
        .route(
            "/tags/{tag_id}",
            patch(routes::posts::edit_tag).delete(routes::posts::delete_tag),
        )
        // ---- DM block set (Task #25) ----
        .route(
            "/identity/dm-blocks",
            put(routes::identity::put_dm_blocks).get(routes::identity::get_dm_blocks),
        )
        // ---- Global message search (Task #28) ----
        .route("/search", get(routes::search::search_messages))
        // ---- Admin search reindex ----
        .route(
            "/admin/search/reindex",
            post(routes::admin_search::admin_reindex),
        )
        // ---- Custom emojis (Task #29) ----
        .route("/emojis", get(routes::emojis::list_emojis))
        .route("/emojis/{id}/image", get(routes::emojis::get_emoji_image))
        .route("/admin/emojis", post(routes::emojis::create_emoji))
        .route(
            "/admin/emojis/{id}",
            axum::routing::patch(routes::emojis::rename_emoji).delete(routes::emojis::delete_emoji),
        )
        // ---- Events / calendar (Task #30) ----
        .route(
            "/events",
            post(routes::events::create_event).get(routes::events::list_events),
        )
        .route(
            "/events/{event_id}",
            get(routes::events::get_event)
                .put(routes::events::update_event)
                .delete(routes::events::delete_event),
        )
        .route("/events/{event_id}/rsvp", post(routes::events::rsvp_event))
        .route("/events/{event_id}/rsvps", get(routes::events::list_rsvps))
        .route(
            "/events/{event_id}/slots",
            post(routes::events::create_slot),
        )
        .route(
            "/events/{event_id}/slots/{slot_id}",
            patch(routes::events::update_slot).delete(routes::events::delete_slot),
        )
        .route(
            "/events/{event_id}/assignments",
            get(routes::events::list_event_assignments),
        )
        .route(
            "/events/{event_id}/squad-rooms",
            post(routes::events::create_squad_rooms),
        )
        // ---- File uploads ----
        .route(
            "/channels/{channel_id}/upload",
            post(routes::uploads::upload_file)
                .layer(DefaultBodyLimit::max(routes::uploads::UPLOAD_BODY_LIMIT)),
        )
        .route(
            "/uploads/{id}",
            get(routes::uploads::serve_upload).delete(routes::uploads::delete_upload),
        )
        .route(
            "/alliances/{alliance_id}/uploads/{id}",
            get(routes::alliances::get_alliance_upload),
        )
        .route(
            "/alliances/{alliance_id}/stickers/{sha256}",
            get(routes::alliances::get_alliance_sticker),
        )
        // ---- Soundboard (soundboard.md §1) ----
        .route(
            "/soundboard",
            get(routes::soundboard::list_clips)
                .post(routes::soundboard::upload_clip)
                .layer(DefaultBodyLimit::max(routes::soundboard::BODY_LIMIT)),
        )
        .route(
            "/soundboard/settings",
            get(routes::soundboard::get_settings).patch(routes::soundboard::update_settings),
        )
        .route(
            "/soundboard/{id}",
            axum::routing::patch(routes::soundboard::update_clip)
                .delete(routes::soundboard::delete_clip),
        )
        .route(
            "/soundboard/{id}/audio",
            get(routes::soundboard::get_clip_audio),
        )
        .route(
            "/soundboard/{id}/played",
            post(routes::soundboard::mark_played),
        )
        // ---- Stickers (stickers.md) ----
        .route(
            "/stickers/packs",
            get(routes::stickers::list_packs).post(routes::stickers::create_pack),
        )
        .route(
            "/stickers/packs/{pack_id}",
            axum::routing::patch(routes::stickers::rename_pack)
                .delete(routes::stickers::delete_pack),
        )
        .route(
            "/stickers/packs/{pack_id}/stickers",
            post(routes::stickers::add_pack_sticker)
                .layer(DefaultBodyLimit::max(routes::stickers::BODY_LIMIT)),
        )
        .route(
            "/stickers/packs/{pack_id}/stickers/{sticker_id}",
            axum::routing::patch(routes::stickers::rename_pack_sticker)
                .delete(routes::stickers::remove_pack_sticker),
        )
        .route("/stickers/limits", get(routes::stickers::limits))
        .route("/stickers/hold", post(routes::stickers::hold_sticker))
        .route("/stickers/{sha256}", get(routes::stickers::serve_sticker))
        .route(
            "/channels/{channel_id}/stickers",
            post(routes::stickers::ensure_sticker),
        )
        .route(
            "/admin/stickers",
            get(routes::stickers_admin::list_stickers),
        )
        .route("/admin/stickers/usage", get(routes::stickers_admin::usage))
        .route(
            "/admin/stickers/blocklist",
            get(routes::stickers_admin::list_blocklist),
        )
        .route(
            "/admin/stickers/blocklist/{sha256}",
            delete(routes::stickers_admin::unblock),
        )
        .route(
            "/admin/stickers/{id}",
            delete(routes::stickers_admin::delete_sticker),
        )
        // ---- Message pinning ----
        .route(
            "/channels/{channel_id}/pins/{message_id}",
            post(routes::pins::pin_message).delete(routes::pins::unpin_message),
        )
        .route("/channels/{channel_id}/pins", get(routes::pins::list_pins))
        // ---- Native polls (Task #31) ----
        .route(
            "/channels/{channel_id}/polls",
            get(routes::polls::list_polls).post(routes::polls::create_poll),
        )
        .route(
            "/polls/{poll_id}",
            get(routes::polls::get_poll).delete(routes::polls::delete_poll),
        )
        .route("/polls/{poll_id}/vote", post(routes::polls::vote_poll))
        // ---- Link preview ----
        .route("/preview", get(routes::preview::get_preview))
        .route(
            "/preview/image/{id}",
            get(routes::preview::get_preview_image),
        )
        .layer(build_cors_layer(cors_origins))
        .layer(TraceLayer::new_for_http())
        .layer(from_fn(attach_request_id))
        .layer(from_fn(move |req, next| {
            crate::rate_limit::tag_client_ip(trusted_proxy, req, next)
        }))
        .with_state(state);

    // Attach the SPA fallback when a web client directory is configured.
    // All named API routes above take priority; only truly unmatched paths
    // reach the fallback.  The fallback itself is NOT a `.route()` call so
    // it does not appear in the OpenAPI coverage check.
    // The nosniff and default-CSP layers go on last so it also covers the fallback service.
    let app = if let Some(cfg) = web_client {
        let fallback = crate::web_client::build_fallback(cfg);
        api_router.fallback_service(fallback)
    } else {
        api_router
    };
    app.layer(from_fn(add_default_csp))
        .layer(from_fn(add_nosniff))
}

/// Anything that did not set its own policy is API output or user bytes, and
/// neither is ever a document that should run script or load anything.
async fn add_default_csp(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut()
        .entry(axum::http::header::CONTENT_SECURITY_POLICY)
        .or_insert(axum::http::HeaderValue::from_static(
            "default-src 'none'; sandbox",
        ));
    resp
}

/// Stops browsers from second-guessing a response's declared content type.
async fn add_nosniff(req: Request, next: Next) -> Response {
    let mut resp = next.run(req).await;
    resp.headers_mut().insert(
        axum::http::header::X_CONTENT_TYPE_OPTIONS,
        axum::http::HeaderValue::from_static("nosniff"),
    );
    resp
}
