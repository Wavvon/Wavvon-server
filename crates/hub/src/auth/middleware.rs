use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use base64::Engine;
use serde::Deserialize;

use crate::state::AppState;

pub struct AuthUser {
    pub public_key: String,
    /// The master pubkey bound to this canonical identity, when known —
    /// mirrors `users.identity_id` for `public_key`. `None` for a legacy
    /// single-key user that has never paired a second device. Used by
    /// cert-chained DM attribution (docs/docs/decisions.md "Paired-device
    /// DMs attribute to canonical via cert-chained envelopes") to bind a
    /// `signer_cert.identity_id` to the authenticated session without a
    /// re-query.
    pub identity_id: Option<String>,
    /// Session scope:
    /// - `"member"` — full access, subject to normal role/permission checks.
    ///   Default for token paths that predate scoping (farm
    ///   tokens, device logins).
    /// - `"lobby"` (lobby-survey.md Feature 1) — confined to
    ///   `LOBBY_ALLOWED_PATHS` below, regardless of any roles held.
    /// - `"mini_app"` (mini-apps.md "Scoped session token") — minted by
    ///   `app_join`; confined to `MINI_APP_ALLOWED_PATHS` (empty — REST
    ///   is fully off-limits, `/ws` is the only surface this scope reaches).
    /// - `"alliance_voice"` (alliances.md "Voice in alliance channels") —
    ///   minted at `/auth/verify` against an allied hub's signed grant, for a
    ///   visitor with **no `users` row at all**. Confined to
    ///   `ALLIANCE_VOICE_ALLOWED_PATHS`.
    pub scope: String,
    /// Which session made the request (`state::session_tag`).
    pub session: String,
}

/// Extractor for federation endpoints that must only be called by a registered
/// peer hub.
///
/// Resolves the bearer token exactly like `AuthUser`, then performs an extra
/// check: the authenticated public key must exist in the `peers` table.
/// A request from a normal user session is rejected with 403 Forbidden.
///
/// **Defense-in-depth only.** The `peers` table can be populated via the
/// self-asserted `is_hub=true` path in `/auth/verify`, which means a
/// determined attacker can pass this check with an arbitrary keypair.
/// The actual anti-spoofing boundary for plaintext DMs is the Ed25519
/// signature check in `receive_federated_dm`: the `sender` field must be
/// backed by a valid signature that only the true sender can produce.
pub struct PeerHub {
    pub public_key: String,
}

impl FromRequestParts<Arc<AppState>> for PeerHub {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        // Reuse all the existing token-validation logic.
        let auth_user = AuthUser::from_request_parts(parts, state).await?;

        // The authenticated pubkey must be in the `peers` table.
        // Uses EXISTS so PostgreSQL always returns boolean — avoids int4/int8
        // type mismatch that SELECT 1 decoded as i64 would produce.
        let is_peer: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM peers WHERE public_key = $1)")
                .bind(&auth_user.public_key)
                .fetch_one(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if !is_peer {
            return Err((
                StatusCode::FORBIDDEN,
                "Caller is not a registered peer hub".to_string(),
            ));
        }

        Ok(PeerHub {
            public_key: auth_user.public_key,
        })
    }
}

/// Paths that pending (not-yet-approved) users are allowed to hit.
/// They can see their own status at /me, and fill or follow the hub's join
/// application (join-forms.md), and nothing else.
const PENDING_ALLOWED_PATHS: &[&str] = &["/me", "/application", "/application/status"];

/// Paths a `scope: "lobby"` session may reach (lobby-survey.md Feature
/// 1). Everything else 403s — "anything not explicitly allowed for lobby
/// scope is denied" is the documented default-deny posture, enforced here
/// once for every route rather than per-handler. A lobby user can check
/// their own identity, poll/advance their lobby status, read the welcome
/// blurb, and take the onboarding survey (Feature 3, which explicitly runs
/// "in the lobby if Feature 1 is active"). No messaging, channels, or voice.
const LOBBY_ALLOWED_PATHS: &[&str] = &[
    "/me",
    "/lobby/status",
    "/lobby/submit-pow",
    "/lobby/welcome",
    "/survey/current",
    "/survey/submit",
];

/// REST paths a `scope: "mini_app"` session may reach (mini-apps.md
/// "Scoped session token": "Cannot call admin or federation endpoints").
///
/// Deliberately empty: every documented mini-app interaction (launch card
/// click, in-game messages, the app relay) rides `/ws`, which this scope is
/// explicitly allowed to reach (see `validate_ws_token`) and which confines
/// auto-subscription to the bound channel (see `connection::handle_socket`).
/// A mini-app session has no legitimate REST use today — including
/// `/me` mutations, which the token this scope replaces (a full user
/// session) used to allow. If a real mini-app REST need shows up later,
/// add it here explicitly rather than falling back to the member default.
const MINI_APP_ALLOWED_PATHS: &[&str] = &[];

/// REST paths an `alliance_voice` session may reach (alliances.md "Scope
/// enforcement — allowlist, not denylist").
///
/// An allowlist rather than a denylist, and the reasoning is the whole point: a
/// denylist grows a hole every time someone adds a route. A visitor is a member
/// of *another* hub who has been let in to talk in one shared voice room, and
/// nothing here should ever let them read a message, see a roster, or learn who
/// is on this hub.
///
/// - `/info` — the capability list, which tells the client how to reach the
///   relay at all (`voice.webrtc`).
/// - `/ws/ticket` — a one-time ticket for the socket, so the session token
///   stays out of the socket URL. It stands for the same token, and the socket
///   confines the visitor exactly as `?token=` does.
///
/// A visitor's voice key needs no route: its device record travels inside
/// `voice_join` and reaches the room's peers with the roster.
///
/// `/ws` is not a path here: it authenticates through `validate_ws_token` and
/// is confined separately, per-message.
const ALLIANCE_VOICE_ALLOWED_PATHS: &[&str] = &["/info", "/ws/ticket"];

/// Prefix-matched companion to the above. Kept separate from the exact list so
/// a prefix can never be mistaken for one.
fn alliance_voice_prefix_allowed(path: &str) -> bool {
    // Moderation in the one room a visitor was admitted to, when the channel
    // grants it to their roles, and the room's raised hands and stage, which
    // every participant sees. The handlers check the grant and the room.
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    matches!(
        seg.as_slice(),
        ["channels", _, "voice-kick", _]
            | ["channels", _, "voice-mutes"]
            | ["channels", _, "voice-mutes", _]
            | ["channels", _, "raise-hands"]
            | ["channels", _, "voice-pins"]
    )
}

/// Whether a `scope: "peer"` session may reach `method path`.
///
/// A peer hub is not a member of this hub: it holds no `is_member`, no role and
/// no everyone floor, so permission checks alone would leave every route that
/// only asks for *some* session (`/users`, profiles, `/channels`) open to any
/// key that claims `is_hub`. This is the allowlist of what the federation
/// client actually calls on a remote hub; each route behind it still decides
/// for itself (alliance membership, the shared channel, the write policy).
fn peer_path_allowed(method: &axum::http::Method, path: &str) -> bool {
    use axum::http::Method;
    let seg: Vec<&str> = path.trim_matches('/').split('/').collect();
    match (method, seg.as_slice()) {
        (&Method::GET, ["alliances"]) => true,
        (&Method::GET, ["alliances", id]) => *id != "pending-invites",
        (&Method::POST, ["alliances", _, "join"]) => true,
        (&Method::GET, ["alliances", _, "channels"]) => true,
        (&Method::GET, ["alliances", _, "roles"]) => true,
        (&Method::GET | &Method::POST, ["federation", "alliance-roles"]) => true,
        (&Method::DELETE, ["alliances", _, "channels", _, "messages", _]) => true,
        (&Method::GET, ["alliances", _, "people"]) => true,
        (&Method::GET | &Method::POST, ["alliances", _, "channels", _, "messages"]) => true,
        (&Method::POST, ["alliances", _, "channels", _, "attachments"]) => true,
        (&Method::POST, ["alliances", _, "channels", _, "stickers"]) => true,
        (&Method::GET, ["alliances", _, "channels", _, "posts"]) => true,
        (&Method::GET, ["alliances", _, "channels", _, "posts", _]) => true,
        (&Method::POST, ["federation", "dm"]) => true,
        (&Method::POST, ["federation", "friends"]) => true,
        (&Method::GET, ["federation", "device-seen", _]) => true,
        (&Method::POST, ["federation", "dm-member-change"]) => true,
        (&Method::POST, ["federation", "recovery-totp", _]) => true,
        (&Method::POST, ["federation", "recovery-approval-request"]) => true,
        (&Method::POST | &Method::DELETE, ["federation", "alliance-member"]) => true,
        (&Method::POST, ["federation", "alliance-invite"]) => true,
        (&Method::GET, ["alliances", _, "channels", _, "polls"]) => true,
        (&Method::POST, ["federation", "polls", ..]) => true,
        (&Method::GET, ["alliances", _, "channels", _, "events"]) => true,
        (&Method::POST, ["federation", "events", ..]) => true,
        (_, ["federation", "forum", ..]) => true,
        _ => false,
    }
}

/// Minimum seconds between farm pubkey re-fetch attempts (handles key rotation
/// without hammering the farm on every bad-token request).
const FARM_REFETCH_COOLDOWN: i64 = 60;

/// Farm token payload — only the fields we need for hub-side admission.
/// Unknown fields are ignored (`deny_unknown_fields` is NOT set intentionally).
#[derive(Deserialize)]
struct FarmTokenPayload {
    /// Expiry unix timestamp.
    pub exp: i64,
    /// Farm pubkey hex — must match the hub's cached farm pubkey.
    pub iss_pk: String,
    /// Canonical user pubkey hex.
    pub sub: String,
    /// Session id, which the farm can revoke.
    pub jti: String,
}

/// Base64url engine (no padding) matching the farm's token encoder.
fn b64() -> base64::engine::GeneralPurpose {
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new()
            .with_encode_padding(false)
            .with_decode_padding_mode(base64::engine::DecodePaddingMode::Indifferent),
    )
}

/// Try to verify a farm token string against `farm_pubkey_hex`.
/// Returns the canonical user pubkey (`sub`) and the session's `jti`.
fn try_verify_farm_token(
    farm_pubkey_hex: &str,
    token_str: &str,
) -> Result<(String, String), (StatusCode, String)> {
    let dot = token_str
        .find('.')
        .ok_or((StatusCode::UNAUTHORIZED, "Malformed farm token".to_string()))?;
    let payload_b64 = &token_str[..dot];
    let sig_b64 = &token_str[dot + 1..];

    let engine = b64();
    let payload_bytes = engine.decode(payload_b64).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Invalid farm token encoding".to_string(),
        )
    })?;
    let sig_bytes = engine.decode(sig_b64).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Invalid farm token signature encoding".to_string(),
        )
    })?;

    // Verify Ed25519 signature via the identity crate helper.
    wavvon_identity::verify_signature(farm_pubkey_hex, &payload_bytes, &sig_bytes).map_err(
        |_| {
            (
                StatusCode::UNAUTHORIZED,
                "Invalid farm token signature".to_string(),
            )
        },
    )?;

    // Deserialise after signature check.
    let payload: FarmTokenPayload = serde_json::from_slice(&payload_bytes).map_err(|_| {
        (
            StatusCode::UNAUTHORIZED,
            "Malformed farm token payload".to_string(),
        )
    })?;

    // Check expiry.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    if now >= payload.exp {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Farm token has expired".to_string(),
        ));
    }

    // Check iss_pk matches what we have cached (defence-in-depth).
    if payload.iss_pk != farm_pubkey_hex {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Farm token iss_pk does not match cached farm pubkey".to_string(),
        ));
    }

    Ok((payload.sub, payload.jti))
}

/// How long the farm's answer about a session is trusted.
const FARM_SESSION_CHECK_TTL: i64 = 60;

/// Whether the farm still considers session `jti` live, asked at most once a
/// minute per session. A signature check alone would honour a revoked or
/// stolen farm token until it expires, 30 days later.
///
/// Fails closed: a farm-hosted hub cannot authenticate anyone while its farm
/// is unreachable anyway, since the farm is where sign-in happens.
async fn farm_session_live(state: &AppState, jti: &str) -> bool {
    let now = crate::auth::handlers::unix_timestamp();
    if let Some((live, at)) = state
        .farm_session_checks
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .get(jti)
    {
        if now - at < FARM_SESSION_CHECK_TTL {
            return *live;
        }
    }
    let Some(farm_url) = state.farm_url.as_deref() else {
        return false;
    };
    let answer = state
        .http_client
        .post(format!("{farm_url}/farm/auth/revoke-check"))
        .json(&serde_json::json!({ "jti": jti }))
        .send()
        .await
        .ok()
        .filter(|r| r.status().is_success());
    let live = match answer {
        Some(r) => matches!(
            r.json::<serde_json::Value>().await,
            Ok(v) if v.get("revoked") == Some(&serde_json::Value::Bool(false))
        ),
        None => false,
    };
    let mut checks = state
        .farm_session_checks
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if checks.len() > 10_000 {
        checks.retain(|_, (_, at)| now - *at < FARM_SESSION_CHECK_TTL);
    }
    checks.insert(jti.to_string(), (live, now));
    live
}

/// Resolve a farm-issued token to the pubkey it speaks for.
///
/// Shared by the HTTP middleware and the WebSocket handshake. It was inline in
/// the middleware only, and the WebSocket path did not have it at all: on a
/// farm-managed hub a client authenticates at the farm, so every socket it
/// opened was refused while its HTTP calls worked. Half a working hub, and
/// silent — the socket just never connected.
///
/// Verification is local against the farm pubkey cached at startup; a failure
/// re-fetches it at most once a minute, so a farm key rotation heals without
/// a per-request round trip.
pub(crate) async fn resolve_farm_token(
    state: &AppState,
    token: &str,
) -> Result<String, (StatusCode, String)> {
    let (sub, jti) = verify_farm_token_signature(state, token).await?;
    if !farm_session_live(state, &jti).await {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Farm session revoked or unverifiable".to_string(),
        ));
    }
    Ok(sub)
}

async fn verify_farm_token_signature(
    state: &AppState,
    token: &str,
) -> Result<(String, String), (StatusCode, String)> {
    Ok({
        // --- Farm token path ---
        let cached_pubkey = state.cached_farm_pubkey.read().await.clone();

        match &cached_pubkey {
            None => return Err((StatusCode::UNAUTHORIZED, "no_farm_configured".to_string())),
            Some(farm_pubkey) => {
                match try_verify_farm_token(farm_pubkey, token) {
                    Ok(sub) => sub,
                    Err(first_err) => {
                        // Rate-limited re-fetch: try once per 60s to pick up key rotation.
                        let should_refetch = {
                            let now = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs() as i64;
                            let last = *state.last_farm_pubkey_fetch.read().await;
                            now - last > FARM_REFETCH_COOLDOWN
                        };

                        if should_refetch {
                            if let Some(ref farm_url) = state.farm_url {
                                let refetch_result = state
                                    .http_client
                                    .get(format!("{farm_url}/farm/info"))
                                    .send()
                                    .await;

                                // Update fetch timestamp regardless of outcome.
                                let now = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs() as i64;
                                *state.last_farm_pubkey_fetch.write().await = now;

                                if let Ok(resp) = refetch_result {
                                    if let Ok(body) = resp.json::<serde_json::Value>().await {
                                        if let Some(pk) =
                                            body.get("public_key").and_then(|v| v.as_str())
                                        {
                                            let new_pk = pk.to_string();
                                            *state.cached_farm_pubkey.write().await =
                                                Some(new_pk.clone());

                                            // Retry with new pubkey.
                                            match try_verify_farm_token(&new_pk, token) {
                                                Ok(sub) => sub,
                                                Err(_) => return Err(first_err),
                                            }
                                        } else {
                                            return Err(first_err);
                                        }
                                    } else {
                                        return Err(first_err);
                                    }
                                } else {
                                    return Err(first_err);
                                }
                            } else {
                                return Err(first_err);
                            }
                        } else {
                            return Err(first_err);
                        }
                    }
                }
            }
        }
    })
}

impl FromRequestParts<Arc<AppState>> for AuthUser {
    type Rejection = (StatusCode, String);

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let header = parts
            .headers
            .get("authorization")
            .and_then(|v| v.to_str().ok())
            .ok_or((
                StatusCode::UNAUTHORIZED,
                "Missing Authorization header".to_string(),
            ))?;

        let token = header.strip_prefix("Bearer ").ok_or((
            StatusCode::UNAUTHORIZED,
            "Invalid Authorization format".to_string(),
        ))?;

        // Session scope (lobby-survey.md Feature 1). Defaults to
        // "member" for every path except the legacy hub-token session
        // lookup below, which reads the actual value persisted on the
        // session row at `/auth/verify` time. Farm-token
        // sessions are never lobby-confined.
        let mut scope = "member".to_string();

        // -----------------------------------------------------------------
        // Dispatch: farm token (contains '.') vs legacy opaque hub token.
        // -----------------------------------------------------------------
        let public_key = if token.contains('.') {
            // --- Farm token path (shared with the WebSocket handshake) ---
            resolve_farm_token(state, token).await?
        } else {
            // --- Legacy opaque hub-token path (unchanged) ---
            // Try sessions first.
            let row: Option<(String, String, Option<i64>, String)> = sqlx::query_as(
                "SELECT s.public_key, u.approval_status, s.expires_at, s.scope
                 FROM sessions s
                 INNER JOIN users u ON s.public_key = u.public_key
                 WHERE s.token = $1",
            )
            .bind(token)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

            let (pk, approval_status) = if let Some((pk, status, expires_at, sess_scope)) = row {
                // Enforce session expiry, sliding it forward on use (see
                // SESSION_TTL_SECS). NULL never expires; nothing writes it now.
                if let Some(exp) = expires_at {
                    let now_ts = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64;
                    if exp < now_ts {
                        return Err((
                            StatusCode::UNAUTHORIZED,
                            r#"{"error":"token_expired"}"#.to_string(),
                        ));
                    }
                    crate::auth::handlers::extend_session_if_due(&state.db, token, exp).await;
                }
                scope = sess_scope;
                (pk, status)
            } else if let Some((visitor_pk, _channel)) =
                crate::routes::alliances::resolve_visitor_token(&state.db, token).await
            {
                // Voice in alliance channels (alliances.md): a visitor holds no
                // `sessions` row, because that table's `public_key` references
                // `users` and a visitor has no user row by design. Their token
                // lives on the visit itself, which also carries its expiry —
                // `resolve_visitor_token` only returns live ones.
                //
                // Deliberately *after* the sessions lookup: a member who
                // happens to also hold a visit somewhere never loses their
                // member session to this branch.
                scope = "alliance_voice".to_string();
                (visitor_pk, "approved".to_string())
            } else {
                // Sessions and visits are the only token stores. There used to
                // be a `bot_tokens` fallback here, dead in both directions: no
                // code path ever inserted a row, and a program authenticates
                // through the normal session flow (decisions.md, "A bot is a
                // client like any other"). A table that grants authentication
                // and that nothing populates is auth surface with no
                // purpose.
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "Invalid or expired token".to_string(),
                ));
            };

            if crate::auth::handlers::session_is_revoked(&state.db, token, &pk).await? {
                return Err((StatusCode::UNAUTHORIZED, "Key has been revoked".to_string()));
            }

            if approval_status == "pending" {
                let path = parts.uri.path();
                if !PENDING_ALLOWED_PATHS.contains(&path) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "Account is pending admin approval".to_string(),
                    ));
                }
            }

            pk
        };

        // -----------------------------------------------------------------
        // Per-hub admission checks common to both token paths.
        // -----------------------------------------------------------------
        // For farm-token users the users row may not exist yet (first visit).
        // We do a lazy upsert here so the rest of the hub code can safely
        // assume a users row exists.
        // The approval flow, role assignment, ban checks etc. are preserved.
        // -----------------------------------------------------------------

        // Only do the upsert on the farm-token path — legacy hub tokens go
        // through verify() which already handles this. We detect farm-token
        // path by the presence of '.' in the original bearer token.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as i64;
        if token.contains('.') {
            // Lazy upsert: insert if not present, update last_seen otherwise.
            sqlx::query(
                "INSERT INTO users (public_key, first_seen_at, last_seen_at, approval_status)
                 VALUES ($1, $2, $3, 'approved')
                 ON CONFLICT(public_key) DO UPDATE SET last_seen_at = excluded.last_seen_at",
            )
            .bind(&public_key)
            .bind(now)
            .bind(now)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

            // One combined query collects most of what the admission checks
            // below need (is_member, ban, approval_status) in a single
            // round-trip. The federated-ban decision is NOT inlined here: it
            // has override + per-source-policy rules that live in
            // moderation::is_federated_banned — duplicating them as SQL once
            // let the overrides drift out of this path.
            let checks: FarmTokenChecks = sqlx::query_as(
                "SELECT
                     u.approval_status,
                     u.is_member,
                     (SELECT COUNT(*) FROM bans            WHERE target_public_key = $1
                          AND (expires_at IS NULL OR expires_at > $2)) AS ban_count
                 FROM users u WHERE u.public_key = $1",
            )
            .bind(&public_key)
            .bind(now)
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

            if checks.ban_count > 0 {
                return Err((StatusCode::FORBIDDEN, "User is banned".to_string()));
            }

            if crate::routes::moderation::is_federated_banned(&state.db, &public_key).await? {
                return Err((StatusCode::FORBIDDEN, "Access denied".to_string()));
            }

            // After the ban checks: admitting first would hand a banned key the
            // everyone floor in the same breath as refusing it.
            // The same gate `/auth/verify` applies to a first-contact identity.
            // The farm token carries no invite, so a closed hub is entered by
            // redeeming one at `POST /join/{code}`, which admits after
            // validating it — that one route is let through here.
            if !checks.is_member {
                let redeeming = parts.method == axum::http::Method::POST
                    && parts.uri.path().starts_with("/join/");
                if !redeeming {
                    crate::routes::invites::refuse_if_invite_only(&state.db).await?;
                    crate::auth::handlers::admit_member(state, &public_key).await?;
                }
            }

            if checks.approval_status == "pending" {
                let path = parts.uri.path();
                if !PENDING_ALLOWED_PATHS.contains(&path) {
                    return Err((
                        StatusCode::FORBIDDEN,
                        "Account is pending admin approval".to_string(),
                    ));
                }
            }
        }

        // Lobby confinement (lobby-survey.md Feature 1): a lobby-scoped
        // session may only reach the small allowlist above — every other
        // route 403s, regardless of any roles the underlying user holds.
        // Checked last so it composes with (rather than replaces) the
        // pending-approval, ban, and revocation gates above.
        if scope == "lobby" {
            let path = parts.uri.path();
            if !LOBBY_ALLOWED_PATHS.contains(&path) {
                return Err((StatusCode::FORBIDDEN, "lobby_scope_confined".to_string()));
            }
        }

        // Mini-app confinement (mini-apps.md "Scoped session token"): a
        // `app_join`-minted session is bound to one channel over `/ws`
        // and must not reach admin, federation, or any other REST route —
        // see `MINI_APP_ALLOWED_PATHS`'s doc comment for why that's empty.
        if scope == "mini_app" {
            let path = parts.uri.path();
            if !MINI_APP_ALLOWED_PATHS.contains(&path) {
                return Err((StatusCode::FORBIDDEN, "mini_app_scope_confined".to_string()));
            }
        }

        // Peer-hub confinement: see `peer_path_allowed`.
        if scope == "peer" && !peer_path_allowed(&parts.method, parts.uri.path()) {
            return Err((StatusCode::FORBIDDEN, "peer_scope_confined".to_string()));
        }

        // Alliance-voice confinement (alliances.md). A visitor is not a member
        // of this hub, so "everything a member may do, minus a denylist" would
        // be the wrong shape entirely — this is the small set of things a
        // voice-only guest legitimately needs.
        if scope == "alliance_voice" {
            let path = parts.uri.path();
            if !ALLIANCE_VOICE_ALLOWED_PATHS.contains(&path) && !alliance_voice_prefix_allowed(path)
            {
                return Err((StatusCode::FORBIDDEN, "alliance_voice_scope".to_string()));
            }
        }

        // Single indexed (primary-key) lookup for the master binding used by
        // cert-chained DM attribution. Cheap enough to do unconditionally
        // rather than threading an extra flag through every token path
        // above (farm token, session).
        let identity_id: Option<String> =
            sqlx::query_scalar("SELECT identity_id FROM users WHERE public_key = $1")
                .bind(&public_key)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
                .flatten();

        Ok(AuthUser {
            public_key,
            identity_id,
            scope,
            session: crate::state::session_tag(token),
        })
    }
}

#[derive(sqlx::FromRow)]
struct FarmTokenChecks {
    approval_status: String,
    is_member: bool,
    ban_count: i64,
}
