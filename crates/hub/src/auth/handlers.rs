use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::http::StatusCode;
use axum::Json;
use rand::RngCore;
use sqlx::PgPool;
use wavvon_identity::{ControlChain, ControlRecord, SubkeyCert, AUTH_CHALLENGE_LEN};

use crate::auth::models::{ChallengeRequest, ChallengeResponse, VerifyRequest, VerifyResponse};
use crate::state::{AppState, PendingChallenge};

/// Map an authenticating (subkey, optional cert) pair to a stable
/// canonical user identity. Returns (canonical_pubkey, identity_id, chain).
///
/// - No cert: single-key auth (hubs, peers, bots). Canonical = the auth
///   pubkey, no identity recorded.
/// - Cert: the identity id *is* the canonical pubkey (identity-control.md).
///   The cert must be live under the control chain: the one presented, or the
///   one this hub holds when that is higher — a stale chain never revives a
///   cert a newer head killed. The chain is returned so the caller can store
///   it once every admission gate has passed; a rejected sign-in leaves
///   nothing behind.
pub async fn resolve_canonical_identity(
    db: &PgPool,
    auth_pubkey: &str,
    cert: Option<&SubkeyCert>,
    presented: Option<&[ControlRecord]>,
) -> Result<(String, Option<String>, Option<ControlChain>), (StatusCode, String)> {
    // Checked here, against the key that signed the challenge: the session is
    // written under the canonical key, which for a paired device is the
    // identity, so a revocation (which names the device) can't be found from it.
    if is_revoked(db, auth_pubkey).await? {
        return Err((StatusCode::UNAUTHORIZED, "Key has been revoked".to_string()));
    }

    let cert = match cert {
        None => return Ok((auth_pubkey.to_string(), None, None)),
        Some(c) => c,
    };
    let identity_id = cert.identity_id.clone();
    if cert.subkey_pubkey != auth_pubkey {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Cert subkey_pubkey doesn't match auth pubkey".to_string(),
        ));
    }
    if cert
        .not_after
        .is_some_and(|exp| unix_timestamp() as u64 >= exp)
    {
        return Err((StatusCode::UNAUTHORIZED, "Cert expired".to_string()));
    }

    let submitted = match presented {
        Some(records) if !records.is_empty() => Some(
            crate::identity_chain::verify_submitted(&identity_id, records)
                .map_err(|(_, m)| (StatusCode::UNAUTHORIZED, m))?,
        ),
        _ => None,
    };
    let stored = crate::identity_chain::load_chain(db, &identity_id).await?;
    let chain = match (stored, submitted) {
        (Some(s), Some(n)) => wavvon_identity::preferred_chain(s, n),
        (Some(s), None) => s,
        (None, Some(n)) => n,
        (None, None) => {
            return Err((
                StatusCode::UNAUTHORIZED,
                "A cert needs the control chain it was issued under".to_string(),
            ))
        }
    };
    chain
        .verify_cert(cert)
        .map_err(|e| (StatusCode::UNAUTHORIZED, format!("Invalid cert: {e}")))?;
    if is_detached_paired_device(db, &identity_id, auth_pubkey).await {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Device was detached after being unused".to_string(),
        ));
    }
    Ok((identity_id.clone(), Some(identity_id), Some(chain)))
}

/// Whether `key` is a revoked device key. Fails closed: a lookup error refuses
/// the request instead of reading as "not revoked".
pub async fn is_revoked(db: &PgPool, key: &str) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM subkey_revocations WHERE subkey_pubkey = $1)")
        .bind(key)
        .fetch_one(db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

/// Whether `signer` is a paired device's subkey that every record of it has
/// been detached for. Subkey 0 — the canonical identity every install of one
/// phrase shares — is never refused this way: it would lock the identity out
/// of its own hub, and a detached install is simply left out of fan-out.
pub async fn is_detached_paired_device(db: &PgPool, master: &str, signer: &str) -> bool {
    let all_detached: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM device_keys WHERE identity_id = $1 AND signer_pubkey = $2)
            AND NOT EXISTS (SELECT 1 FROM device_keys
                             WHERE identity_id = $1 AND signer_pubkey = $2
                               AND detached_at IS NULL)",
    )
    .bind(master)
    .bind(signer)
    .fetch_one(db)
    .await
    .unwrap_or(false);
    if !all_detached {
        return false;
    }
    let canonical: Option<String> =
        sqlx::query_scalar("SELECT public_key FROM users WHERE identity_id = $1")
            .bind(master)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    canonical.is_some_and(|c| c != signer)
}

/// Whether a token's holder has been revoked since it was issued: either the
/// device that signed in (`sessions.device_pubkey`) or the key the token
/// speaks for. Fails closed like [`is_revoked`].
pub async fn session_is_revoked(
    db: &PgPool,
    token: &str,
    pubkey: &str,
) -> Result<bool, (StatusCode, String)> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM subkey_revocations
         WHERE subkey_pubkey = $2
            OR subkey_pubkey = (SELECT device_pubkey FROM sessions WHERE token = $1))",
    )
    .bind(token)
    .bind(pubkey)
    .fetch_one(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))
}

pub async fn challenge(
    State(state): State<Arc<AppState>>,
    Json(req): Json<ChallengeRequest>,
) -> Result<(StatusCode, Json<ChallengeResponse>), (StatusCode, String)> {
    let mut challenge_bytes = vec![0u8; AUTH_CHALLENGE_LEN];
    rand::thread_rng().fill_bytes(&mut challenge_bytes);
    let challenge_hex = hex::encode(&challenge_bytes);

    let pending = PendingChallenge {
        public_key: req.public_key,
        challenge_bytes,
        expires_at: Instant::now() + Duration::from_secs(60),
    };
    {
        let mut map = state.pending_challenges.write().await;
        // Lazy prune so abandoned challenges don't accumulate.
        let now = Instant::now();
        map.retain(|_, p| now <= p.expires_at);
        map.insert(challenge_hex.clone(), pending);
    }

    Ok((
        StatusCode::OK,
        Json(ChallengeResponse {
            challenge: challenge_hex,
            scheme: Some(wavvon_identity::BOUND_AUTH_CHALLENGE_SCHEME.to_string()),
        }),
    ))
}

pub async fn verify(
    State(state): State<Arc<AppState>>,
    client_ip: Option<axum::Extension<crate::rate_limit::ClientIp>>,
    req: Result<Json<VerifyRequest>, axum::extract::rejection::JsonRejection>,
) -> Result<Json<VerifyResponse>, (StatusCode, String)> {
    // A client from before a change of the identity records sends a certificate
    // this hub cannot read, and shows the answer to its user as it is.
    let Json(req) = req.map_err(|e| {
        tracing::debug!("unreadable sign-in: {e}");
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            "This version of the app is too old for this hub. Update it, then try again."
                .to_string(),
        )
    })?;
    let pending = state
        .pending_challenges
        .write()
        .await
        .remove(&req.challenge)
        .ok_or((
            StatusCode::UNAUTHORIZED,
            "No pending challenge for this key".to_string(),
        ))?;

    if pending.public_key != req.public_key {
        return Err((
            StatusCode::UNAUTHORIZED,
            "Challenge was issued to a different key".to_string(),
        ));
    }

    if Instant::now() > pending.expires_at {
        return Err((StatusCode::UNAUTHORIZED, "Challenge expired".to_string()));
    }

    let challenge_bytes = hex::decode(&req.challenge)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid challenge hex".to_string()))?;

    if challenge_bytes != pending.challenge_bytes {
        return Err((StatusCode::UNAUTHORIZED, "Challenge mismatch".to_string()));
    }

    let signature_bytes = hex::decode(&req.signature)
        .map_err(|_| (StatusCode::BAD_REQUEST, "Invalid signature hex".to_string()))?;

    // The answer has to name this hub: an unbound (v1) one could have been
    // collected by any hub the user talked to and relayed here.
    let bound = wavvon_identity::verify_bound_auth_challenge(
        &req.public_key,
        &state.hub_identity.public_key_hex(),
        &challenge_bytes,
        &signature_bytes,
    )
    .is_ok();
    let legacy = state.accept_unbound_auth
        && wavvon_identity::verify_auth_challenge(
            &req.public_key,
            &challenge_bytes,
            &signature_bytes,
        )
        .is_ok();
    if !(bound || legacy) {
        return Err((StatusCode::UNAUTHORIZED, "Invalid signature".to_string()));
    }

    // Multi-device: if a cert is presented, resolve to the canonical
    // user identity (master or, for legacy upgrades, the existing
    // legacy pubkey). Without a cert, the auth pubkey IS the canonical.
    let (canonical_pubkey, identity_id, verified_chain) = resolve_canonical_identity(
        &state.db,
        &req.public_key,
        req.subkey_cert.as_ref(),
        req.control_chain.as_deref(),
    )
    .await?;

    // Voice in alliance channels (alliances.md): a member of an allied hub
    // redeeming a grant to join one of our shared voice rooms.
    //
    // Handled here, before every gate below it, because a visitor is not a
    // member and none of those gates are about them: no invite, no PoW, no
    // cert admission, no approval queue, no roles, and above all **no `users`
    // row**. Falling through would either create one or refuse them.
    //
    // Skipped entirely if they already have a row here. A member holds a
    // strictly better session than a visitor one, and silently downgrading
    // someone to a voice-only scope because their client sent a grant would be
    // a confusing way to lose your own hub.
    if let Some(grant) = req.alliance_voice_grant.as_ref() {
        let already_member: Option<i32> =
            sqlx::query_scalar("SELECT 1 FROM users WHERE public_key = $1")
                .bind(&canonical_pubkey)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        if already_member.is_none() {
            let visitor =
                crate::routes::alliances::verify_grant(&state, grant, &canonical_pubkey).await?;
            // The visit row *is* the session — `sessions.public_key` references
            // `users`, and a visitor has no user row, so there is nothing to
            // insert there. The token and its expiry live on the visit.
            let token =
                crate::routes::alliances::record_visit(&state, &canonical_pubkey, &visitor).await?;

            tracing::info!(
                subject = %canonical_pubkey,
                origin = %visitor.origin_hub_pubkey,
                channel = %visitor.channel_id,
                "Admitted alliance voice visitor"
            );

            return Ok(Json(VerifyResponse {
                token,
                scope: "alliance_voice".to_string(),
                canonical_pubkey,
            }));
        }
    }

    // Bans follow the canonical identity — a banned user can't
    // bypass by pairing a new device.
    if crate::routes::moderation::is_banned(&state.db, &canonical_pubkey).await? {
        return Err((StatusCode::FORBIDDEN, "User is banned".to_string()));
    }

    // Federated bans: shared policy (overrides, then per-source policy) —
    // see moderation::is_denied_by_federated_policy for the rules. A DB error
    // here fails closed (500) rather than silently admitting.
    {
        let check_pubkey = identity_id.as_deref().unwrap_or(&canonical_pubkey);
        let denied =
            crate::routes::moderation::is_denied_by_federated_policy(&state.db, check_pubkey)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if denied {
            return Err((StatusCode::FORBIDDEN, "Access denied".to_string()));
        }
    }

    // First-ever user on a hub is implicitly approved (they'll become
    // Owner below). Excludes the 'system' sentinel that bootstrap inserts
    // as channels' created_by — otherwise a preset-seeded hub always has
    // one "user" and the real first joiner never becomes owner (found live
    // 2026-07-06).
    let existing_users: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM users
             WHERE public_key <> 'system' AND public_key NOT IN (SELECT public_key FROM peers)",
    )
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // The hub owner (already holds builtin-owner) and the implicit first
    // user are never lobby-confined or hard-rejected by min_security_level
    // on their own hub. Without this, a nonzero min_security_level preset
    // locks the owner out of their own first join (found live 2026-07-06 —
    // see bootstrap.rs presets::gaming and lobby-survey.md Feature 1).
    let already_owner: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM user_roles WHERE user_public_key = $1 AND role_id = 'builtin-owner')",
    )
    .bind(&canonical_pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // A federating peer hub (is_hub=true) is a machine, not a human doing
    // PoW — it must never be lobby-confined, or /federation/* calls would
    // fail opaquely against a gated hub. Exempt it like owner/first-user.
    let owner_exempt = existing_users == 0 || already_owner || req.is_hub == Some(true);

    // Certified admission (certified-admission.md): a newcomer holding a
    // certificate this hub trusts takes the fast lane past the lobby, the PoW
    // floor, approval and the challenge; without one, they come in the usual
    // way or, on a hub set to refuse, not at all. Only for a first seat: a
    // member was admitted already, and with both trust lists empty there is
    // no fast lane and nothing here changes.
    let seated_member: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT is_member FROM users WHERE public_key = $1), FALSE)",
    )
    .bind(&canonical_pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    // Proof-of-work is the price of the door, paid once (#484): a member who
    // passed it is not gated by a floor raised later. A member still confined
    // to the lobby has not passed it.
    let pow_cleared: bool = sqlx::query_scalar(
        "SELECT COALESCE((SELECT is_member AND pow_cleared FROM users WHERE public_key = $1), FALSE)",
    )
    .bind(&canonical_pubkey)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let trusted_issuers = crate::routes::certs::load_trusted_issuers(&state).await;
    let trusted_types = crate::routes::certs::load_trusted_types(&state).await;
    let fast_lane_on = !trusted_issuers.is_empty() || !trusted_types.is_empty();
    let certified = if fast_lane_on && !owner_exempt && !seated_member {
        // With a subkey cert the subject is the master, otherwise the auth key.
        let master_pk = req
            .subkey_cert
            .as_ref()
            .map(|c| c.identity_id.clone())
            .unwrap_or_else(|| req.public_key.clone());
        crate::routes::certs::holds_trusted_certificate(
            &state,
            req.certifications.as_deref().unwrap_or(&[]),
            &master_pk,
            &trusted_issuers,
            &trusted_types,
        )
        .await
    } else {
        false
    };
    if fast_lane_on
        && !certified
        && !owner_exempt
        && !seated_member
        && crate::routes::certs::load_cert_others(&state).await == "refuse"
    {
        return Err((StatusCode::FORBIDDEN, "cert_required".to_string()));
    }

    // Check security level requirement (lobby-survey.md Feature 1).
    let min_level: u32 = sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'min_security_level'",
    )
    .fetch_optional(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
    .and_then(|v| v.parse().ok())
    .unwrap_or(0);

    let lobby_enabled: bool = sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'lobby_enabled'",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .map(|v| v == "1")
    .unwrap_or(true);

    // Claimed level presented directly at /auth/verify (as opposed to the
    // progressive /lobby/submit-pow path). Always verified when the gate is
    // active so a forged claim can't inflate `users.pow_level` below —
    // claimed_level == 0 (the default, no proof presented) always verifies
    // trivially (see `verify_security_level`), so an absent proof is a
    // harmless no-op here.
    let mut claimed_security_level: u32 = 0;

    if min_level > 0 && !owner_exempt && !certified && !pow_cleared {
        let nonce = req.security_nonce.unwrap_or(0);
        let claimed_level = req.security_level.unwrap_or(0);

        if !wavvon_identity::verify_security_level(&req.public_key, nonce, claimed_level) {
            return Err((
                StatusCode::FORBIDDEN,
                "Invalid security level proof".to_string(),
            ));
        }

        if claimed_level < min_level && !lobby_enabled {
            // No lobby to soft-land in: keep the pre-lobby hard-reject
            // behavior. When the lobby IS enabled, admission proceeds below
            // and the session is tagged scope="lobby" instead of being
            // rejected outright — this used to hard-403 every sub-level
            // join (including the owner's) before the lobby existed.
            return Err((
                StatusCode::FORBIDDEN,
                format!("Security level {claimed_level} is below minimum {min_level}"),
            ));
        }

        claimed_security_level = claimed_level;
    }

    let now = unix_timestamp();

    // Does this hub gate new members behind admin approval?
    let require_approval: bool = sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'require_approval'",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .map(|v| v == "true")
    .unwrap_or(false);

    // `existing_users` was already computed above (before the
    // security-level gate) for the owner-exemption check; reused here.
    // A new identity arriving from the address a banned one last used is
    // seated pending, for a moderator to decide (ban_evasion.rs). Only at
    // first seat: a member who shares an address with someone later banned
    // keeps their standing.
    let ip_hash = client_ip.and_then(|axum::Extension(crate::rate_limit::ClientIp(ip))| {
        crate::ban_evasion::ip_hash(&state, ip)
    });
    let ban_match = match &ip_hash {
        Some(hash) if existing_users > 0 && req.is_hub != Some(true) => {
            let seated: bool =
                sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM users WHERE public_key = $1)")
                    .bind(&canonical_pubkey)
                    .fetch_one(&state.db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if seated {
                None
            } else {
                crate::ban_evasion::matching_ban(&state.db, hash, &canonical_pubkey, now)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            }
        }
        _ => None,
    };

    // An enabled join application is an approval gate of its own: the
    // application is the request a moderator reads (join-forms.md).
    let application = crate::routes::application::is_enabled(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    let initial_status = if ban_match.is_some()
        || ((require_approval || application)
            && existing_users > 0
            && req.is_hub != Some(true)
            && !certified)
    {
        "pending"
    } else {
        "approved"
    };

    // Record the device alongside the user row, now that every gate above has
    // passed. `users.identity_id` is the link a home-hub lookup follows, but
    // the Devices screen lists `subkey_certs`, so writing one without the other
    // left a device linked to its master and absent from its owner's own list.
    //
    // Here rather than in `resolve_canonical_identity`, which runs before the
    // ban, invite and PoW gates: a rejected sign-in must not leave a row
    // behind. Best-effort — a registry write must not fail a sign-in that has
    // otherwise succeeded.
    if let Some(chain) = verified_chain.as_ref() {
        crate::routes::identity::adopt_chain(&state, chain).await?;
    }
    if let Some(cert) = req.subkey_cert.as_ref() {
        if let Err(e) = crate::routes::identity::upsert_subkey_cert(&state.db, cert).await {
            tracing::warn!("could not record device cert at auth: {e}");
        }
    }

    // Upsert the canonical user row. COALESCE on identity_id means a
    // row that already has a master keeps it — no second device with
    // a different cert can hijack an existing identity.
    sqlx::query(
        "INSERT INTO users (public_key, first_seen_at, last_seen_at, approval_status, identity_id)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT(public_key) DO UPDATE SET
            last_seen_at = $6,
            identity_id = COALESCE(users.identity_id, excluded.identity_id)",
    )
    .bind(&canonical_pubkey)
    .bind(now)
    .bind(now)
    .bind(initial_status)
    .bind(&identity_id)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if let Some(matched) = &ban_match {
        sqlx::query(
            "INSERT INTO admission_flags (public_key, matched_pubkey, flagged_at)
             VALUES ($1, $2, $3) ON CONFLICT (public_key) DO NOTHING",
        )
        .bind(&canonical_pubkey)
        .bind(matched)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }
    if let Some(hash) = &ip_hash {
        crate::ban_evasion::record_sighting(&state.db, &canonical_pubkey, hash, now).await;
    }

    // Compute session scope (lobby-survey.md Feature 1): a session is
    // "lobby"-scoped when the lobby is enabled and the user's persisted PoW
    // level is below min_security_level. The owner/first-user exemption
    // computed above means those two identities always land at "member"
    // here regardless of level. Must run after the user upsert above (needs
    // the row to exist) and before the session is created below (the scope
    // is stored on the session).
    let stored_pow_level: u32 =
        sqlx::query_scalar::<_, i64>("SELECT pow_level FROM users WHERE public_key = $1")
            .bind(&canonical_pubkey)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(0) as u32;

    let effective_pow_level = if certified {
        stored_pow_level.max(claimed_security_level).max(min_level)
    } else {
        stored_pow_level.max(claimed_security_level)
    };

    // Persist any improvement so /lobby/status and future logins see it even
    // when the higher level came directly through /auth/verify's
    // security_level/security_nonce fields rather than the progressive
    // /lobby/submit-pow path.
    if effective_pow_level > stored_pow_level {
        sqlx::query("UPDATE users SET pow_level = $1 WHERE public_key = $2")
            .bind(effective_pow_level as i64)
            .bind(&canonical_pubkey)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    // Check invite requirement for new users
    let is_member: bool = sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = $1")
        .bind(&canonical_pubkey)
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // A federating peer hub: a machine, not a person joining. Self-asserted
    // and unauthenticated beyond the key signature, so it buys *no* standing
    // here: no admission, no roles, and a session confined to the peer
    // allowlist (`PEER_ALLOWED` in middleware.rs). A key that is already a
    // member is a person, whatever it claims.
    let peer = req.is_hub == Some(true) && !is_member;

    // The admission challenge is decided before anything is written. It used
    // to run after the session row, the spent invite and admit_member: a
    // failed answer returned an error with the caller already a member, and
    // since a member is not challenged, the next attempt walked straight in.
    //
    // Whether the presented invite is bound to this key is read here without
    // spending it; the redemption below spends it.
    let presents_named_invite = match &req.invite_code {
        Some(code) => {
            let bound: Option<Option<String>> =
                sqlx::query_scalar("SELECT bound_pubkey FROM invites WHERE code = $1")
                    .bind(crate::routes::invites::normalize_code(code))
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            let mut candidates = vec![req.public_key.as_str(), canonical_pubkey.as_str()];
            if let Some(master) = identity_id.as_deref() {
                candidates.push(master);
            }
            matches!(bound, Some(Some(ref b)) if crate::routes::invites::redeemable_by(Some(b), &candidates))
        }
        None => false,
    };

    // Admission challenge gate: if challenge_mode != 'off', require a valid token.
    let challenge_mode: String = sqlx::query_scalar::<_, String>(
        "SELECT value FROM hub_settings WHERE key = 'challenge_mode'",
    )
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or_else(|| "off".to_string());

    // A pubkey-bound invite is the challenge, already answered. The puzzle
    // asks whether a human did something a script cannot do cheaply at scale;
    // an admin pasting one public key and minting one single-use invite for
    // it is that act, performed by the person who runs the hub. Asking the
    // recipient to also read an SVG adds no answer and excludes every
    // recipient with nobody watching the screen — which is the hole left open
    // when the bot distinction went (decisions.md).
    //
    // A *bearer* invite gets no exemption. A bulk code leaking is exactly the
    // case the puzzle is still here for.
    //
    // And it is an *admission* challenge: it gates a key becoming a member,
    // nothing else. A returning member was admitted already and the clients
    // only offer the challenge when joining a hub, so gating every sign-in
    // locked out the whole hub, its owner first, the moment the mode was
    // switched on. A federating peer is not being admitted at all and cannot
    // answer a puzzle, which kept two hubs from forming an alliance (#108).
    if challenge_mode != "off" && !is_member && !peer && !presents_named_invite && !certified {
        match &req.challenge_token {
            None => {
                return Err((
                    StatusCode::FORBIDDEN,
                    "Challenge token required".to_string(),
                ));
            }
            Some(ct) => {
                let ct_row: Option<(i64, i64, Option<i64>, String)> = sqlx::query_as(
                    "SELECT issued_at, expires_at, consumed_at, pubkey FROM challenge_tokens WHERE token = $1",
                )
                .bind(ct)
                .fetch_optional(&state.db)
                .await
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

                match ct_row {
                    None => {
                        return Err((StatusCode::FORBIDDEN, "Invalid challenge token".to_string()))
                    }
                    Some((_issued, expires, consumed, token_pubkey)) => {
                        if consumed.is_some() {
                            return Err((
                                StatusCode::FORBIDDEN,
                                "Challenge token already used".to_string(),
                            ));
                        }
                        if now > expires {
                            return Err((
                                StatusCode::FORBIDDEN,
                                "Challenge token expired".to_string(),
                            ));
                        }
                        if token_pubkey != req.public_key {
                            return Err((
                                StatusCode::FORBIDDEN,
                                "Challenge token pubkey mismatch".to_string(),
                            ));
                        }
                        // Mark consumed
                        sqlx::query(
                            "UPDATE challenge_tokens SET consumed_at = $1 WHERE token = $2",
                        )
                        .bind(now)
                        .bind(ct)
                        .execute(&state.db)
                        .await
                        .map_err(|e| {
                            (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                        })?;
                    }
                }
            }
        }
    }

    let scope = if peer {
        "peer".to_string()
    } else if owner_exempt {
        "member".to_string()
    } else if lobby_enabled && effective_pow_level < min_level && !pow_cleared {
        "lobby".to_string()
    } else {
        "member".to_string()
    };

    let token = hex::encode({
        let mut bytes = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes
    });

    sqlx::query(
        "INSERT INTO sessions (token, public_key, created_at, expires_at, scope, device_pubkey) VALUES ($1, $2, $3, $4, $5, $6)",
    )
    .bind(&token)
    .bind(&canonical_pubkey)
    .bind(now)
    .bind(now + SESSION_TTL_SECS)
    .bind(&scope)
    .bind(&req.public_key)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Role granted by a role-granting invite (task #34), if the joining
    // user presented one. Assigned alongside builtin-everyone below.
    let mut invite_grant_role_id: Option<String> = None;
    let mut invite_created_by: Option<String> = None;
    let mut invite_bound = false;

    // One admission gate, and a program goes through it: a client running
    // unattended presents an invite code like anybody else. The second gate
    // that used to stand beside this one — a pubkey the admin had pre-seeded
    // with `is_bot = TRUE` — is gone with the flag, and with it the hole
    // where a stranger's pubkey could be flagged before its owner ever
    // arrived (decisions.md, "A bot is a client like any other").
    //
    // A federating peer hub (is_hub=true) stays exempt, and that exemption is
    // a different thing: it is not a person joining this community. It
    // authenticates to deliver federation traffic, receives no human roles, and
    // its token is tagged so `PeerHub` can tell it apart. An invite code is a
    // thing a community gives a person; there is nobody here to give one to.
    //
    // Without this, two hubs with default settings could never form an
    // alliance at all -- a fresh hub is invite_only, so hub B's federation
    // client got "This hub requires an invite code" from hub A and the join
    // failed with a 502 that blamed the network. Invisible to the integration
    // suite, which builds `AppState` directly and never writes the
    // `invite_only` setting, so `is_invite_only` answered false there. Found
    // by driving two real hub binaries (e2e-topology).

    if !is_member && !peer {
        // A code that is presented is a code that is spent, whether or not
        // this hub demanded one. It used to be read only when `invite_only`
        // was on, which meant an open hub ignored the role grant the invite
        // carried — and, now that it matters more, left a program holding a
        // perfectly good bound invite facing the challenge anyway.
        //
        // The three keys are the ones a bound invite may name: the presented
        // key, the canonical identity it resolves to, and the master its cert
        // names (`routes::invites::redeemable_by`).
        match &req.invite_code {
            Some(code) => {
                let mut candidates = vec![req.public_key.as_str(), canonical_pubkey.as_str()];
                if let Some(master) = identity_id.as_deref() {
                    candidates.push(master);
                }
                let redemption =
                    crate::routes::invites::validate_and_use_invite(&state.db, code, &candidates)
                        .await?;
                invite_created_by = Some(redemption.created_by);
                invite_grant_role_id = redemption.grant_role_id;
                invite_bound = redemption.bound;
            }
            None => {
                let invite_waived =
                    certified && crate::routes::certs::load_cert_replaces_invite(&state).await;
                if !invite_waived {
                    crate::routes::invites::refuse_if_invite_only(&state.db).await?;
                }
            }
        }
    }

    // Admit a first-contact identity. `is_member` was read before the invite
    // gate and nothing in between changes it.

    if !is_member && !peer {
        admit_member(&state, &canonical_pubkey).await?;
        // A redeemed invite bound to this key is the admin's decision already
        // taken, as it is for the puzzle above: no approval queue and no
        // application. Set only after the invite is spent, so an expired or
        // used-up one seats nobody approved. A ban-evasion match still holds.
        if invite_bound {
            sqlx::query(
                "UPDATE users SET bound_invite_seat = TRUE,
                    approval_status = CASE
                        WHEN EXISTS (SELECT 1 FROM admission_flags WHERE public_key = $1)
                            THEN approval_status
                        ELSE 'approved'
                    END
                 WHERE public_key = $1",
            )
            .bind(&canonical_pubkey)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
        // Once the first-boot owner invite exists, ownership comes from that
        // invite (its role grant, below) and nowhere else. Without this, an
        // operator who switched `invite_only` off before claiming the hub
        // handed it to whoever authenticated first.
        let owner_invite_minted: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM hub_settings WHERE key = 'first_boot_owner_invite_code' AND value <> '')",
        )
        .fetch_one(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if existing_users == 0 && !owner_invite_minted {
            sqlx::query(
                "INSERT INTO user_roles (user_public_key, role_id, assigned_at)
                 VALUES ($1, 'builtin-owner', $2)
                 ON CONFLICT (user_public_key, role_id) DO NOTHING",
            )
            .bind(&canonical_pubkey)
            .bind(now)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
        // Role-granting invite (task #34) — or, absent an explicit grant, the
        // hub-level `default_invite_role_id` (invite role policies) — applied
        // through the shared helper also used by the `/join/:code` redemption
        // path (its ON CONFLICT DO NOTHING covers the rare, harmless case
        // where this is also the same role granted above — e.g. the
        // first-boot owner invite grants builtin-owner to the very first
        // user, who already received it via existing_users == 0). Only
        // consulted when an invite was actually redeemed this call
        // (`invite_created_by` is `Some`) — registrations that didn't use an
        // invite at all don't pick up the default.
        if let Some(created_by) = &invite_created_by {
            crate::routes::invites::apply_invite_role_grant(
                &state.db,
                created_by,
                invite_grant_role_id.as_deref(),
                &canonical_pubkey,
                now,
            )
            .await?;
        }
    }

    // Through the door with a member session: the PoW floor is behind them.
    if scope == "member" && !peer && !pow_cleared {
        sqlx::query("UPDATE users SET pow_cleared = TRUE WHERE public_key = $1 AND is_member")
            .bind(&canonical_pubkey)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    // Hub federation path: register the caller in the `peers` table so the
    // `PeerHub` extractor can route hub sessions separately from member
    // sessions. A peer is not admitted as a member (no `is_member`, no
    // roles); what it may reach is decided per route, from the alliance
    // relationship, not from member permissions.
    //
    // NOTE: this self-registration is NOT a security boundary for DM
    // injection.  Any key can self-assert is_hub=true and land in `peers`.
    // The real anti-spoofing gate is the Ed25519 sender signature checked in
    // `receive_federated_dm`, which cannot be forged without the sender's key.
    if peer {
        let short_name = &canonical_pubkey[..16.min(canonical_pubkey.len())];
        let _ = sqlx::query(
            "INSERT INTO peers (public_key, name, url, added_at)
             VALUES ($1, $2, '', $3)
             ON CONFLICT(public_key) DO NOTHING",
        )
        .bind(&canonical_pubkey)
        .bind(short_name)
        .bind(now)
        .execute(&state.db)
        .await;
        tracing::info!(
            "Hub authenticated: pubkey={} registered as peer",
            &canonical_pubkey[..16],
        );
    } else {
        tracing::info!(
            "User authenticated: canonical={} (cert={}, scope={})",
            &canonical_pubkey[..16],
            identity_id.is_some(),
            scope,
        );
    }

    Ok(Json(VerifyResponse {
        token,
        scope,
        canonical_pubkey,
    }))
}

/// Result of a successful [`validate_ws_token`] call.
pub struct WsAuth {
    pub public_key: String,
    /// Session scope: `"member"`, `"mini_app"` or `"alliance_voice"`; a
    /// legacy row reads as `"member"`. Never `"lobby"` or `"peer"` — that scope is
    /// rejected before this is constructed.
    pub scope: String,
    /// Set only when `scope == "mini_app"`: the single channel this
    /// mini-app session (mini-apps.md "Scoped session token") is bound
    /// to. Callers use this to confine auto-subscription/roster loading to
    /// just this channel instead of every channel the underlying user can
    /// read.
    pub mini_app_channel_id: Option<String>,
}

/// Validate a hub session token for WebSocket connections.
///
/// Mirrors the checks in the HTTP `AuthUser` extractor so the two paths
/// cannot drift:
///   1. Session lookup + expiry (same query as the HTTP path)
///   2. Subkey revocation check
///   3. `approval_status` gate
///   4. Local ban check (bans table)
///   5. Lobby scope gate: a lobby-scoped session (lobby-survey.md
///      Feature 1) cannot open a WebSocket at all — channel messaging,
///      presence, and voice signaling all ride the WS connection, and none
///      of that is on the lobby allowlist. WS push for lobby promotion is
///      deferred (v1 polls `/lobby/status`), so there is nothing a lobby
///      session legitimately needs a WS for yet.
///
/// A `mini_app`-scoped session (mini-apps.md) is allowed through — the
/// mini-app webview's whole purpose is to talk over `/ws` — but callers
/// must consult `WsAuth::mini_app_channel_id` to confine what it can see.
/// How long a session lives without being used. Every use past the halfway
/// mark pushes it a full period out again, so a client in use never meets it,
/// and a token lifted from a log stops working a month after its owner does.
pub const SESSION_TTL_SECS: i64 = 30 * 24 * 3600;

/// Slide a session's expiry forward when it is past half its life. Best
/// effort: a failed write costs a renewal, not the request.
pub(crate) async fn extend_session_if_due(db: &sqlx::PgPool, token: &str, expires_at: i64) {
    let now = unix_timestamp();
    if expires_at - now < SESSION_TTL_SECS / 2 {
        let _ = sqlx::query("UPDATE sessions SET expires_at = $1 WHERE token = $2")
            .bind(now + SESSION_TTL_SECS)
            .bind(token)
            .execute(db)
            .await;
    }
}

pub async fn validate_ws_token(
    state: &crate::state::AppState,
    token: &str,
) -> Result<WsAuth, (axum::http::StatusCode, String)> {
    let db = &state.db;
    use axum::http::StatusCode;

    // (public_key, approval_status, expires_at, scope, mini_app_channel_id)
    type WsSessionRow = (String, String, Option<i64>, String, Option<String>);

    // Try session table first.
    let row: Option<WsSessionRow> = sqlx::query_as(
        "SELECT s.public_key, u.approval_status, s.expires_at, s.scope, s.mini_app_channel_id
         FROM sessions s
         INNER JOIN users u ON s.public_key = u.public_key
         WHERE s.token = $1",
    )
    .bind(token)
    .fetch_optional(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    let (pk, approval_status, scope, mini_app_channel_id) =
        if let Some((pk, status, expires_at, scope, mini_app_channel_id)) = row {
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
                extend_session_if_due(db, token, exp).await;
            }
            if scope == "lobby" {
                return Err((StatusCode::FORBIDDEN, "lobby_scope_confined".to_string()));
            }
            if scope == "peer" {
                return Err((StatusCode::FORBIDDEN, "peer_scope_confined".to_string()));
            }
            (pk, status, scope, mini_app_channel_id)
        } else {
            // A `bot_tokens` lookup used to sit here, ahead of the farm
            // branch. It is gone: nothing ever wrote that table, and a
            // program arrives on the session path above like every other
            // identity (decisions.md, "A bot is a client like any other").
            //
            // Farm-issued token, verified against the farm pubkey exactly
            // as the HTTP path does — one function, so the two cannot
            // drift. This branch was missing entirely: on a farm-managed
            // hub the client authenticates at the farm, so *every* socket
            // it opened was refused while its HTTP calls worked. No
            // messages, no presence, no voice signalling, and no error
            // anywhere except a socket that never connected.
            if let Some((visitor_pk, _channel)) =
                crate::routes::alliances::resolve_visitor_token(db, token).await
            {
                // An alliance-voice visitor (alliances.md). The socket is the
                // only thing they are really here for — `voice_join`, the E2E
                // key offer, the speaking flag — and `dispatch_client_msg`
                // confines it to exactly that set.
                (
                    visitor_pk,
                    "approved".to_string(),
                    "alliance_voice".to_string(),
                    None,
                )
            } else if token.contains('.') {
                let pk = crate::auth::middleware::resolve_farm_token(state, token).await?;
                let status: Option<String> =
                    sqlx::query_scalar("SELECT approval_status FROM users WHERE public_key = $1")
                        .bind(&pk)
                        .fetch_optional(db)
                        .await
                        .map_err(|e| {
                            (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                        })?;
                (
                    pk,
                    status.unwrap_or_else(|| "approved".to_string()),
                    "member".to_string(),
                    None,
                )
            } else {
                return Err((
                    StatusCode::UNAUTHORIZED,
                    "Invalid or expired token".to_string(),
                ));
            }
        };

    if session_is_revoked(db, token, &pk).await? {
        return Err((StatusCode::UNAUTHORIZED, "Key has been revoked".to_string()));
    }

    // Approval gate. A visitor never reaches this as "pending": they have no
    // `users` row, so nothing about them is awaiting approval.
    if approval_status == "pending" {
        return Err((
            StatusCode::FORBIDDEN,
            "Account is pending admin approval".to_string(),
        ));
    }

    // Local ban check.
    if crate::routes::moderation::is_banned(db, &pk).await? {
        return Err((StatusCode::FORBIDDEN, "User is banned".to_string()));
    }

    Ok(WsAuth {
        public_key: pk,
        scope,
        mini_app_channel_id,
    })
}

/// Admit a brand-new user: set `users.is_member`, which is what gives them the
/// `builtin-everyone` floor (no `user_roles` row). The caller additionally
/// grants `builtin-owner` when this is the first user on the hub.
/// Returns an error only for genuine DB failures so callers can propagate it.
pub async fn admit_member(
    state: &std::sync::Arc<crate::state::AppState>,
    public_key: &str,
) -> Result<(), (StatusCode, String)> {
    let db = &state.db;
    // Every path that makes an identity a member comes through here, so the
    // raid switch is enforced once (Wavvon-server#316).
    crate::routes::lockdown::refuse_if_locked(db, public_key).await?;
    // Someone who left (DELETE /me) and comes back is a joiner again: 'left'
    // used to stick, refusing them certs and alliance voice and skipping the
    // approval queue on a hub that has one.
    sqlx::query(
        "UPDATE users SET is_member = TRUE, pow_cleared = FALSE,
            exit_kind = NULL, exit_at = NULL, exit_by = NULL,
            approval_status = CASE
                WHEN approval_status <> 'left' THEN approval_status
                WHEN (SELECT value FROM hub_settings WHERE key = 'require_approval') = 'true'
                    THEN 'pending'
                ELSE 'approved'
            END
         WHERE public_key = $1",
    )
    .bind(public_key)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    crate::routes::lockdown::after_join(state).await;
    crate::routes::banlist::raise_soft_flags(db, Some(public_key)).await;

    // The display name is usually still unset at first contact (the profile
    // is filled in afterwards), so it is best-effort.
    let display_name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
            .bind(public_key)
            .fetch_optional(db)
            .await
            .ok()
            .flatten();
    crate::apps::events::publish_hub_event(
        state,
        "member.joined",
        Some(public_key),
        Some(public_key),
        None,
        serde_json::json!({ "display_name": display_name }),
    )
    .await;
    Ok(())
}

pub fn unix_timestamp() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

pub fn unix_timestamp_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i64
}

/// Splits Unix seconds into UTC `(year, month, day, hour, minute, second)`
/// without pulling in chrono. Julian Day Number arithmetic, valid for dates
/// from 1970 onward.
pub fn civil_from_unix(secs: u64) -> (u64, u64, u64, u64, u64, u64) {
    let days = secs / 86400;
    let time_of_day = secs % 86400;

    let jdn = days + 2_440_588; // JDN of 1970-01-01
    let l = jdn + 68_569;
    let n = (4 * l) / 146_097;
    let l = l - (146_097 * n).div_ceil(4);
    let year_i = (4_000 * (l + 1)) / 1_461_001;
    let l = l - (1_461 * year_i) / 4 + 31;
    let month_i = (80 * l) / 2_447;
    let day = l - (2_447 * month_i) / 80;
    let l = month_i / 11;
    let month = month_i + 2 - 12 * l;
    let year = 100 * (n - 49) + year_i + l;

    (
        year,
        month,
        day,
        time_of_day / 3600,
        (time_of_day % 3600) / 60,
        time_of_day % 60,
    )
}

/// Converts a Unix timestamp (seconds) to a compact ISO-8601 string
/// (`YYYY-MM-DDTHH:MM:SSZ`). Used for badge payload timestamps.
pub fn iso_from_unix(secs: i64) -> String {
    // Negative input wraps, as it always has; callers pass real clock values.
    let (y, mo, d, h, mi, s) = civil_from_unix(secs as u64);
    format!("{y:04}-{mo:02}-{d:02}T{h:02}:{mi:02}:{s:02}Z")
}

/// Returns the current UTC time as a compact ISO-8601 string (`YYYY-MM-DDTHH:MM:SSZ`).
pub fn unix_timestamp_iso() -> String {
    iso_from_unix(unix_timestamp())
}

#[cfg(test)]
mod iso_tests {
    use super::*;

    #[test]
    fn iso_from_unix_pins_format() {
        let cases: [(i64, &str); 7] = [
            (0, "1970-01-01T00:00:00Z"),
            (86_399, "1970-01-01T23:59:59Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_700_000_000, "2023-11-14T22:13:20Z"),
            (1_709_251_199, "2024-02-29T23:59:59Z"),
            (1_709_251_200, "2024-03-01T00:00:00Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ];
        for (secs, want) in cases {
            assert_eq!(iso_from_unix(secs), want, "secs={secs}");
        }
    }
}
