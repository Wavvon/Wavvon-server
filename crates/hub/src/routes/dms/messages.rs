use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use uuid::Uuid;

/// How far a sender's clock may be from the hub's when it signs a plaintext DM.
const PLAINTEXT_CLOCK_SKEW_SECS: i64 = 300;

/// The oldest signed plaintext DM a hub still accepts from a peer: the outbox
/// retries an unreachable hub for a while, and a message older than this is a
/// replay rather than a late delivery.
const PLAINTEXT_MAX_AGE_SECS: i64 = 30 * 24 * 3600;

/// Someone with no home hub has no direct messages (home-hub.md, "DM
/// delivery"): what the sender is answered, and what a hub that holds no list
/// for the recipient answers a peer.
const NO_HOME_HUB: &str = "no_home_hub";

/// The longest sender name kept from another hub's delivery.
const SENDER_NAME_MAX_CHARS: usize = 64;

use crate::auth::middleware::{AuthUser, PeerHub};
use crate::routes::dm_models::*;
use crate::state::{AppState, DmEvent};

use super::devices::check_slot_coverage;
use super::keys::{check_envelope_shape, verify_envelope_sender, verify_tiered_signature};
use super::models::{
    ensure_user_stub, load_members, members_and_names, parse_dm_attachments, ConvMember,
    DmMessageRow,
};

macro_rules! dm_select {
    () => {
        "SELECT m.id, m.conversation_id, m.sender,
                COALESCE(NULLIF(u.display_name, ''), cm.display_name) AS sender_name,
                m.content, m.attachments, m.created_at,
                COALESCE(m.is_encrypted, FALSE) AS is_encrypted,
                m.ciphertext_json,
                EXISTS (
                    SELECT 1 FROM dm_outbox o
                    WHERE o.message_id = m.id AND NOT COALESCE(o.mirror, FALSE)
                    HAVING bool_and(o.bounced_at IS NOT NULL)
                ) AS delivery_failed
         FROM dm_messages m
         LEFT JOIN users u ON u.public_key = m.sender
         LEFT JOIN conversation_members cm
                ON cm.conversation_id = m.conversation_id AND cm.public_key = m.sender"
    };
}

/// The id is the sender's: signed in an encrypted message and in a signed
/// plaintext one.
pub async fn send_dm(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(conversation_id): Path<String>,
    Json(req): Json<SendDmRequest>,
) -> Result<(StatusCode, Json<DmMessageResponse>), (StatusCode, String)> {
    let id = match &req.encrypted_envelope {
        Some(env) => env.message_id.clone(),
        None => match &req.message_id {
            Some(id) if Uuid::parse_str(id).is_err() => {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "message_id must be a UUID".to_string(),
                ))
            }
            Some(id) => id.clone(),
            None => Uuid::new_v4().to_string(),
        },
    };
    let store = store_dm(state.clone(), user, conversation_id, req, id.clone());
    crate::idempotent::once(&state.sends, &id, store).await
}

async fn store_dm(
    state: Arc<AppState>,
    user: AuthUser,
    conversation_id: String,
    req: SendDmRequest,
    message_id: String,
) -> Result<(StatusCode, Json<DmMessageResponse>), (StatusCode, String)> {
    let members = load_members(&state, &conversation_id).await?;
    if !members.iter().any(|m| m.public_key == user.public_key) {
        return Err((
            StatusCode::FORBIDDEN,
            "Not a member of this conversation".to_string(),
        ));
    }

    // Federated-ban check: a federally banned user must not be able to send DMs
    // even when they hold an active session token obtained before the ban.
    if crate::routes::moderation::is_federated_banned(&state.db, &user.public_key).await? {
        return Err((StatusCode::FORBIDDEN, "Access denied".to_string()));
    }

    let stored = sqlx::query_as("SELECT sender, conversation_id FROM dm_messages WHERE id = $1")
        .bind(&message_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if crate::idempotent::is_repeat(stored, &user.public_key, &conversation_id)? {
        let row = sqlx::query_as::<_, DmMessageRow>(concat!(dm_select!(), " WHERE m.id = $1"))
            .bind(&message_id)
            .fetch_one(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        return Ok((StatusCode::CREATED, Json(dm_response(row))));
    }

    // 30 messages per 60 seconds per user
    {
        let mut map = state
            .rate_limiters
            .messages
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        let entry = map.entry(user.public_key.clone()).or_insert((0, now));
        if now.duration_since(entry.1) > std::time::Duration::from_secs(60) {
            *entry = (0, now);
        }
        if entry.0 >= 30 {
            return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited".to_string()));
        }
        entry.0 += 1;
    }

    // Block check: if any recipient has blocked the sender, return a success-shaped
    // response (200 OK with a placeholder) so the sender cannot detect the block.
    for m in &members {
        if m.public_key == user.public_key {
            continue;
        }
        if crate::routes::identity::is_dm_blocked(&state.db, &m.public_key, &user.public_key).await
        {
            // Return success-shaped 200; nothing is stored or broadcast.
            let now = crate::auth::handlers::unix_timestamp();
            return Ok((
                StatusCode::CREATED,
                Json(DmMessageResponse {
                    id: message_id,
                    conversation_id,
                    sender: user.public_key,
                    sender_name: None,
                    content: req.content,
                    created_at: now,
                    attachments: req.attachments,
                    delivery_failed: false,
                    is_encrypted: false,
                    encrypted_envelope: None,
                }),
            ));
        }
    }

    // Settled before anything is stored: a message that cannot reach its
    // recipient is refused, never kept as sent (#738, #753).
    let mut deliver_to: Vec<String> = Vec::new();
    for m in &members {
        if m.public_key == user.public_key {
            continue;
        }
        match route_to(&state, m).await? {
            Route::To(hubs) => deliver_to.extend(hubs),
            Route::NoHomeHub => {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    NO_HOME_HUB.to_string(),
                ))
            }
            Route::NoAddress => {
                return Err((
                    StatusCode::UNPROCESSABLE_ENTITY,
                    "Not sent: your home hub does not know where to reach this person. Open the message again from a hub you both use.".to_string(),
                ))
            }
        }
    }

    let conv_type: String = sqlx::query_scalar("SELECT conv_type FROM conversations WHERE id = $1")
        .bind(&conversation_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .ok_or((StatusCode::NOT_FOUND, "Conversation not found".to_string()))?;

    // Exactly one of content or encrypted_envelope.
    match (req.content.is_some(), req.encrypted_envelope.is_some()) {
        (false, false) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "One of content or encrypted_envelope is required".to_string(),
            ))
        }
        (true, true) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "Provide exactly one of content or encrypted_envelope".to_string(),
            ))
        }
        _ => {}
    }

    let is_encrypted = req.encrypted_envelope.is_some();

    // An encrypted message carries its attachments inside the ciphertext
    // (e2e-encryption.md, "Attachment encryption"). Any beside it would be
    // stored readable under a message the sender believes is private.
    if is_encrypted && !req.attachments.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "attachments_must_be_encrypted".to_string(),
        ));
    }

    // Same per-message attachment cap as channel messages.
    // Operator-configurable since 2026-08-21 (hub_settings
    // `max_attachment_bytes`); the old constant is now only the default.
    let cap = crate::routes::hub::read_attachment_cap(&state.db).await;
    let attach_total: u64 = req
        .attachments
        .iter()
        .map(|a| a.data_b64.len() as u64)
        .sum();
    if attach_total > cap {
        return Err((
            StatusCode::PAYLOAD_TOO_LARGE,
            format!("Attachments exceed {}MB cap", cap / 1024 / 1024),
        ));
    }

    if is_encrypted {
        let env = req.encrypted_envelope.as_ref().ok_or((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope missing".to_string(),
        ))?;

        // The same shape and signature checks every hub applies, then the
        // device-set check, which only a hub that knows the lists can make:
        // every live device of both sides has a slot or is one the sender
        // left out on purpose, or the sender refreshes its device lists and
        // seals again (409 devices_changed).
        check_envelope_shape(env, &conversation_id, &env.message_id)?;
        // A signer_cert verifies against the cert's subkey and returns its
        // master for the binding check; without one the signature is the
        // authenticated canonical identity's own.
        verify_envelope_sender(&state, env, &user.public_key, None).await?;
        check_slot_coverage(
            &state,
            env,
            &user.public_key,
            &members,
            &req.left_out_devices,
        )
        .await?;
    }

    let attachments_json = if req.attachments.is_empty() {
        None
    } else {
        Some(
            serde_json::to_string(&req.attachments)
                .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Encode: {e}")))?,
        )
    };

    // A signed plaintext DM carries the id and time its sender signed, and the
    // hub adopts both: they are what lets a receiving hub refuse a replay. A
    // signature without them is the v1 form, which covered neither, and is no
    // longer federated.
    let hub_now = crate::auth::handlers::unix_timestamp();
    let signs_plaintext = !is_encrypted && req.plaintext_signature.is_some();
    let now = match (signs_plaintext, &req.message_id, req.created_at) {
        (true, Some(_), Some(at)) => {
            if (at - hub_now).abs() > PLAINTEXT_CLOCK_SKEW_SECS {
                return Err((
                    StatusCode::BAD_REQUEST,
                    "This device's clock and the hub's do not agree. Check the time on the device, then try again.".to_string(),
                ));
            }
            at
        }
        (true, _, _) => {
            return Err((
                StatusCode::BAD_REQUEST,
                "a signed plaintext DM needs message_id and created_at (federated-dm v2)"
                    .to_string(),
            ))
        }
        (false, _, _) => hub_now,
    };

    if is_encrypted {
        let env = req.encrypted_envelope.as_ref().ok_or((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope missing".to_string(),
        ))?;
        let ciphertext_json = serde_json::to_string(env).map_err(|e| {
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                format!("Encode envelope: {e}"),
            )
        })?;
        let inserted = sqlx::query(
            "INSERT INTO dm_messages (id, conversation_id, sender, content, attachments, signature, created_at, is_encrypted, ciphertext_json)
             VALUES ($1, $2, $3, NULL, $4, NULL, $5, TRUE, $6)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&message_id)
        .bind(&conversation_id)
        .bind(&user.public_key)
        .bind(&attachments_json)
        .bind(now)
        .bind(&ciphertext_json)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
        .rows_affected();
        if inserted == 0 {
            return Err((StatusCode::CONFLICT, "id_taken".to_string()));
        }
    } else {
        let content = req.content.as_deref().unwrap_or("");

        // If the client supplied a plaintext signature, verify it now (before
        // storage) so we don't persist a message with a bad signature that would
        // be rejected by receiving hubs during federation.
        let plaintext_sig_hex: Option<String> = if let Some(ref sig_hex) = req.plaintext_signature {
            let member_keys: Vec<String> = members.iter().map(|m| m.public_key.clone()).collect();
            let signing_bytes = wavvon_identity::federated_plaintext_dm_v2_signing_bytes(
                &conversation_id,
                &conv_type,
                content,
                &message_id,
                now as u64,
                &member_keys,
            );
            // Tiered: a paired device holds its subkey and a cert, never the
            // canonical key the conversation knows it by.
            verify_tiered_signature(
                &state,
                &signing_bytes,
                sig_hex,
                req.plaintext_signer_cert.as_ref(),
                &user.public_key,
                "plaintext_signature",
                None,
            )
            .await?;
            Some(sig_hex.clone())
        } else {
            None
        };

        sqlx::query(
            "INSERT INTO dm_messages (id, conversation_id, sender, content, attachments, signature, created_at, is_encrypted, ciphertext_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, NULL)",
        )
        .bind(&message_id)
        .bind(&conversation_id)
        .bind(&user.public_key)
        .bind(content)
        .bind(&attachments_json)
        .bind(&plaintext_sig_hex)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    // Broadcast to local WS subscribers (other members on this same hub).
    let sender_name: Option<String> =
        sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
            .bind(&user.public_key)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?
            .flatten();

    // For encrypted messages, broadcast a placeholder so WS subscribers get
    // notified and know to re-fetch the full envelope via the HTTP API.
    let ws_content = if is_encrypted {
        "[encrypted]".to_string()
    } else {
        req.content.clone().unwrap_or_default()
    };

    let _ = state.dm_tx.send(DmEvent::Message {
        conversation_id: conversation_id.clone(),
        message_id: message_id.clone(),
        sender: user.public_key.clone(),
        sender_name: sender_name.clone(),
        content: ws_content,
        timestamp: now,
        from_session: Some(user.session.clone()),
    });
    crate::push::notify_dm(
        state.clone(),
        conversation_id.clone(),
        user.public_key.clone(),
        members.iter().map(|m| m.public_key.clone()).collect(),
    );

    // Every home hub of the recipient is tried, and one that takes it is
    // enough. When this hub is one of them the message has arrived already,
    // and the others only need a copy.
    let own_url = state.public_url().await;
    let own_url = own_url.trim_end_matches('/');
    let mut hubs: Vec<String> = Vec::new();
    for hub in &deliver_to {
        let hub = hub.trim_end_matches('/').to_string();
        if !hub.is_empty() && !hubs.contains(&hub) {
            hubs.push(hub);
        }
    }
    let arrived = !own_url.is_empty() && hubs.iter().any(|h| h == own_url);
    hubs.retain(|h| h != own_url);

    if !hubs.is_empty() {
        let envelope = FederatedDmRequest {
            message_id: message_id.clone(),
            conversation_id: conversation_id.clone(),
            conv_type: conv_type.clone(),
            sender: user.public_key.clone(),
            sender_name: sender_name.clone(),
            members: members.iter().map(|m| m.public_key.clone()).collect(),
            content: req.content.clone(),
            attachments: req.attachments.clone(),
            // Forward the sender's plaintext signature so receiving hubs can
            // verify it against the `sender` pubkey.  Encrypted-envelope DMs
            // carry their own per-envelope signature and don't need this field.
            signature: req.plaintext_signature.clone(),
            created_at: now,
            encrypted_envelope: req.encrypted_envelope.clone(),
            // Where a receiving hub that holds no control chain for the sender
            // can read it, to check the cert the message carries.
            sender_hub_url: Some(own_url.to_string()).filter(|u| !u.is_empty()),
            // Forward the cert-chained attribution proof (if any) so a
            // federated hub can verify a paired-device sender without a
            // session — see dm_models.rs::FederatedDmRequest::signer_cert.
            signer_cert: req
                .encrypted_envelope
                .as_ref()
                .and_then(|e| e.signer_cert.clone())
                .or_else(|| req.plaintext_signer_cert.clone()),
            mirror: arrived,
        };

        // Every row exists before the first attempt starts, so an early
        // success finds the others to turn into copies.
        for hub_url in &hubs {
            sqlx::query(
                "INSERT INTO dm_outbox
                 (message_id, recipient_hub_url, attempts, next_attempt_at, mirror)
                 VALUES ($1, $2, 0, $3, $4) ON CONFLICT (message_id, recipient_hub_url) DO NOTHING",
            )
            .bind(&message_id)
            .bind(hub_url)
            .bind(now)
            .bind(arrived)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }

        for hub_url in hubs {
            // Deliver in background so slow or unreachable peers do not stall
            // the response to the sender. The outbox entry above is the
            // durability guarantee; the retry worker will pick it up on failure.
            let bg_state = state.clone();
            let bg_env = envelope.clone();
            tokio::spawn(async move {
                let id = &bg_env.message_id;
                let settled = match deliver_federated_dm(&bg_state, &hub_url, &bg_env).await {
                    Ok(()) => crate::dm_worker::delivered(&bg_state, id, &hub_url).await,
                    Err(e) => {
                        tracing::warn!(
                            "DM {} to {hub_url} failed immediately, leaving in outbox for retry: {e}",
                            &id[..8],
                        );
                        sqlx::query(
                            "UPDATE dm_outbox SET attempts = 1, next_attempt_at = $1, last_error = $2
                             WHERE message_id = $3 AND recipient_hub_url = $4 AND attempts = 0",
                        )
                        .bind(now + 10)
                        .bind(&e)
                        .bind(id)
                        .bind(&hub_url)
                        .execute(&bg_state.db)
                        .await
                        .map(|_| ())
                    }
                };
                if let Err(e) = settled {
                    tracing::warn!("DM {} outbox row not updated: {e}", &id[..8]);
                }
            });
        }
    }

    // The sender's own other home hubs keep the message too, or a device of
    // theirs that reads from one of them never sees what its sibling sent.
    // A signed plaintext message as well (#703): it verifies there like any
    // other; only an unsigned one could not be accepted by another hub.
    if is_encrypted || signs_plaintext {
        queue_sender_mirrors(&state, &user.public_key, &message_id, now).await;
    }

    Ok((
        StatusCode::CREATED,
        Json(DmMessageResponse {
            id: message_id,
            conversation_id,
            sender: user.public_key,
            sender_name,
            content: req.content,
            created_at: now,
            attachments: req.attachments,
            delivery_failed: false,
            is_encrypted,
            encrypted_envelope: req.encrypted_envelope,
        }),
    ))
}

pub async fn list_dm_messages(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(conversation_id): Path<String>,
    Query(params): Query<crate::routes::chat_models::PaginationParams>,
) -> Result<Json<Vec<DmMessageResponse>>, (StatusCode, String)> {
    let is_member: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM conversation_members WHERE conversation_id = $1 AND public_key = $2",
    )
    .bind(&conversation_id)
    .bind(&user.public_key)
    .fetch_one(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    if is_member == 0 {
        return Err((
            StatusCode::FORBIDDEN,
            "Not a member of this conversation".to_string(),
        ));
    }

    // Same `cursor` + `limit` keyset the channel message list uses. Both
    // clients have been sending these two params all along; until 2026-08-08
    // this handler took no query params at all and returned the entire
    // conversation history on every open.
    let limit = params.limit.unwrap_or(50).clamp(1, 100);

    // Newest `limit` rows (optionally older than the cursor), then flipped
    // back to ascending — the clients render oldest-first and prepend when
    // paging backwards.
    let mut rows = sqlx::query_as::<_, DmMessageRow>(concat!(
        dm_select!(),
        " WHERE m.conversation_id = $1
           AND ($2::text IS NULL OR (m.created_at, m.seq) <
                ((SELECT created_at FROM dm_messages WHERE id = $2),
                 (SELECT seq FROM dm_messages WHERE id = $2)))
         ORDER BY m.created_at DESC, m.seq DESC
         LIMIT $3"
    ))
    .bind(&conversation_id)
    .bind(params.cursor.as_deref())
    .bind(limit)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    rows.reverse();

    Ok(Json(rows.into_iter().map(dm_response).collect()))
}

fn dm_response(r: DmMessageRow) -> DmMessageResponse {
    let encrypted_envelope = r
        .ciphertext_json
        .as_deref()
        .filter(|_| r.is_encrypted)
        .and_then(|s| serde_json::from_str::<wavvon_identity::DmEnvelopeV3>(s).ok());
    DmMessageResponse {
        id: r.id,
        conversation_id: r.conversation_id,
        sender: r.sender,
        sender_name: r.sender_name,
        content: r.content,
        created_at: r.created_at,
        attachments: parse_dm_attachments(r.attachments),
        delivery_failed: r.delivery_failed,
        is_encrypted: r.is_encrypted,
        encrypted_envelope,
    }
}

/// Hub-to-hub DM delivery endpoint.
///
/// Two-layer verification:
/// 1. `PeerHub` extractor (defense-in-depth): requires the bearer token to
///    belong to a key in the `peers` table.  This filters out most unauthorized
///    callers but is NOT the security boundary for sender-identity claims,
///    because `peers` rows can be inserted via the self-asserted `is_hub=true`
///    path in `/auth/verify`.
/// 2. Sender signature (the real boundary): for plaintext DMs, `req.signature`
///    must be a valid Ed25519 signature by `req.sender` over the canonical
///    signing bytes for the message.  An attacker who sets `sender=victim` but
///    does not hold victim's private key cannot produce a valid signature and
///    will be rejected with 401.  Encrypted-envelope DMs are authenticated by
///    their own per-envelope signatures (already verified here).
pub async fn receive_federated_dm(
    State(state): State<Arc<AppState>>,
    _peer: PeerHub,
    Json(req): Json<FederatedDmRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    // The id comes from another hub and ends up in `dm_outbox` via the mirror
    // queue; anything but a UUID has no business there.
    if Uuid::parse_str(&req.message_id).is_err() {
        return Err((
            StatusCode::BAD_REQUEST,
            "message_id must be a UUID".to_string(),
        ));
    }
    let now = crate::auth::handlers::unix_timestamp();

    // Idempotent: if we've already stored this message, succeed without double-broadcast.
    let exists: Option<String> = sqlx::query_scalar("SELECT id FROM dm_messages WHERE id = $1")
        .bind(&req.message_id)
        .fetch_optional(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if exists.is_some() {
        return Ok(StatusCode::OK);
    }

    // Auto-create the conversation on this hub if this is the first time we've seen it.
    let conv_exists: Option<String> =
        sqlx::query_scalar("SELECT id FROM conversations WHERE id = $1")
            .bind(&req.conversation_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

    // Direct messages are 1:1 only (decisions.md, "Direct messages are 1:1
    // only"): a group from an older hub is refused, never stored.
    if req.conv_type != "dm" || req.members.len() != 2 {
        return Err((
            StatusCode::BAD_REQUEST,
            "Only 1:1 direct messages are accepted".to_string(),
        ));
    }

    // Once this hub holds a roster, it is the roster: `req.members` is the
    // sending hub's to write, so trusting it let anyone who knew the id post
    // into the conversation (Wavvon-server#119).
    let stored: Vec<String> = sqlx::query_scalar(
        "SELECT public_key FROM conversation_members WHERE conversation_id = $1",
    )
    .bind(&req.conversation_id)
    .fetch_all(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    if conv_exists.is_none() && super::models::dm_id_mismatch(&req.conversation_id, &req.members) {
        return Err((
            StatusCode::BAD_REQUEST,
            "conversation_id does not belong to these members".to_string(),
        ));
    }
    let recipients: &[String] = if conv_exists.is_some() {
        if !stored.contains(&req.sender) {
            return Err((
                StatusCode::FORBIDDEN,
                "Sender is not a member of this conversation".to_string(),
            ));
        }
        &stored
    } else if req.members.contains(&req.sender) {
        &req.members
    } else {
        return Err((
            StatusCode::BAD_REQUEST,
            "A new conversation's members must include its sender".to_string(),
        ));
    };

    // Block check for federated inbound DM: if any local recipient has blocked the sender,
    // return 200 (success-shaped) so the sending hub cannot detect the block.
    for member_key in recipients {
        if member_key == &req.sender {
            continue;
        }
        if crate::routes::identity::is_dm_blocked(&state.db, member_key, &req.sender).await {
            return Ok(StatusCode::OK);
        }
    }

    let is_encrypted = req.encrypted_envelope.is_some();

    // Cleartext attachments beside an envelope are dropped, not refused: a
    // refusal would leave the sending hub's outbox retrying a row that can
    // never succeed. Fixed clients carry them inside the ciphertext.
    let attachments_json = if req.attachments.is_empty() || is_encrypted {
        None
    } else {
        serde_json::to_string(&req.attachments).ok()
    };

    // Every check runs before anything is stored: a refused request leaves no
    // conversation or member rows behind (#702).
    if is_encrypted {
        let env = req.encrypted_envelope.as_ref().ok_or((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope missing".to_string(),
        ))?;

        // Tiered verification, mirroring send_dm (docs/docs/decisions.md
        // "Paired-device DMs attribute to canonical via cert-chained
        // envelopes"). No signer_cert verifies against `req.sender`
        // directly — today's behavior, unchanged.
        check_envelope_shape(env, &req.conversation_id, &req.message_id)?;
        verify_envelope_sender(&state, env, &req.sender, req.sender_hub_url.as_deref()).await?;
    } else {
        let content = req.content.as_deref().unwrap_or("");

        // Require the sender to have signed the plaintext payload.
        // This is the cryptographic proof that the `sender` field is authentic:
        // an attacker setting sender=victim cannot produce victim's signature.
        // This check holds regardless of how the caller passed the PeerHub
        // extractor (including via the self-asserted is_hub=true path).
        let sig_hex = req.signature.as_deref().ok_or((
            StatusCode::BAD_REQUEST,
            "plaintext federated DM requires a sender signature".to_string(),
        ))?;
        // v2 binds the message id, its time and the member set, so a peer can
        // neither replay a message (its id is already here, ON CONFLICT below)
        // nor deliver it into a conversation its sender did not choose.
        let hub_now = crate::auth::handlers::unix_timestamp();
        if req.created_at > hub_now + PLAINTEXT_CLOCK_SKEW_SECS
            || req.created_at < hub_now - PLAINTEXT_MAX_AGE_SECS
        {
            return Err((
                StatusCode::BAD_REQUEST,
                "plaintext federated DM is outside the accepted time window".to_string(),
            ));
        }
        let signing_bytes = wavvon_identity::federated_plaintext_dm_v2_signing_bytes(
            &req.conversation_id,
            &req.conv_type,
            content,
            &req.message_id,
            req.created_at.max(0) as u64,
            &req.members,
        );
        // Tiered like the encrypted envelopes: a paired device signs with its
        // subkey, and the forwarded cert must chain it to the sender.
        verify_tiered_signature(
            &state,
            &signing_bytes,
            sig_hex,
            req.signer_cert.as_ref(),
            &req.sender,
            "sender",
            req.sender_hub_url.as_deref(),
        )
        .await
        .map_err(|(_, e)| (StatusCode::UNAUTHORIZED, e))?;
    }

    // A copy comes from a hub that accepted it, and may be here before the list.
    if !req.mirror {
        for member in recipients.iter().filter(|m| *m != &req.sender) {
            let hubs = home_hubs_held(&state, member).await?;
            if hubs.unwrap_or_default().is_empty() {
                return Err((StatusCode::UNPROCESSABLE_ENTITY, NO_HOME_HUB.to_string()));
            }
        }
    }

    if conv_exists.is_none() {
        // Federated delivery is at-least-once (the sender retries on failure),
        // so creation must be idempotent — a concurrent or repeated delivery
        // of the same conversation is a no-op, not an error.
        sqlx::query(
            "INSERT INTO conversations (id, conv_type, created_at) VALUES ($1, $2, $3)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&req.conversation_id)
        .bind(&req.conv_type)
        .bind(req.created_at)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;

        for member in &req.members {
            ensure_user_stub(&state.db, member, req.created_at).await?;
            sqlx::query(
                "INSERT INTO conversation_members
                 (conversation_id, public_key, joined_at, hub_url) VALUES ($1, $2, $3, NULL)
                 ON CONFLICT (conversation_id, public_key) DO NOTHING",
            )
            .bind(&req.conversation_id)
            .bind(member)
            .bind(req.created_at)
            .execute(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        }
    }

    ensure_user_stub(&state.db, &req.sender, req.created_at).await?;
    record_sender_hub(&state, &req).await?;
    let delivered_name: Option<String> = req
        .sender_name
        .as_deref()
        .map(|n| n.trim().chars().take(SENDER_NAME_MAX_CHARS).collect())
        .filter(|n: &String| !n.is_empty());
    if let Some(name) = &delivered_name {
        sqlx::query(
            "UPDATE conversation_members SET display_name = $1
             WHERE conversation_id = $2 AND public_key = $3",
        )
        .bind(name)
        .bind(&req.conversation_id)
        .bind(&req.sender)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    if is_encrypted {
        let env = req.encrypted_envelope.as_ref().ok_or((
            StatusCode::BAD_REQUEST,
            "encrypted_envelope missing".to_string(),
        ))?;
        let ciphertext_json = serde_json::to_string(env)
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("Encode: {e}")))?;
        sqlx::query(
            "INSERT INTO dm_messages (id, conversation_id, sender, content, attachments, signature, created_at, is_encrypted, ciphertext_json)
             VALUES ($1, $2, $3, NULL, $4, $5, $6, TRUE, $7)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&req.message_id)
        .bind(&req.conversation_id)
        .bind(&req.sender)
        .bind(&attachments_json)
        .bind(&req.signature)
        .bind(req.created_at)
        .bind(&ciphertext_json)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    } else {
        let content = req.content.as_deref().unwrap_or("");
        sqlx::query(
            "INSERT INTO dm_messages (id, conversation_id, sender, content, attachments, signature, created_at, is_encrypted, ciphertext_json)
             VALUES ($1, $2, $3, $4, $5, $6, $7, FALSE, NULL)
             ON CONFLICT (id) DO NOTHING",
        )
        .bind(&req.message_id)
        .bind(&req.conversation_id)
        .bind(&req.sender)
        .bind(content)
        .bind(&attachments_json)
        .bind(&req.signature)
        .bind(req.created_at)
        .execute(&state.db)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    }

    // Broadcast to any local members connected via WS. A conversation this
    // delivery created is announced first, as create_conversation does: a
    // connection drops the events of a conversation it does not know.
    if conv_exists.is_none() {
        let _ = state.dm_tx.send(DmEvent::MemberChanged {
            conversation_id: req.conversation_id.clone(),
            actor: req.sender.clone(),
            added: req.members.clone(),
            removed: vec![],
        });
    }
    let sender_name = members_and_names(&state.db, &req.conversation_id)
        .await
        .ok()
        .and_then(|(_, mut names)| names.remove(&req.sender));

    let ws_content = if is_encrypted {
        "[encrypted]".to_string()
    } else {
        req.content.clone().unwrap_or_default()
    };

    let _ = state.dm_tx.send(DmEvent::Message {
        conversation_id: req.conversation_id.clone(),
        message_id: req.message_id.clone(),
        sender: req.sender.clone(),
        sender_name,
        content: ws_content,
        // The stored time, not the arrival: a client knows a late copy of a
        // message already read by it.
        timestamp: req.created_at,
        from_session: None,
    });
    // A mirror copy was already pushed by the home hub that accepted it.
    if !req.mirror {
        crate::push::notify_dm(
            state.clone(),
            req.conversation_id.clone(),
            req.sender.clone(),
            recipients.to_vec(),
        );
    }

    // Step 2 of home-hub.md "DM delivery": this hub accepted the message, and
    // the recipient's *other* home hubs have to end up with it too, or a
    // client reading a different slot sees nothing. A copy is never copied
    // again — see FederatedDmRequest::mirror.
    if !req.mirror {
        queue_home_hub_mirrors(&state, &req, now).await;
    }

    Ok(StatusCode::OK)
}

/// Queue an inbox copy of `req` to every other home hub of every local
/// recipient.
///
/// Queued rather than sent: the outbox already has backoff, bounce and restart
/// survival, and "as soon as they're reachable" is the specified behaviour —
/// a peer that is down when the message lands still has to converge.
///
/// Best-effort by design. Failing to mirror must not fail the delivery that
/// already succeeded: the message is stored and the local recipient has it.
/// The master identity a roster pubkey belongs to, or `None` when this hub
/// cannot tell.
///
/// A home hub list is signed by, and stored under, the **master** key — which
/// is derived from the identity seed and is not the pubkey the roster knows
/// anyone by. The hub learns the link from a device cert: at auth
/// (`resolve_canonical_identity` writes `users.identity_id`) or when one is
/// registered. An identity that has never presented a cert — a single device
/// whose owner never named it — has no link here, and so no home hub list this
/// hub can find. That is a limit of what the hub knows, not of the mirroring:
/// it is the same condition under which a *sender's* hub declines to fan out.
pub(crate) async fn master_of(state: &AppState, member: &str) -> Option<String> {
    let from_users: Option<String> =
        sqlx::query_scalar("SELECT identity_id FROM users WHERE public_key = $1")
            .bind(member)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    if from_users.is_some() {
        return from_users;
    }
    // A cert registered without an auth that carried it still names the identity.
    sqlx::query_scalar("SELECT identity_id FROM subkey_certs WHERE subkey_pubkey = $1")
        .bind(member)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
}

/// The hubs a master designated, fetched from `hub_url` and verified against
/// the master's own signature. `None` when that hub holds no list; an error
/// when it cannot be asked or its answer does not verify.
pub(crate) async fn remote_home_hubs(
    state: &AppState,
    hub_url: &str,
    master: &str,
) -> anyhow::Result<Option<Vec<String>>> {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        let client = &state.federation_client;
        let Some(list) = client.get_designation(hub_url, master).await? else {
            return Ok(None);
        };
        let records = client.get_control(hub_url, master).await?;
        let chain = wavvon_identity::verify_control_chain(master, &records)
            .map_err(|e| anyhow::anyhow!("control chain: {e}"))?;
        anyhow::ensure!(
            list.identity_id == master && chain.verify_home_hub_list(&list).is_ok(),
            "the home hub list does not verify"
        );
        if let Err(e) = remember_home_hubs(state, master, &list.hubs).await {
            tracing::warn!("home hubs of a person met elsewhere could not be kept: {e}");
        }
        Ok(Some(list.hubs))
    })
    .await?
}

/// Kept so that the hub where someone was met can be down and their other home
/// hubs still be tried.
async fn remember_home_hubs(state: &AppState, master: &str, hubs: &[String]) -> anyhow::Result<()> {
    sqlx::query(
        "INSERT INTO met_home_hubs (identity_id, hubs_json, updated_at) VALUES ($1, $2, $3)
         ON CONFLICT (identity_id) DO UPDATE
            SET hubs_json = EXCLUDED.hubs_json, updated_at = EXCLUDED.updated_at",
    )
    .bind(master)
    .bind(serde_json::to_string(hubs)?)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&state.db)
    .await?;
    Ok(())
}

/// The home hubs `remember_home_hubs` last kept, empty when there are none.
pub(crate) async fn remembered_home_hubs(
    state: &AppState,
    master: &str,
) -> Result<Vec<String>, sqlx::Error> {
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM met_home_hubs WHERE identity_id = $1")
            .bind(master)
            .fetch_optional(&state.db)
            .await?;
    Ok(hubs_json
        .and_then(|j| serde_json::from_str(&j).ok())
        .unwrap_or_default())
}

/// `remote_home_hubs` for callers that only want a list when there is one.
pub(crate) async fn fetch_remote_designation(
    state: &AppState,
    hub_url: &str,
    master: &str,
) -> Option<Vec<String>> {
    remote_home_hubs(state, hub_url, master)
        .await
        .ok()
        .flatten()
}

/// Queue a copy of `message_id` to every other home hub of the **sender**:
/// the hub that accepts a message is the only one that has it, and the
/// sender's other devices may read from any hub on its list. Same outbox, same
/// one-hop rule (`mirror`) as the recipient side.
async fn queue_sender_mirrors(state: &AppState, sender: &str, message_id: &str, now: i64) {
    let Some(master) = master_of(state, sender).await else {
        return;
    };
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(&master)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let Some(hubs) = hubs_json.and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok()) else {
        return;
    };
    let own_url = state
        .canonical_url
        .read()
        .await
        .clone()
        .map(|u| u.trim_end_matches('/').to_string());
    for hub in hubs {
        let hub = hub.trim_end_matches('/').to_string();
        if hub.is_empty() || Some(&hub) == own_url.as_ref() {
            continue;
        }
        let queued = sqlx::query(
            "INSERT INTO dm_outbox
             (message_id, recipient_hub_url, attempts, next_attempt_at, mirror)
             VALUES ($1, $2, 0, $3, TRUE)
             ON CONFLICT (message_id, recipient_hub_url) DO NOTHING",
        )
        .bind(message_id)
        .bind(&hub)
        .bind(now)
        .execute(&state.db)
        .await;
        if let Err(e) = queued {
            tracing::warn!("DM mirror to the sender's hub {hub} could not be queued: {e}");
        }
    }
}

/// Where the sender lives, for looking up its devices and answering (#704). A
/// mirror passes on the address the forwarding hub had, so it only fills a gap
/// and never one for a person who is a member here (#738).
async fn record_sender_hub(
    state: &AppState,
    req: &FederatedDmRequest,
) -> Result<(), (StatusCode, String)> {
    let Some(url) = req.sender_hub_url.as_deref().filter(|u| !u.is_empty()) else {
        return Ok(());
    };
    sqlx::query(
        "UPDATE conversation_members SET hub_url = $3
          WHERE conversation_id = $1 AND public_key = $2
            AND (NOT $4 OR (hub_url IS NULL AND NOT EXISTS (
                SELECT 1 FROM users WHERE public_key = $2 AND is_member)))",
    )
    .bind(&req.conversation_id)
    .bind(&req.sender)
    .bind(url.trim_end_matches('/'))
    .bind(req.mirror)
    .execute(&state.db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(())
}

async fn queue_home_hub_mirrors(state: &AppState, req: &FederatedDmRequest, now: i64) {
    let own_url = state
        .canonical_url
        .read()
        .await
        .clone()
        .map(|u| u.trim_end_matches('/').to_string());

    let mut targets: Vec<String> = Vec::new();
    for member in &req.members {
        if member == &req.sender {
            continue;
        }
        let Some(master) = master_of(state, member).await else {
            continue;
        };

        let hubs_json: Option<String> = sqlx::query_scalar(
            "SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1",
        )
        .bind(&master)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten();

        let Some(hubs) = hubs_json.and_then(|j| serde_json::from_str::<Vec<String>>(&j).ok())
        else {
            continue;
        };

        for hub in hubs {
            let hub = hub.trim_end_matches('/').to_string();
            if hub.is_empty() || Some(&hub) == own_url.as_ref() || targets.contains(&hub) {
                continue;
            }
            targets.push(hub);
        }
    }

    for hub_url in targets {
        // ON CONFLICT DO NOTHING: the sender may already have delivered here
        // (it fans out to the whole list when it knows it), and a second
        // arrival is a no-op anyway.
        let queued = sqlx::query(
            "INSERT INTO dm_outbox
             (message_id, recipient_hub_url, attempts, next_attempt_at, mirror)
             VALUES ($1, $2, 0, $3, TRUE)
             ON CONFLICT (message_id, recipient_hub_url) DO NOTHING",
        )
        .bind(&req.message_id)
        .bind(&hub_url)
        .bind(now)
        .execute(&state.db)
        .await;
        if let Err(e) = queued {
            tracing::warn!("DM mirror to {hub_url} could not be queued: {e}");
        }
    }
}

/// Where a message for a member goes.
enum Route {
    To(Vec<String>),
    /// They chose no home hub, so they have no direct messages.
    NoHomeHub,
    /// Not a member here, and nobody said where they are.
    NoAddress,
}

/// The home hub list this hub holds for a member.
async fn home_hubs_held(
    state: &AppState,
    member: &str,
) -> Result<Option<Vec<String>>, (StatusCode, String)> {
    // The same resolver the mirror path uses. Someone met on another hub has
    // no link here; the key they are known by is their identity id.
    let identity_id = master_of(state, member)
        .await
        .unwrap_or_else(|| member.to_string());
    let hubs_json: Option<String> =
        sqlx::query_scalar("SELECT hubs_json FROM home_hub_designations WHERE identity_id = $1")
            .bind(&identity_id)
            .fetch_optional(&state.db)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(hubs_json.and_then(|j| serde_json::from_str(&j).ok()))
}

/// The list held here, else the one the hub where they were met holds, else
/// the last one it gave. With none, the message is queued for that hub: it
/// passes the message on to their home hubs, or refuses it if they have none.
async fn route_to(state: &AppState, m: &ConvMember) -> Result<Route, (StatusCode, String)> {
    let hubs = match (home_hubs_held(state, &m.public_key).await?, &m.hub_url) {
        (Some(hubs), _) => hubs,
        (None, Some(url)) => {
            let identity_id = master_of(state, &m.public_key)
                .await
                .unwrap_or_else(|| m.public_key.clone());
            match remote_home_hubs(state, url, &identity_id).await {
                Ok(list) => list.unwrap_or_default(),
                Err(e) => {
                    tracing::debug!("home hubs of a DM recipient unknown, {url} says: {e:#}");
                    let known = remembered_home_hubs(state, &identity_id)
                        .await
                        .map_err(|e| {
                            (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
                        })?;
                    if known.is_empty() {
                        vec![url.clone()]
                    } else {
                        known
                    }
                }
            }
        }
        (None, None) => {
            let local: Option<bool> =
                sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = $1")
                    .bind(&m.public_key)
                    .fetch_optional(&state.db)
                    .await
                    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
            if local != Some(true) {
                return Ok(Route::NoAddress);
            }
            vec![]
        }
    };
    Ok(if hubs.is_empty() {
        Route::NoHomeHub
    } else {
        Route::To(hubs)
    })
}

/// Public wrapper around `deliver_federated_dm` for the retry worker.
pub async fn deliver_federated_dm_public(
    state: &AppState,
    hub_url: &str,
    envelope: &FederatedDmRequest,
) -> Result<(), String> {
    deliver_federated_dm(state, hub_url, envelope).await
}

async fn deliver_federated_dm(
    state: &AppState,
    hub_url: &str,
    envelope: &FederatedDmRequest,
) -> Result<(), String> {
    let token = crate::federation::peer_token(state, hub_url)
        .await
        .ok_or_else(|| "authenticate: failed".to_string())?;

    let resp = state
        .federation_client
        .post_federated_dm(hub_url, &token, envelope)
        .await
        .map_err(|e| format!("deliver: {e}"))?;

    if resp.status() == reqwest::StatusCode::UNAUTHORIZED {
        // Our session there ended; the outbox retries with a fresh one.
        crate::federation::forget_peer_token(state, hub_url, &token).await;
    }
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(format!("remote hub returned {status}: {body}"));
    }
    Ok(())
}
