use std::sync::Arc;

use axum::extract::ws::Message;
use futures_util::SinkExt;
use rand::RngCore;

use crate::routes::chat_models::{VoiceParticipantInfo, WsClientMessage, WsServerMessage};
use crate::state::{AppState, PendingVoiceBind};

use crate::routes::ws::conn_state::{ConnState, DispatchResult};
use crate::routes::ws::voice::{
    apply_pending_voice_move_assignment, get_voice_participants, get_voice_roster,
    re_resolve_whisper_sessions, resolve_whisper_target_pubkeys, send_whisper_notification,
};

use super::{send_error, WsTx};

pub(in crate::routes::ws) async fn handle_voice_join(
    cs: &mut ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let (mut channel_id, device_record, device_chain) = match msg {
        WsClientMessage::VoiceJoin {
            channel_id,
            device_record,
            device_chain,
        } => (channel_id, device_record, device_chain),
        _ => return DispatchResult::Continue,
    };

    // The device record is checked before anything is touched, so a refused
    // join evicts and registers nothing.
    if let Some(record) = &device_record {
        if let Err(reason) = crate::routes::device_keys::verify_voice_record(
            state,
            record,
            &cs.public_key,
            device_chain.as_deref(),
        )
        .await
        {
            return send_error(ws_tx, "voice_join", reason).await;
        }
    }

    // Mini-app-scoped sessions (mini-apps.md "Scoped session token")
    // never had voice in scope — same block the now-deleted `/voice/ws`
    // endpoint enforced (voice-transport-v2.md), re-applied here since the
    // unified `voice_join` handler is now the only voice-join code path.
    if cs.is_mini_app {
        return send_error(
            ws_tx,
            "voice_join",
            "Mini-app sessions cannot join voice.".to_string(),
        )
        .await;
    }

    // An alliance-voice visitor was admitted to *one* shared channel
    // (alliances.md). The grant is a ticket to a room, not to the hub, so the
    // channel it named is re-checked here rather than trusted from the join —
    // otherwise a visitor could walk from the room they were invited into to
    // any other channel on this hub.
    if let Some(admitted) = cs.alliance_voice_channel.clone() {
        // Checked against the id as requested, before any later rewrite of
        // `channel_id` (temp/spawner rooms) can move the target.
        if channel_id != admitted {
            tracing::info!(
                visitor = %&cs.public_key[..16.min(cs.public_key.len())],
                requested = %channel_id,
                admitted = %admitted,
                "Alliance voice visitor tried to join a channel outside its grant"
            );
            return send_error(
                ws_tx,
                "voice_join",
                "This visit is scoped to one channel.".to_string(),
            )
            .await;
        }
    }

    // Hub-wide voice mute check.
    let is_hub_muted = crate::routes::moderation::is_voice_muted(&state.db, &cs.public_key)
        .await
        .unwrap_or(false);
    if is_hub_muted {
        return send_error(
            ws_tx,
            "voice_join",
            "You are voice-muted on this hub.".to_string(),
        )
        .await;
    }

    // Per-channel voice mute check.
    let is_ch_muted =
        crate::routes::moderation::is_channel_voice_muted(&state.db, &channel_id, &cs.public_key)
            .await
            .unwrap_or(false);
    if is_ch_muted {
        return send_error(
            ws_tx,
            "voice_join",
            "You are voice-muted in this channel.".to_string(),
        )
        .await;
    }

    // Voice admission gate (permissions.md §3, Voice). This used to ask for
    // MESSAGES_READ, which made voice admission *be* read admission: the only
    // way to keep someone out of a call was to hide the channel, and that took
    // the text with it. VOICE_JOIN is the separate question, and it is
    // independent in both directions -- a channel you may read but not join,
    // and a lobby you may join but not read.
    //
    // The exception is unchanged in shape: a voice-only presence grant
    // (events.md §7.4) covering this exact (pubkey, channel) pair means
    // somebody with the authority to move people put this one here, and that
    // move is the authorization. Still the single enforcement point that
    // bypasses the gate; the grant is never consulted anywhere else.
    match cs.channel_permissions(state, &channel_id).await {
        Ok(perms) if !perms.has(crate::permissions::VOICE_JOIN) => {
            let has_grant = state
                .staging_voice_grants
                .read()
                .await
                .get(&cs.public_key)
                .map(|grants| grants.contains(&channel_id))
                .unwrap_or(false);
            if !has_grant {
                return send_error(
                    ws_tx,
                    "voice_join",
                    "You do not have access to this channel.".to_string(),
                )
                .await;
            }
        }
        Err(_) => {
            return send_error(
                ws_tx,
                "voice_join",
                "Unable to verify channel access.".to_string(),
            )
            .await;
        }
        Ok(_) => {}
    }

    // events.md §7.5 (updated lifetime): a squad room linked to an event
    // whose `ends_at` has passed blocks *new* joins -- it never yanks anyone
    // already inside. Existing occupants keep talking; the room dies via
    // the ordinary temp-channel empty-GC once it drains, or is deleted
    // immediately if already empty by the reminder worker's sweep.
    let squad_room_event_ended: bool = sqlx::query_scalar::<_, bool>(
        "SELECT e.ends_at IS NOT NULL AND e.ends_at <= $2
         FROM channels c
         JOIN hub_events e ON e.id = c.event_id
         WHERE c.id = $1",
    )
    .bind(&channel_id)
    .bind(crate::auth::handlers::unix_timestamp())
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .unwrap_or(false);

    if squad_room_event_ended {
        return send_error(
            ws_tx,
            "voice_join",
            "This event has ended; its squad room no longer accepts new joins.".to_string(),
        )
        .await;
    }

    // Spawn-on-join (join-to-create temp voice channels,
    // temp-voice-channels.md §2): if the target is a spawner, create a
    // personal sibling room and join that instead. The read gate above
    // already ran against the spawner, and the sibling inherits the same
    // ancestor-chain cascade, so no further permission check is needed.
    let target_channel_type: Option<String> =
        sqlx::query_scalar("SELECT channel_type FROM channels WHERE id = $1")
            .bind(&channel_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();

    if target_channel_type.as_deref() == Some("spawner") {
        let joiner_display_name: Option<String> =
            sqlx::query_scalar("SELECT display_name FROM users WHERE public_key = $1")
                .bind(&cs.public_key)
                .fetch_optional(&state.db)
                .await
                .ok()
                .flatten();

        match crate::routes::channels::spawn_temp_channel(
            &state.db,
            &channel_id,
            &cs.public_key,
            joiner_display_name.as_deref(),
        )
        .await
        {
            Ok(spawned) => {
                channel_id = spawned.id;
                let json: std::sync::Arc<str> = std::sync::Arc::from(
                    serde_json::to_string(&WsServerMessage::ChannelsUpdated)
                        .unwrap()
                        .as_str(),
                );
                let _ = state
                    .chat_tx
                    .send((crate::routes::chat_models::ChatEvent::ChannelsUpdated, json));
            }
            Err((_, message)) => {
                return send_error(ws_tx, "voice_join", message).await;
            }
        }
    } else {
        // Rejoining an existing temp room cancels any pending GC timer
        // (temp-voice-channels.md §3). No-op for ordinary channels since
        // the WHERE clause only ever matches is_temporary rows.
        let _ = sqlx::query(
            "UPDATE channels SET empty_since = NULL WHERE id = $1 AND is_temporary = TRUE",
        )
        .bind(&channel_id)
        .execute(&state.db)
        .await;
    }

    // Voice lives in voice channels (decisions.md, "Voice lives in voice
    // channels"); a spawner has already been swapped for the voice room it
    // made, so `channel_id` names a voice channel or the join stops here.
    if target_channel_type.as_deref() != Some("spawner")
        && target_channel_type.as_deref() != Some("voice")
    {
        return send_error(
            ws_tx,
            "voice_join",
            "This channel has no voice. Join a voice channel instead.".to_string(),
        )
        .await;
    }

    // Talk-power check.
    let min_talk_power: i64 =
        sqlx::query_scalar("SELECT COALESCE(min_talk_power, 0) FROM channels WHERE id = $1")
            .bind(&channel_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .unwrap_or(0);
    let min_talk_power = if min_talk_power == 0 {
        sqlx::query_scalar::<_, i64>(
            "SELECT min_talk_power FROM channel_settings WHERE channel_id = $1",
        )
        .bind(&channel_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0)
    } else {
        min_talk_power
    };

    // Talk power gates **speaking**, not entering (permissions.md, "Talk power
    // is not this"). A member below the threshold joins and listens; their
    // datagrams are dropped at the relay until a moderator hands them the
    // floor. Refusing the join instead meant the quiet half of a moderated
    // channel could not even hear it, and `chat_models.rs` had documented the
    // other verb all along.
    //
    // Role priority no longer stands in: `talk_power.max(priority)` let one
    // number answer for two jobs, so raising someone's rank silently handed
    // them the floor in every threshold channel on the hub. The owner still
    // passes, but as the property they already are rather than as a large
    // number that happened to clear every threshold — `builtin-owner` is
    // seeded with no `talk_power` at all, so reading the column alone would
    // have silenced them in their own channel.
    let may_speak = if min_talk_power > 0 {
        let is_owner = crate::permissions::user_permissions(&state.db, &cs.public_key)
            .await
            .map(|p| p.is_owner)
            .unwrap_or(false);

        let user_talk_power: i64 = sqlx::query_scalar(
            "SELECT COALESCE(MAX(r.talk_power), 0)
             FROM roles r
             INNER JOIN member_roles ur ON r.id = ur.role_id
             WHERE ur.user_public_key = $1",
        )
        .bind(&cs.public_key)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .unwrap_or(0);

        is_owner || user_talk_power >= min_talk_power
    } else {
        true
    };

    // One voice session per identity. `voice_channels` and every pubkey-keyed
    // side table (sender ids, whisper defs, relay slot, last-active stamp) assume
    // a pubkey is in at most one room, but nothing enforced it: a second device
    // -- or a re-join whose predecessor never sent `voice_leave` -- left the
    // pubkey listed in both rooms at once. Latest join wins: tear down every
    // prior membership through the shared leave path so the old room roster, WT
    // session, zone positions, whisper session and staging grant all clear.
    // Placed after every gate above so a rejected join never evicts.
    let stale_channels: Vec<String> = {
        let vc = state.voice_channels.read().await;
        vc.iter()
            .filter(|(_, participants)| participants.contains_key(&cs.public_key))
            .map(|(ch, _)| ch.clone())
            .collect()
    };
    for stale in stale_channels {
        crate::routes::ws::connection::leave_voice(state, &cs.public_key, &stale).await;
    }

    // --- Token-gated voice session bind (voice-transport-v3.md) ---
    //
    // 1. Mint a 32-byte random single-use token.
    // 2. Store it in voice_pending_binds with a 30-second TTL.
    // 3. Return it in the voice_joined reply; the client sends it in
    //    `voice_rtc_offer`, which consumes it and binds the WebRTC session
    //    (`voice_rtc.rs`).
    //
    // Purge stale pending binds opportunistically (on each new mint).
    let voice_token: String = {
        let mut bytes = [0u8; 32];
        rand::thread_rng().fill_bytes(&mut bytes);
        hex::encode(bytes)
    };

    let now = std::time::Instant::now();
    let ttl = std::time::Duration::from_secs(30);

    {
        let mut binds = state.voice_pending_binds.write().await;
        // Purge expired entries before inserting.
        binds.retain(|_, v| v.expires_at > now);
        // Remove any prior pending bind for this pubkey (re-join race).
        binds.retain(|_, v| v.pubkey != cs.public_key);
        binds.insert(
            voice_token.clone(),
            PendingVoiceBind {
                channel_id: channel_id.clone(),
                pubkey: cs.public_key.clone(),
                expires_at: now + ttl,
            },
        );
    }

    // Register the pubkey in voice_channels (roster membership) with no
    // session bound yet — `voice_rtc.rs` fills it in once the client offers
    // its session with the token above; until then no audio is relayed to
    // it (the fan-out only ever sends to a `Some(connection)` slot).
    state
        .voice_channels
        .write()
        .await
        .entry(channel_id.clone())
        .or_default()
        .insert(cs.public_key.clone(), None);
    crate::routes::badge_defs::voice_joined(
        &state.db,
        &cs.public_key,
        crate::auth::handlers::unix_timestamp(),
    )
    .await;
    // Joining counts as activity for the AFK sweep — a joiner who never
    // speaks still gets the full timeout before being moved.
    state.voice_last_active.write().await.insert(
        cs.public_key.clone(),
        crate::auth::handlers::unix_timestamp(),
    );
    state
        .voice_relay_active
        .write()
        .await
        .insert(cs.public_key.clone());
    // The talk-power answer, computed above, parked where the relay can read
    // it without touching the database. A grant is the removal of this entry,
    // and the shared teardown drops it, so the floor lasts one session.
    {
        let mut blocked = state.voice_talk_blocked.write().await;
        if may_speak {
            blocked.remove(&cs.public_key);
        } else {
            blocked.insert(cs.public_key.clone());
        }
    }
    // A fresh join starts a fresh loss measurement: carrying a counter span
    // across sessions would report an old call's bad patch as this one's.
    state
        .voice_outbound_loss
        .write()
        .await
        .remove(&cs.public_key);

    cs.voice_channel = Some(channel_id.clone());

    // Room-only streams were hidden from this member until now; announce the
    // ones running in the room they just joined.
    {
        let shares = state.screen_shares.read().await;
        for ((ch, _), active) in shares.iter() {
            if ch != &channel_id {
                continue;
            }
            for (sid, meta) in &active.streams {
                let key = (ch.clone(), sid.clone());
                if !meta.room_only || cs.notified_streams.contains(&key) {
                    continue;
                }
                let started = WsServerMessage::ScreenShareStarted {
                    channel_id: ch.clone(),
                    stream_id: sid.clone(),
                    sharer_pubkey: meta.sharer_pubkey.clone(),
                    kind: meta.kind.clone(),
                    mime: meta.mime.clone(),
                    has_audio: meta.has_audio,
                };
                if let Ok(json) = serde_json::to_string(&started) {
                    let _ = ws_tx.send(Message::Text(json.into())).await;
                    cs.notified_streams.insert(key);
                }
            }
        }
    }

    let sender_id: u16 = {
        let mut counter = state.voice_next_sender_id.write().await;
        let c = counter.entry(channel_id.clone()).or_insert(0);
        let id = *c;
        *c = c.wrapping_add(1);
        id
    };
    state
        .voice_sender_ids
        .write()
        .await
        .entry(channel_id.clone())
        .or_default()
        .insert(cs.public_key.clone(), sender_id);
    {
        let mut records = state.voice_device_records.write().await;
        let mut chains = state.voice_device_chains.write().await;
        match &device_record {
            Some(r) => {
                records.insert(cs.public_key.clone(), r.clone());
                match &device_chain {
                    Some(c) => chains.insert(cs.public_key.clone(), c.clone()),
                    None => chains.remove(&cs.public_key),
                };
            }
            None => {
                records.remove(&cs.public_key);
                chains.remove(&cs.public_key);
            }
        }
    }

    let participants = get_voice_participants(state, &channel_id, Some(&cs.public_key)).await;

    let reply = WsServerMessage::VoiceJoined {
        channel_id: channel_id.clone(),
        sender_id,
        participants,
        voice_token,
        may_speak,
    };
    let json = serde_json::to_string(&reply).unwrap();
    let _ = ws_tx.send(Message::Text(json.into())).await;

    let (display_name, visiting_from) =
        crate::routes::ws::voice_identity(state, &cs.public_key).await;

    // An invisible joiner is announced to no one (decisions.md 2026-07-12:
    // shown offline to everyone else). Their own client already got the
    // VoiceJoined reply above, which includes their entry.
    if !crate::routes::users::is_invisible(&state.db, &cs.public_key).await {
        let _ = state.voice_event_tx.send((
            channel_id.clone(),
            WsServerMessage::VoiceParticipantJoined {
                channel_id: channel_id.clone(),
                participant: VoiceParticipantInfo {
                    public_key: cs.public_key.clone(),
                    display_name: display_name.clone(),
                    sender_id: Some(sender_id),
                    visiting_from,
                    muted: false,
                    deafened: false,
                    camera: false,
                    device_record: device_record.clone(),
                    device_chain: device_chain.clone(),
                },
            },
        ));
    }

    let roster = get_voice_roster(state, &channel_id).await;
    let _ = state.voice_event_tx.send((
        channel_id.clone(),
        WsServerMessage::VoiceRosterUpdate {
            channel_id: channel_id.clone(),
            participants: roster,
        },
    ));

    re_resolve_whisper_sessions(state).await;

    // V4 voice encryption: notify existing voice participants that a new
    // sender joined so they can forward their AES sender keys to it.
    {
        let existing_pubkeys: Vec<String> = {
            let vc = state.voice_channels.read().await;
            vc.get(&channel_id)
                .map(|m| {
                    m.keys()
                        .filter(|pk| *pk != &cs.public_key)
                        .cloned()
                        .collect()
                })
                .unwrap_or_default()
        };
        let req = WsServerMessage::VoiceKeyRequest {
            channel_id: channel_id.clone(),
            new_sender_id: sender_id,
            new_pubkey: cs.public_key.clone(),
            new_device_id: device_record.as_ref().map(|r| r.device_id.clone()),
        };
        for pk in &existing_pubkeys {
            state.send_to_user(pk, req.clone()).await;
        }
    }

    // Send current voice zone state snapshot to the joining participant.
    let zones_snapshot: Vec<crate::routes::chat_models::VoiceZoneSnapshot> = {
        let zones = state.voice_zones.read().await;
        zones
            .iter()
            .filter(|((ch, _), _)| ch == &channel_id)
            .map(
                |((_, zone_id), z)| crate::routes::chat_models::VoiceZoneSnapshot {
                    zone_id: zone_id.clone(),
                    name: z.name.clone(),
                    coordinate_system: z.coordinate_system.clone(),
                    attenuation: crate::routes::chat_models::AttenuationConfigMsg {
                        model: z.attenuation.model.clone(),
                        max_radius: z.attenuation.max_radius,
                        ref_dist: z.attenuation.ref_dist,
                        rolloff: z.attenuation.rolloff,
                    },
                    positions: z.positions.clone(),
                },
            )
            .collect()
    };
    if !zones_snapshot.is_empty() {
        let msg = WsServerMessage::VoiceZoneState {
            channel_id: channel_id.clone(),
            zones: zones_snapshot,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let _ = ws_tx.send(Message::Text(json.into())).await;
    }

    // Send video participants snapshot.
    let video_pubkeys: Vec<String> = {
        let vc = state.video_channels.read().await;
        vc.get(&channel_id)
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    };
    if !video_pubkeys.is_empty() {
        let msg = WsServerMessage::VideoParticipants {
            channel_id: channel_id.clone(),
            pubkeys: video_pubkeys,
        };
        let json = serde_json::to_string(&msg).unwrap();
        let _ = ws_tx.send(Message::Text(json.into())).await;
    }

    // Publish voice.joined audit event.
    {
        let state_c = state.clone();
        let pk = cs.public_key.clone();
        let ch = channel_id.clone();
        let dn = display_name;
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "voice.joined",
                Some(&pk),
                None,
                Some(&ch),
                serde_json::json!({ "display_name": dn }),
            )
            .await;
        });
    }

    // events.md §7.3: apply any queued voice-move assignment now that the
    // join has fully succeeded.
    apply_pending_voice_move_assignment(state, &cs.public_key, &channel_id).await;

    tracing::info!(
        "Voice join: {} in channel",
        &cs.public_key[..16.min(cs.public_key.len())]
    );
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_leave(
    cs: &mut ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let channel_id = match msg {
        WsClientMessage::VoiceLeave { channel_id } => channel_id,
        _ => return DispatchResult::Continue,
    };

    crate::routes::ws::connection::leave_voice(state, &cs.public_key, &channel_id).await;
    cs.voice_channel = None;

    {
        let state_c = state.clone();
        let pk = cs.public_key.clone();
        let ch = channel_id.clone();
        tokio::spawn(async move {
            crate::apps::events::publish_hub_event(
                &state_c,
                "voice.left",
                Some(&pk),
                None,
                Some(&ch),
                serde_json::json!({}),
            )
            .await;
        });
    }
    tracing::info!(
        "Voice leave: {}",
        &cs.public_key[..16.min(cs.public_key.len())]
    );
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_speaking(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, speaking) = match msg {
        WsClientMessage::VoiceSpeaking {
            channel_id,
            speaking,
        } => (channel_id, speaking),
        _ => return DispatchResult::Continue,
    };
    // Only a participant of that room speaks in it; the client names the
    // channel, and a non-participant could otherwise light up a speaking
    // indicator in any room.
    let in_room = state
        .voice_channels
        .read()
        .await
        .get(&channel_id)
        .is_some_and(|room| room.contains_key(&cs.public_key));
    if !in_room {
        return DispatchResult::Continue;
    }
    // Any speaking transition (start or stop) is activity for the AFK
    // sweep. Stamped before the invisibility gate below — invisible
    // participants talk too.
    state.voice_last_active.write().await.insert(
        cs.public_key.clone(),
        crate::auth::handlers::unix_timestamp(),
    );
    // A speaking indicator for a hidden participant would out them — same
    // gate as the join/leave broadcasts. Their audio still relays.
    if crate::routes::users::is_invisible(&state.db, &cs.public_key).await {
        return DispatchResult::Continue;
    }
    let _ = state.voice_event_tx.send((
        channel_id.clone(),
        WsServerMessage::VoiceParticipantSpeaking {
            channel_id,
            public_key: cs.public_key.clone(),
            speaking,
        },
    ));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_self_state(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let WsClientMessage::VoiceSelfState {
        channel_id,
        muted,
        deafened,
    } = msg
    else {
        return DispatchResult::Continue;
    };
    // Only a participant of that room reports a state in it, as for speaking.
    let in_room = state
        .voice_channels
        .read()
        .await
        .get(&channel_id)
        .is_some_and(|room| room.contains_key(&cs.public_key));
    if !in_room {
        return DispatchResult::Continue;
    }
    state
        .voice_self_state
        .write()
        .await
        .insert(cs.public_key.clone(), (muted, deafened));
    announce_self_state(state, channel_id, &cs.public_key).await;
    DispatchResult::Continue
}

/// Microphone, sound and camera of one participant, to whoever has the room
/// open.
async fn announce_self_state(state: &AppState, channel_id: String, public_key: &str) {
    // Same gate as speaking: an invisible participant is not announced.
    if crate::routes::users::is_invisible(&state.db, public_key).await {
        return;
    }
    let (muted, deafened) = state
        .voice_self_state
        .read()
        .await
        .get(public_key)
        .copied()
        .unwrap_or_default();
    let camera = state
        .video_channels
        .read()
        .await
        .get(&channel_id)
        .is_some_and(|on| on.contains(public_key));
    let _ = state.voice_event_tx.send((
        channel_id.clone(),
        WsServerMessage::VoiceParticipantSelfState {
            channel_id,
            public_key: public_key.to_string(),
            muted,
            deafened,
            camera,
        },
    ));
}

pub(in crate::routes::ws) async fn handle_voice_whisper_start(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let targets = match msg {
        WsClientMessage::VoiceWhisperStart { targets } => targets,
        _ => return DispatchResult::Continue,
    };

    let in_voice = {
        let vc = state.voice_channels.read().await;
        cs.voice_channel
            .as_ref()
            .and_then(|ch| vc.get(ch))
            .map(|participants| participants.contains_key(&cs.public_key))
            .unwrap_or(false)
    };
    if !in_voice {
        return DispatchResult::Continue;
    }

    state
        .whisper_target_defs
        .write()
        .await
        .insert(cs.public_key.clone(), targets.clone());

    // Resolve targets to pubkeys. "user" → the pubkey; "channel" → everyone
    // in that voice channel; "role" → every role member currently in voice.
    // This pubkey set drives both the notification delivery and the
    // relay's whisper routing (`voice_relay.rs`).
    let target_pks = resolve_whisper_target_pubkeys(state, &targets, &cs.public_key).await;
    state
        .whisper_target_pubkeys
        .write()
        .await
        .insert(cs.public_key.clone(), target_pks.clone());

    let target_pubkeys: Vec<String> = target_pks.into_iter().collect();
    send_whisper_notification(
        state,
        &cs.public_key,
        &cs.voice_channel.clone().unwrap_or_default(),
        true,
        target_pubkeys,
    );
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_whisper_stop(
    cs: &ConnState,
    state: &Arc<AppState>,
) -> DispatchResult {
    state
        .whisper_target_defs
        .write()
        .await
        .remove(&cs.public_key);
    let prev_pks = state
        .whisper_target_pubkeys
        .write()
        .await
        .remove(&cs.public_key);

    if let Some(prev_pks) = prev_pks {
        let target_pubkeys: Vec<String> = prev_pks.into_iter().collect();
        send_whisper_notification(
            state,
            &cs.public_key,
            &cs.voice_channel.clone().unwrap_or_default(),
            false,
            target_pubkeys,
        );
    }
    DispatchResult::Continue
}

/// Sender opts in or out of RECEIVING whispers (whisper.md). Only affects
/// resolution of the sender as a whisper *target* -- they can still start
/// whispers of their own while opted out. Re-resolves every active whisper
/// session afterward (same call used on voice join/leave) so an opt-out
/// immediately drops the sender from any live target set and an opt-back-in
/// immediately adds them back, without waiting for the whisperer to send a
/// fresh `voice_whisper_start`. `re_resolve_whisper_sessions` diffs the
/// resolved pubkey set against its previous value and pushes
/// `voice_whisper_stopped` to the opted-out pubkey (or `voice_whisper_started`
/// on opt-back-in) for every session it was a target of.
pub(in crate::routes::ws) async fn handle_voice_whisper_optout(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let enabled = match msg {
        WsClientMessage::VoiceWhisperOptout { enabled } => enabled,
        _ => return DispatchResult::Continue,
    };

    {
        let mut optouts = state.whisper_optouts.write().await;
        if enabled {
            optouts.insert(cs.public_key.clone());
        } else {
            optouts.remove(&cs.public_key);
        }
    }

    re_resolve_whisper_sessions(state).await;
    DispatchResult::Continue
}

/// Move primitive (events.md §7.1, §7.3, §7.4): the mover asks the hub to
/// move `target_pubkey` into `target_channel_id`. The hub never yanks the
/// target server-side — it pushes a `voice_move` control message and the
/// target's own client runs its normal leave-and-join.
///
/// Phase 2 additions over the Phase 1 primitive:
/// - Target **not in voice** + `event_id` present → the move is queued as an
///   `event_move_assignments` row instead of rejected (§7.3); with no
///   `event_id` the Phase 1 rejection still applies (no event context to
///   apply it against later).
/// - Target **lacks `MESSAGES_READ`** on the destination + `event_id`
///   present → a voice-only presence grant is created (§7.4) and the move
///   proceeds instead of being rejected; with no `event_id` the Phase 1
///   rejection still applies (a generic mod-tool move must not reveal a
///   hidden channel).
pub(in crate::routes::ws) async fn handle_voice_move(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let (target_pubkey, target_channel_id, event_id) = match msg {
        WsClientMessage::VoiceMove {
            target_pubkey,
            target_channel_id,
            event_id,
        } => (target_pubkey, target_channel_id, event_id),
        _ => return DispatchResult::Continue,
    };

    // Authorize the mover: VOICE_MOVE_MEMBERS resolved channel-scoped against the
    // destination channel.
    match crate::permissions::channel_permissions(&state.db, &cs.public_key, &target_channel_id)
        .await
    {
        Ok(perms) if perms.has(crate::permissions::VOICE_MOVE_MEMBERS) => {}
        Ok(_) => {
            return send_error(
                ws_tx,
                "voice_move",
                "You do not have permission to move members into this channel.",
            )
            .await;
        }
        Err(_) => {
            return send_error(ws_tx, "voice_move", "Unable to verify move permission.").await;
        }
    }

    // Destination must be a voice channel.
    let target_channel_name: Option<String> =
        sqlx::query_scalar("SELECT name FROM channels WHERE id = $1 AND channel_type = 'voice'")
            .bind(&target_channel_id)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
    let target_channel_name = match target_channel_name {
        Some(name) => name,
        None => {
            return send_error(ws_tx, "voice_move", "Target is not a voice channel.").await;
        }
    };

    // Resolve the target's current voice channel, if any.
    let source_channel_id = {
        let vc = state.voice_channels.read().await;
        vc.iter()
            .find(|(_, participants)| participants.contains_key(&target_pubkey))
            .map(|(channel_id, _)| channel_id.clone())
    };

    let source_channel_id = match source_channel_id {
        Some(ch) => ch,
        None => {
            // Target not in voice: with an event context, queue the
            // assignment (§7.3) for auto-application on their next voice
            // join instead of rejecting. No event context => Phase 1's
            // rejection still applies (there's no later trigger to apply
            // a bare, event-less move against).
            let Some(eid) = &event_id else {
                return send_error(ws_tx, "voice_move", "Target is not currently in voice.").await;
            };

            let now = crate::auth::handlers::unix_timestamp();
            let res = sqlx::query(
                "INSERT INTO event_move_assignments
                     (event_id, user_pubkey, target_channel_id, assigned_by, created_at)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (event_id, user_pubkey) DO UPDATE
                 SET target_channel_id = EXCLUDED.target_channel_id,
                     assigned_by = EXCLUDED.assigned_by,
                     created_at = EXCLUDED.created_at",
            )
            .bind(eid)
            .bind(&target_pubkey)
            .bind(&target_channel_id)
            .bind(&cs.public_key)
            .bind(now)
            .execute(&state.db)
            .await;

            if let Err(e) = res {
                return send_error(
                    ws_tx,
                    "voice_move",
                    format!("Unable to queue assignment: {e}"),
                )
                .await;
            }

            // No ack to the mover on success (mirrors the live-push path
            // below, which also replies only on error) — the staging panel
            // confirms via GET /events/:id/assignments.
            tracing::info!(
                "Voice move queued: {} assigned by {} -> channel {} (event {})",
                &target_pubkey[..16.min(target_pubkey.len())],
                &cs.public_key[..16.min(cs.public_key.len())],
                &target_channel_id[..8.min(target_channel_id.len())],
                eid
            );
            return DispatchResult::Continue;
        }
    };

    // Does the target already hold effective VOICE_JOIN on the destination?
    // Not asked in order to refuse -- the mover holding `move_members` on the
    // destination *is* the authorization (permissions.md §3, Voice). Asking
    // the target's own admission defeats the feature: the case a move exists
    // for is pulling in someone who does not hold the role yet.
    let target_can_join = match crate::permissions::channel_permissions(
        &state.db,
        &target_pubkey,
        &target_channel_id,
    )
    .await
    {
        Ok(perms) => perms.has(crate::permissions::VOICE_JOIN),
        Err(_) => {
            return send_error(
                ws_tx,
                "voice_move",
                "Unable to verify target's channel access.",
            )
            .await;
        }
    };

    if !target_can_join {
        // The voice-only presence grant **widens** here rather than shrinking
        // (permissions.md §3, Voice). It used to be minted only on the event
        // path, while a generic mod-tool move refused outright to avoid
        // revealing a hidden channel. With voice admission its own question,
        // that refusal was answering the wrong one: the target is not being
        // shown the channel, they are being put in the call, and a grant
        // carries exactly that and nothing else -- it is consulted at the
        // voice-join gate and nowhere else, so no text follows it.
        //
        // So it is now the single mechanism for "I am here because someone
        // with the authority put me here", minted on any move where the
        // target lacks VOICE_JOIN. Inserted BEFORE the push below so the
        // target's imminent join passes the gate.
        state
            .staging_voice_grants
            .write()
            .await
            .entry(target_pubkey.clone())
            .or_default()
            .insert(target_channel_id.clone());
    }

    // §7.2 consent model: auto-accept when the target has claimed a slot or
    // RSVP'd "going" on the driving event. A slot claim is stored as
    // status='going' + slot_id, so a plain status check covers both cases.
    // No event_id => auto: false.
    let auto = match &event_id {
        Some(eid) => sqlx::query_scalar::<_, bool>(
            "SELECT EXISTS(
                 SELECT 1 FROM event_rsvps
                 WHERE event_id = $1 AND user_pubkey = $2 AND status = 'going'
             )",
        )
        .bind(eid)
        .bind(&target_pubkey)
        .fetch_one(&state.db)
        .await
        .unwrap_or(false),
        None => false,
    };

    let push = WsServerMessage::VoiceMove {
        target_channel_id: target_channel_id.clone(),
        target_channel_name,
        source_channel_id: Some(source_channel_id),
        event_id: event_id.clone(),
        auto,
    };
    let ev = crate::routes::chat_models::ChatEvent::VoiceMove {
        to_pubkey: target_pubkey.clone(),
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&push).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));

    tracing::info!(
        "Voice move: {} requested by {} -> channel {}",
        &target_pubkey[..16.min(target_pubkey.len())],
        &cs.public_key[..16.min(cs.public_key.len())],
        &target_channel_id[..8.min(target_channel_id.len())]
    );
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_zone_create(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let (zone_id, name, coordinate_system, attenuation, auth_mode, session_id) = match msg {
        WsClientMessage::VoiceZoneCreate {
            zone_id,
            name,
            coordinate_system,
            attenuation,
            auth_mode,
            session_id,
        } => (
            zone_id,
            name,
            coordinate_system,
            attenuation,
            auth_mode,
            session_id,
        ),
        _ => return DispatchResult::Continue,
    };

    let ch_id = match cs.voice_channel.clone() {
        Some(ch) => ch,
        None => {
            return send_error(
                ws_tx,
                "voice_zone_create",
                "Must be in voice to create a zone.".to_string(),
            )
            .await;
        }
    };

    // Checked on the room, not the hub: a channel-level grant or deny of
    // channels.manage is what an admin set for this room.
    let can_create = crate::permissions::channel_permissions(&state.db, &cs.public_key, &ch_id)
        .await
        .map(|p| p.has(crate::permissions::CHANNELS_MANAGE))
        .unwrap_or(false);
    if !can_create {
        return send_error(
            ws_tx,
            "voice_zone_create",
            "Requires the channels.manage permission.".to_string(),
        )
        .await;
    }

    // `session_roster` was accepted here and then refused every position
    // update, so a zone created with it could never be used. Refuse it up
    // front until a session roster exists to check against.
    if !matches!(auth_mode.as_str(), "creator_only" | "any_channel_member") {
        return send_error(
            ws_tx,
            "voice_zone_create",
            format!("Unsupported zone auth_mode \"{auth_mode}\"."),
        )
        .await;
    }

    let zone = crate::state::VoiceZone {
        zone_id: zone_id.clone(),
        channel_id: ch_id.clone(),
        name: name.clone(),
        coordinate_system: coordinate_system.clone(),
        attenuation: crate::state::AttenuationConfig {
            model: attenuation.model.clone(),
            max_radius: attenuation.max_radius,
            ref_dist: attenuation.ref_dist,
            rolloff: attenuation.rolloff,
        },
        auth_mode: auth_mode.clone(),
        creator_pubkey: cs.public_key.clone(),
        session_id: session_id.clone(),
        positions: std::collections::HashMap::new(),
    };
    state
        .voice_zones
        .write()
        .await
        .insert((ch_id.clone(), zone_id.clone()), zone);

    let reply = WsServerMessage::VoiceZoneCreated {
        channel_id: ch_id.clone(),
        zone_id: zone_id.clone(),
        name: name.clone(),
        coordinate_system: coordinate_system.clone(),
        attenuation: attenuation.clone(),
    };
    let ev = crate::routes::chat_models::ChatEvent::VoiceZone {
        channel_id: ch_id.clone(),
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    tracing::info!(
        "Voice zone created: {} in channel {}",
        &zone_id[..8.min(zone_id.len())],
        &ch_id[..8.min(ch_id.len())]
    );
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_voice_zone_destroy(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let zone_id = match msg {
        WsClientMessage::VoiceZoneDestroy { zone_id } => zone_id,
        _ => return DispatchResult::Continue,
    };

    let ch_id = match cs.voice_channel.clone() {
        Some(ch) => ch,
        None => return DispatchResult::Continue,
    };

    let can_destroy = {
        let zones = state.voice_zones.read().await;
        zones
            .get(&(ch_id.clone(), zone_id.clone()))
            .map(|z| z.creator_pubkey == cs.public_key)
            .unwrap_or(false)
    };
    let can_destroy = can_destroy
        || crate::permissions::channel_permissions(&state.db, &cs.public_key, &ch_id)
            .await
            .map(|p| p.has(crate::permissions::CHANNELS_MANAGE))
            .unwrap_or(false);
    if !can_destroy {
        return DispatchResult::Continue;
    }

    state
        .voice_zones
        .write()
        .await
        .remove(&(ch_id.clone(), zone_id.clone()));

    let reply = WsServerMessage::VoiceZoneDestroyed {
        channel_id: ch_id.clone(),
        zone_id: zone_id.clone(),
    };
    let ev = crate::routes::chat_models::ChatEvent::VoiceZone {
        channel_id: ch_id.clone(),
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

/// A client moving smoothly sends at most ~30 updates a second; anything
/// faster is dropped rather than queued.
const MIN_POSITION_INTERVAL: std::time::Duration = std::time::Duration::from_millis(30);

pub(in crate::routes::ws) async fn handle_voice_position_update(
    cs: &mut ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let (zone_id, position) = match msg {
        WsClientMessage::VoicePositionUpdate { zone_id, position } => (zone_id, position),
        _ => return DispatchResult::Continue,
    };

    let ch_id = match cs.voice_channel.clone() {
        Some(ch) => ch,
        None => return DispatchResult::Continue,
    };

    if position.is_empty() || position.len() > 3 {
        return DispatchResult::Continue;
    }

    let now = std::time::Instant::now();
    if cs
        .last_position_update
        .is_some_and(|last| now.duration_since(last) < MIN_POSITION_INTERVAL)
    {
        return DispatchResult::Continue;
    }
    cs.last_position_update = Some(now);

    let refusal = {
        let zones = state.voice_zones.read().await;
        match zones.get(&(ch_id.clone(), zone_id.clone())) {
            None => Some("Unknown voice zone."),
            Some(z) if z.auth_mode == "creator_only" && z.creator_pubkey != cs.public_key => {
                Some("Only the zone creator can move in this zone.")
            }
            Some(_) => None,
        }
    };
    if let Some(message) = refusal {
        return send_error(ws_tx, "voice_position_update", message).await;
    }

    state
        .voice_zones
        .write()
        .await
        .entry((ch_id.clone(), zone_id.clone()))
        .and_modify(|z| {
            z.positions.insert(cs.public_key.clone(), position.clone());
        });

    let reply = WsServerMessage::VoicePositionUpdated {
        channel_id: ch_id.clone(),
        zone_id: zone_id.clone(),
        pubkey: cs.public_key.clone(),
        position: position.clone(),
    };
    let ev = crate::routes::chat_models::ChatEvent::VoiceZone {
        channel_id: ch_id.clone(),
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_video_enable(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let channel_id = match msg {
        WsClientMessage::VideoEnable { channel_id } => channel_id,
        _ => return DispatchResult::Continue,
    };

    let in_voice = state
        .voice_channels
        .read()
        .await
        .get(&channel_id)
        .map(|c| c.contains_key(&cs.public_key))
        .unwrap_or(false);
    if !in_voice {
        return send_error(
            ws_tx,
            "video_enable",
            "Must be in voice to enable video.".to_string(),
        )
        .await;
    }

    // Being in the call is not enough: the camera is its own grant (#277).
    let may_camera = match cs.channel_permissions(state, &channel_id).await {
        Ok(perms) => perms.has(crate::permissions::VOICE_CAMERA),
        Err(_) => false,
    };
    if !may_camera {
        return send_error(
            ws_tx,
            "video_enable",
            "You cannot turn a camera on in this channel.".to_string(),
        )
        .await;
    }

    state
        .video_channels
        .write()
        .await
        .entry(channel_id.clone())
        .or_default()
        .insert(cs.public_key.clone());

    announce_self_state(state, channel_id.clone(), &cs.public_key).await;
    let reply = WsServerMessage::VideoParticipantEnabled {
        channel_id: channel_id.clone(),
        pubkey: cs.public_key.clone(),
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_video_disable(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let channel_id = match msg {
        WsClientMessage::VideoDisable { channel_id } => channel_id,
        _ => return DispatchResult::Continue,
    };

    {
        let mut vc = state.video_channels.write().await;
        if let Some(set) = vc.get_mut(&channel_id) {
            set.remove(&cs.public_key);
            if set.is_empty() {
                vc.remove(&channel_id);
            }
        }
    }

    announce_self_state(state, channel_id.clone(), &cs.public_key).await;
    let reply = WsServerMessage::VideoParticipantDisabled {
        channel_id: channel_id.clone(),
        pubkey: cs.public_key.clone(),
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

/// Who has the camera on, in WebRTC signaling between `from` and `to`.
#[derive(Clone, Copy)]
enum CameraOn {
    Sender,
    Target,
    Either,
}

/// Video signaling is relayed only between two members of the channel's voice
/// session, and only when the side that sends video has turned its camera on
/// there, which `video_enable` gates on `voice.camera`. Without this, anyone
/// could push video into a call, and ICE candidates (every participant's IP
/// addresses) reached people who were not in it.
async fn may_signal_video(
    state: &AppState,
    channel_id: &str,
    from: &str,
    to: &str,
    camera: CameraOn,
) -> bool {
    let both_in_voice = state
        .voice_channels
        .read()
        .await
        .get(channel_id)
        .is_some_and(|c| c.contains_key(from) && c.contains_key(to));
    if !both_in_voice {
        return false;
    }
    let video = state.video_channels.read().await;
    let on = |k: &str| video.get(channel_id).is_some_and(|s| s.contains(k));
    match camera {
        CameraOn::Sender => on(from),
        CameraOn::Target => on(to),
        CameraOn::Either => on(from) || on(to),
    }
}

pub(in crate::routes::ws) async fn handle_video_request(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let WsClientMessage::VideoRequest {
        channel_id,
        to_pubkey,
        watch,
    } = msg
    else {
        return DispatchResult::Continue;
    };
    if !may_signal_video(
        state,
        &channel_id,
        &cs.public_key,
        &to_pubkey,
        CameraOn::Target,
    )
    .await
    {
        return DispatchResult::Continue;
    }
    let reply = WsServerMessage::VideoRequestIn {
        channel_id: channel_id.clone(),
        from_pubkey: cs.public_key.clone(),
        to_pubkey,
        watch,
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_video_offer(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, to_pubkey, sdp) = match msg {
        WsClientMessage::VideoOffer {
            channel_id,
            to_pubkey,
            sdp,
        } => (channel_id, to_pubkey, sdp),
        _ => return DispatchResult::Continue,
    };
    if !may_signal_video(
        state,
        &channel_id,
        &cs.public_key,
        &to_pubkey,
        CameraOn::Sender,
    )
    .await
    {
        return DispatchResult::Continue;
    }
    let reply = WsServerMessage::VideoOfferIn {
        channel_id: channel_id.clone(),
        from_pubkey: cs.public_key.clone(),
        to_pubkey: to_pubkey.clone(),
        sdp,
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_video_answer(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, to_pubkey, sdp) = match msg {
        WsClientMessage::VideoAnswer {
            channel_id,
            to_pubkey,
            sdp,
        } => (channel_id, to_pubkey, sdp),
        _ => return DispatchResult::Continue,
    };
    if !may_signal_video(
        state,
        &channel_id,
        &cs.public_key,
        &to_pubkey,
        CameraOn::Target,
    )
    .await
    {
        return DispatchResult::Continue;
    }
    let reply = WsServerMessage::VideoAnswerIn {
        channel_id: channel_id.clone(),
        from_pubkey: cs.public_key.clone(),
        to_pubkey: to_pubkey.clone(),
        sdp,
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

pub(in crate::routes::ws) async fn handle_video_ice(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, to_pubkey, candidate) = match msg {
        WsClientMessage::VideoIce {
            channel_id,
            to_pubkey,
            candidate,
        } => (channel_id, to_pubkey, candidate),
        _ => return DispatchResult::Continue,
    };
    if !may_signal_video(
        state,
        &channel_id,
        &cs.public_key,
        &to_pubkey,
        CameraOn::Either,
    )
    .await
    {
        return DispatchResult::Continue;
    }
    let reply = WsServerMessage::VideoIceIn {
        channel_id: channel_id.clone(),
        from_pubkey: cs.public_key.clone(),
        to_pubkey: to_pubkey.clone(),
        candidate,
    };
    let ev = crate::routes::chat_models::ChatEvent::Video { channel_id };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&reply).unwrap().as_str());
    let _ = state.chat_tx.send((ev, json));
    DispatchResult::Continue
}

/// V4 voice encryption: forward an AES sender-key bundle to each named
/// recipient.  The hub never inspects the ciphertext — it only routes the
/// bundle from sender to the recipient's WS connection via `ws_key_senders`.
pub(in crate::routes::ws) async fn handle_voice_key_offer(
    cs: &ConnState,
    state: &Arc<AppState>,
    msg: WsClientMessage,
) -> DispatchResult {
    let (channel_id, bundles) = match msg {
        WsClientMessage::VoiceKeyOffer {
            channel_id,
            bundles,
        } => (channel_id, bundles),
        _ => return DispatchResult::Continue,
    };

    // A key is for the people in the call, from someone in it. Without this
    // anyone could queue bundles into any member's socket.
    let Some(sender_record) = state
        .voice_device_records
        .read()
        .await
        .get(&cs.public_key)
        .cloned()
    else {
        // A keyless join has no device to wrap from.
        return DispatchResult::Continue;
    };
    let (from_sender_id, in_call) = {
        let ids = state.voice_sender_ids.read().await;
        let Some(room) = ids.get(&channel_id) else {
            return DispatchResult::Continue;
        };
        let Some(id) = room.get(&cs.public_key).copied() else {
            return DispatchResult::Continue;
        };
        (
            id,
            room.keys()
                .cloned()
                .collect::<std::collections::HashSet<_>>(),
        )
    };

    for bundle in bundles.into_iter().take(in_call.len()) {
        if !in_call.contains(&bundle.recipient_pubkey) {
            continue;
        }
        // Only to the device the recipient joined with: a wrap to any other
        // device could not be opened, and a mismatch means the sender holds a
        // stale roster.
        let joined_device = state
            .voice_device_records
            .read()
            .await
            .get(&bundle.recipient_pubkey)
            .map(|r| r.device_id.clone());
        if joined_device.as_deref() != Some(bundle.recipient_device_id.as_str()) {
            continue;
        }
        let delivery = WsServerMessage::VoiceKeyReceived {
            channel_id: channel_id.clone(),
            from_sender_id,
            from_pubkey: cs.public_key.clone(),
            sender_device_id: sender_record.device_id.clone(),
            recipient_device_id: bundle.recipient_device_id,
            ciphertext_hex: bundle.ciphertext_hex,
            nonce_hex: bundle.nonce_hex,
        };
        // Every session that pubkey has open: the hub cannot tell which
        // socket is the one in voice. Unknown recipients are silently
        // dropped — not an error.
        state.send_to_user(&bundle.recipient_pubkey, delivery).await;
    }
    DispatchResult::Continue
}

/// `voice_rtc_offer`: binds the WebRTC transport for the session minted by
/// `voice_join` (voice-transport-v3.md). The token is single-use and must
/// belong to this connection's identity; the answer goes back on this socket.
pub(in crate::routes::ws) async fn handle_voice_rtc_offer(
    cs: &ConnState,
    state: &Arc<AppState>,
    ws_tx: &mut WsTx,
    msg: WsClientMessage,
) -> DispatchResult {
    let WsClientMessage::VoiceRtcOffer { token, sdp } = msg else {
        return DispatchResult::Continue;
    };
    let Some(rtc) = state.voice_rtc.get() else {
        return send_error(
            ws_tx,
            "voice_rtc_offer",
            "Voice over WebRTC is not available on this hub.",
        )
        .await;
    };
    let Some(bind) = crate::voice_relay::take_bind(state, &token).await else {
        return send_error(
            ws_tx,
            "voice_rtc_offer",
            "Unknown, used or expired voice token.",
        )
        .await;
    };
    if bind.pubkey != cs.public_key {
        return send_error(
            ws_tx,
            "voice_rtc_offer",
            "This voice token belongs to another member.",
        )
        .await;
    }
    match rtc.answer(bind, sdp).await {
        Ok(sdp) => {
            let reply = WsServerMessage::VoiceRtcAnswer { sdp };
            let _ = ws_tx
                .send(Message::Text(serde_json::to_string(&reply).unwrap().into()))
                .await;
            DispatchResult::Continue
        }
        Err(e) => send_error(ws_tx, "voice_rtc_offer", e).await,
    }
}
