//! The end of a membership, by choice or not (decisions.md, "Leaving a hub,
//! by choice or not, leaves only the record behind"). Leaving (`DELETE /me`),
//! a hub kick and a ban all come through here and clean up the same way; only
//! the event they publish, and the ban row a ban adds, differ.
//!
//! What stays: the `users` row with its display name (it anchors bans and
//! attributes what the person wrote), messages, posts, replies, poll votes,
//! the audit log, and badges kept for good. Everything else the hub held for
//! them goes.

use axum::http::StatusCode;

use crate::recovery_way_back as way_back;
use crate::state::AppState;

/// How a membership ended, as recorded in `users.exit_kind`.
#[derive(Clone, Copy)]
pub enum Exit {
    Left,
    Kicked,
    Banned,
}

impl Exit {
    fn as_str(self) -> &'static str {
        match self {
            Exit::Left => "left",
            Exit::Kicked => "kicked",
            Exit::Banned => "banned",
        }
    }
}

/// The database half, which needs no running hub: the CLI's ban calls it
/// directly. `master` is the identity's master key when known, for the
/// home-hub services keyed by it.
pub async fn end_membership_records(
    db: &sqlx::PgPool,
    target: &str,
    master: Option<&str>,
    exit: Exit,
    by: Option<&str>,
) -> Result<(), sqlx::Error> {
    let now = crate::auth::handlers::unix_timestamp();
    let keys: Vec<&str> = std::iter::once(target).chain(master).collect();
    let protocol = |(_, m): (StatusCode, String)| sqlx::Error::Protocol(m);
    let kept = way_back::keep_all(db, &keys).await.map_err(protocol)?;
    let mut tx = db.begin().await?;

    // 'left' makes a return a fresh join: approval again where the hub has it.
    sqlx::query(
        "UPDATE users SET
            avatar = NULL, bio = NULL, pronouns = NULL, interests = NULL,
            status_message = NULL, activities = NULL, accent_color = NULL,
            cover = NULL, favorite_hubs = NULL, show_hubs = NULL, hidden_badges = NULL,
            widget_hidden = FALSE, birthday = NULL,
            name_color = NULL, presence_status = NULL, presence_custom = NULL,
            crest_hub_url = NULL, crest_level = NULL, crest_checked_at = NULL,
            crest_verified = FALSE,
            approval_status = 'left', is_member = FALSE, bound_invite_seat = FALSE,
            exit_kind = $2, exit_at = $3, exit_by = $4
         WHERE public_key = $1",
    )
    .bind(target)
    .bind(exit.as_str())
    .bind(now)
    .bind(by)
    .execute(&mut *tx)
    .await?;

    // The role made for a program goes with it, unless someone else was given
    // it since: then it stays, an ordinary role nobody's program owns.
    let program_role: Option<String> =
        sqlx::query_scalar("SELECT role_id FROM app_roles WHERE app_pubkey = $1")
            .bind(target)
            .fetch_optional(&mut *tx)
            .await?;

    for sql in [
        "DELETE FROM admission_rejections WHERE pubkey = $1",
        "DELETE FROM user_roles WHERE user_public_key = $1",
        "DELETE FROM survey_granted_roles WHERE user_public_key = $1",
        "DELETE FROM channel_visibility WHERE user_public_key = $1",
        "DELETE FROM allied_channel_visibility WHERE user_public_key = $1",
        "DELETE FROM allied_notifications WHERE recipient = $1",
        "DELETE FROM alliance_role_holders WHERE user_public_key = $1",
        "DELETE FROM sessions WHERE public_key = $1",
        "DELETE FROM push_subscriptions WHERE user_pubkey = $1",
        "DELETE FROM notifications WHERE recipient = $1",
        "DELETE FROM event_rsvps WHERE user_pubkey = $1",
        "DELETE FROM event_move_assignments WHERE user_pubkey = $1",
        "DELETE FROM raise_hand_requests WHERE pubkey = $1",
        "DELETE FROM app_commands WHERE pubkey = $1",
        "DELETE FROM app_subscriptions WHERE app_pubkey = $1",
        "DELETE FROM app_needs WHERE app_pubkey = $1",
        "DELETE FROM app_roles WHERE app_pubkey = $1",
        "DELETE FROM app_profiles WHERE pubkey = $1",
        "DELETE FROM webhooks WHERE created_by_pubkey = $1",
        "DELETE FROM outgoing_webhooks WHERE created_by_pubkey = $1",
    ] {
        sqlx::query(sql).bind(target).execute(&mut *tx).await?;
    }

    if let Some(role_id) = program_role {
        let others: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM user_roles WHERE role_id = $1)")
                .bind(&role_id)
                .fetch_one(&mut *tx)
                .await?;
        if !others {
            crate::routes::roles::delete_role_rows(&mut tx, &role_id).await?;
        }
    }

    // Home-hub services: a hub that ended the membership is no home.
    for sql in [
        "DELETE FROM prefs_blobs WHERE identity_id = ANY($1)",
        "DELETE FROM home_hub_designations WHERE identity_id = ANY($1)",
        "DELETE FROM pairing_history WHERE pairing_token IN
            (SELECT pairing_token FROM pairing_offers WHERE identity_id = ANY($1))",
        "DELETE FROM pairing_offers WHERE identity_id = ANY($1)",
        "DELETE FROM device_keys WHERE identity_id = ANY($1)",
        "DELETE FROM device_retirements WHERE identity_id = ANY($1)",
        "DELETE FROM controller_candidates WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_phrase_keys WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_policies WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_passkey_registrations WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_friend_guardians WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_approval_requests WHERE friend_id = ANY($1)",
    ] {
        sqlx::query(sql).bind(&keys).execute(&mut *tx).await?;
    }
    // What a recovery needs stays for the
    // 30 days of a way back, and the recovery worker clears it after.
    let gone: Vec<&str> = keys
        .iter()
        .copied()
        .filter(|k| !kept.contains(&k.to_string()))
        .collect();
    for sql in [
        "DELETE FROM identity_control WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_proofs WHERE request_hash IN
            (SELECT request_hash FROM recovery_requests WHERE identity_id = ANY($1))",
        "DELETE FROM recovery_vouches WHERE request_hash IN
            (SELECT request_hash FROM recovery_requests WHERE identity_id = ANY($1))",
        "DELETE FROM recovery_cancels WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_requests WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_totp_attempts WHERE request_hash NOT IN
            (SELECT request_hash FROM recovery_requests)",
        "DELETE FROM recovery_admin_decisions WHERE request_hash NOT IN
            (SELECT request_hash FROM recovery_requests)",
        "DELETE FROM recovery_totp WHERE identity_id = ANY($1)",
        "DELETE FROM recovery_passkeys WHERE identity_id = ANY($1)",
    ] {
        sqlx::query(sql).bind(&gone).execute(&mut *tx).await?;
    }

    tx.commit().await?;
    for id in &kept {
        crate::identity_recovery::void_stale(db, id, None)
            .await
            .map_err(protocol)?;
    }
    crate::routes::certs::revoke_issuances(db, target, now).await
}

/// Ends `target`'s membership on a running hub: the records above, the
/// standing-revoked certificate for pull-path verifiers, and
/// every open socket (voice, screen share and stage go with it). The caller
/// publishes its own event (`member.left`, `member.kicked`, `member.banned`).
pub async fn end_membership(
    state: &AppState,
    target: &str,
    exit: Exit,
    by: Option<&str>,
) -> Result<(), (StatusCode, String)> {
    let db_err = |e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"));
    if crate::allied::members::is_visitor(state, target).await? {
        sqlx::query("DELETE FROM sessions WHERE public_key = $1")
            .bind(target)
            .execute(&state.db)
            .await
            .map_err(db_err)?;
        state.close_sessions_of(target).await;
        crate::allied::guest::channels_changed(state);
        return Ok(());
    }
    let master = crate::routes::dms::master_of(state, target).await;
    end_membership_records(&state.db, target, master.as_deref(), exit, by)
        .await
        .map_err(db_err)?;
    crate::routes::certs::revoke_cert_for(state, target).await?;
    state.close_sessions_of(target).await;
    state.allied.touch();

    let ws_msg = crate::routes::chat_models::WsServerMessage::MemberOffline {
        public_key: target.to_string(),
        left: true,
    };
    let json: std::sync::Arc<str> =
        std::sync::Arc::from(serde_json::to_string(&ws_msg).unwrap().as_str());
    let _ = state.chat_tx.send((
        crate::routes::chat_models::ChatEvent::MemberOffline {
            public_key: target.to_string(),
        },
        json,
    ));
    Ok(())
}
