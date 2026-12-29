//! The device-set check of a v3 DM (docs/docs/multi-device-dms.md §6): the
//! slots of an envelope must cover every live device of the sender (other than
//! the one sending) and of the recipient, wherever this hub knows those lists.
//! A device the sender blocked has no slot and is named in the request's
//! `left_out_devices` instead (§7: only that one device is left out of
//! fan-out). A device with neither is a 409 `devices_changed` carrying the
//! current lists, and the client refreshes and seals again, as Signal's
//! server does.
//!
//! Only a hub that is a home hub of a master knows its list. For a master it
//! does not know the check passes: the recipient's own hub is the one that can
//! tell, and refusing on a guess would stop messages to anyone remote.

use std::collections::HashSet;

use axum::http::StatusCode;
use serde_json::json;
use wavvon_identity::DmEnvelopeV3;

use super::keys::MAX_SLOTS;
use super::messages::master_of;
use super::models::ConvMember;
use crate::routes::device_keys::local_list;
use crate::routes::identity::identity_is_known_here;
use crate::state::AppState;

pub(super) async fn check_slot_coverage(
    state: &AppState,
    env: &DmEnvelopeV3,
    sender: &str,
    members: &[ConvMember],
    left_out: &[String],
) -> Result<(), (StatusCode, String)> {
    check_left_out_shape(env, left_out)?;

    let sender_master = match &env.signer_cert {
        Some(cert) => Some(cert.identity_id.clone()),
        None => master_of(state, sender).await,
    };

    // A member whose master or list this hub does not know may own any
    // device id, so a listed id outside the known lists is only refused when
    // every member's list is known here.
    let mut every_list_known = true;
    let mut masters: Vec<(String, bool)> = Vec::new();
    match sender_master.clone() {
        Some(m) => masters.push((m, true)),
        None => every_list_known = false,
    }
    for member in members.iter().filter(|m| m.public_key != sender) {
        match master_of(state, &member.public_key).await {
            Some(m) => {
                if !masters.iter().any(|(x, _)| x == &m) {
                    masters.push((m, false));
                }
            }
            None => every_list_known = false,
        }
    }

    let mut lists = serde_json::Map::new();
    let mut mismatch = false;
    let mut live: HashSet<String> = HashSet::new();
    for (master, is_sender) in masters {
        if !identity_is_known_here(&state.db, &master).await? {
            every_list_known = false;
            continue;
        }
        let list = local_list(state, &master, false).await?;
        let missing = list.devices.iter().any(|d| {
            let id = &d.record.device_id;
            !(is_sender && id == &env.sender_device_id)
                && !env.slots.iter().any(|s| &s.device_id == id)
                && !left_out.contains(id)
        });
        mismatch |= missing;
        live.extend(list.devices.iter().map(|d| d.record.device_id.clone()));
        lists.insert(
            master,
            serde_json::to_value(&list).unwrap_or(serde_json::Value::Null),
        );
    }

    if every_list_known {
        if let Some(id) = left_out.iter().find(|id| !live.contains(*id)) {
            return Err((
                StatusCode::BAD_REQUEST,
                format!("left_out_devices: {id} is not a live device of a member"),
            ));
        }
    }

    if mismatch {
        return Err((
            StatusCode::CONFLICT,
            json!({ "error": "devices_changed", "masters": lists }).to_string(),
        ));
    }
    Ok(())
}

/// What can be judged without the lists: each id well formed, listed once,
/// and not also given a slot.
fn check_left_out_shape(
    env: &DmEnvelopeV3,
    left_out: &[String],
) -> Result<(), (StatusCode, String)> {
    let bad = |m: String| (StatusCode::BAD_REQUEST, format!("left_out_devices: {m}"));
    if left_out.len() > MAX_SLOTS {
        return Err(bad(format!("at most {MAX_SLOTS} entries")));
    }
    let mut seen = HashSet::new();
    for id in left_out {
        if !wavvon_identity::is_valid_device_id(id) {
            return Err(bad("a device_id must be 32 lowercase hex characters".into()));
        }
        if !seen.insert(id.as_str()) {
            return Err(bad(format!("{id} is listed twice")));
        }
        if env.slots.iter().any(|s| &s.device_id == id) {
            return Err(bad(format!("{id} also has a slot")));
        }
    }
    Ok(())
}
