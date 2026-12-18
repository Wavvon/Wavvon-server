//! The device-set check of a v3 DM (docs/docs/multi-device-dms.md §6): the
//! slots of an envelope must cover every live device of the sender (other than
//! the one sending) and of the recipient, wherever this hub knows those lists.
//! A mismatch is a 409 `devices_changed` carrying the current lists, and the
//! client refreshes and seals again, as Signal's server does.
//!
//! Only a hub that is a home hub of a master knows its list. For a master it
//! does not know the check passes: the recipient's own hub is the one that can
//! tell, and refusing on a guess would stop messages to anyone remote.

use axum::http::StatusCode;
use serde_json::json;
use wavvon_identity::DmEnvelopeV3;

use super::messages::master_of;
use super::models::ConvMember;
use crate::routes::device_keys::local_list;
use crate::routes::identity::master_is_known_here;
use crate::state::AppState;

pub(super) async fn check_slot_coverage(
    state: &AppState,
    env: &DmEnvelopeV3,
    sender: &str,
    members: &[ConvMember],
) -> Result<(), (StatusCode, String)> {
    let sender_master = match &env.signer_cert {
        Some(cert) => Some(cert.master_pubkey.clone()),
        None => master_of(state, sender).await,
    };

    let mut masters: Vec<(String, bool)> = Vec::new();
    if let Some(m) = sender_master.clone() {
        masters.push((m, true));
    }
    for member in members.iter().filter(|m| m.public_key != sender) {
        if let Some(m) = master_of(state, &member.public_key).await {
            if !masters.iter().any(|(x, _)| x == &m) {
                masters.push((m, false));
            }
        }
    }

    let mut lists = serde_json::Map::new();
    let mut mismatch = false;
    for (master, is_sender) in masters {
        if !master_is_known_here(&state.db, &master).await? {
            continue;
        }
        let list = local_list(state, &master, false).await?;
        let missing = list.devices.iter().any(|d| {
            let id = &d.record.device_id;
            !(is_sender && id == &env.sender_device_id)
                && !env.slots.iter().any(|s| &s.device_id == id)
        });
        mismatch |= missing;
        lists.insert(
            master,
            serde_json::to_value(&list).unwrap_or(serde_json::Value::Null),
        );
    }

    if mismatch {
        return Err((
            StatusCode::CONFLICT,
            json!({ "error": "devices_changed", "masters": lists }).to_string(),
        ));
    }
    Ok(())
}
