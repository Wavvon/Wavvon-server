//! Events in an alliance shared channel (Wavvon-server#711): two allied hubs
//! organise a common event in the channel they share.
//!
//! The same shape as [`super::polls`]: the owning hub keeps the event and its
//! RSVPs; a member of another hub reaches it through its own hub, which reads
//! with the member vouched for and relays a create or an RSVP to the owner's
//! `/federation/events/...` with the member as the asserted author. An
//! alliance event stays in the channel: it is never hub-wide and never fans
//! out to channels the alliance may not share.

use std::sync::Arc;

use axum::extract::{Path, Query, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};

use super::channels::{
    effective_shared_channels, owning_member, reader_of, relay_error,
    shared_channel_read_permissions,
};
use super::models;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::federation::client::Vouch;
use crate::permissions;
use crate::routes::events::{self, CreateEventRequest, EventResponse, EventWithRsvps, RsvpRequest};
use crate::state::AppState;

#[derive(Deserialize, Serialize, Default)]
pub struct AllianceEventsQuery {
    pub upcoming: Option<bool>,
    pub limit: Option<i64>,
}

/// A create relayed by the author's hub.
#[derive(Deserialize, Serialize)]
pub struct FederatedCreateEvent {
    pub creator_pubkey: String,
    /// The author as their hub names them, heading the event's cards.
    #[serde(default)]
    pub creator_label: Option<String>,
    #[serde(flatten)]
    pub event: CreateEventRequest,
}

/// An RSVP relayed by the member's hub.
#[derive(Deserialize, Serialize)]
pub struct FederatedRsvp {
    pub voter_pubkey: String,
    #[serde(flatten)]
    pub rsvp: RsvpRequest,
}

async fn owned_here(
    state: &AppState,
    alliance_id: &str,
    channel_id: &str,
) -> Result<bool, (StatusCode, String)> {
    let effective = effective_shared_channels(&state.db, alliance_id)
        .await
        .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(effective.iter().any(|c| c.id == channel_id))
}

fn not_on_any_member() -> (StatusCode, String) {
    (
        StatusCode::NOT_FOUND,
        "Alliance channel not found on any member hub".to_string(),
    )
}

/// An alliance event belongs to its channel alone.
fn confined(mut req: CreateEventRequest, channel_id: &str) -> CreateEventRequest {
    req.channel_id = channel_id.to_string();
    req.hub_wide = false;
    req.propagate_to_children = false;
    req
}

/// GET /alliances/{alliance_id}/channels/{channel_id}/events
pub async fn list_alliance_events(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Query(q): Query<AllianceEventsQuery>,
) -> Result<Json<Vec<EventWithRsvps>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let limit = q.limit.unwrap_or(20).clamp(1, 100);
    let upcoming = q.upcoming.unwrap_or(false);
    if owned_here(&state, &alliance_id, &channel_id).await? {
        shared_channel_read_permissions(
            &state,
            &user.public_key,
            &channel_id,
            &alliance_id,
            &headers,
        )
        .await?;
        let reader = reader_of(&state, user, &headers).await?;
        return events::channel_events(
            &state,
            &channel_id,
            &reader.public_key,
            upcoming,
            limit,
            false,
        )
        .await
        .map(Json);
    }
    if models::caller_is_peer(&state, &user.public_key).await? {
        return Err((
            StatusCode::NOT_FOUND,
            "Alliance channel not found".to_string(),
        ));
    }
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err(not_on_any_member());
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .list_events(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &AllianceEventsQuery {
                upcoming: Some(upcoming),
                limit: Some(limit),
            },
        )
        .await
        .map(Json)
        .map_err(|e| relay_error(e, "Failed to fetch events from peer"))
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/events
pub async fn create_alliance_event(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Json(req): Json<CreateEventRequest>,
) -> Result<(StatusCode, Json<EventResponse>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    let req = confined(req, &channel_id);
    if owned_here(&state, &alliance_id, &channel_id).await? {
        return events::create_event(State(state), user, Json(req)).await;
    }
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err(not_on_any_member());
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .create_event(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &FederatedCreateEvent {
                creator_pubkey: user.public_key.clone(),
                creator_label: Some(super::channels::relay_label(&state, &user.public_key).await),
                event: req,
            },
        )
        .await
        .map(|e| (StatusCode::CREATED, Json(e)))
        .map_err(|e| relay_error(e, "Failed to create event on peer"))
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/events/{event_id}/rsvp
pub async fn rsvp_alliance_event(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, event_id)): Path<(String, String, String)>,
    Json(req): Json<RsvpRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if owned_here(&state, &alliance_id, &channel_id).await? {
        if events::event_channel(&state, &event_id).await? != channel_id {
            return Err((StatusCode::NOT_FOUND, "Event not found".to_string()));
        }
        return events::rsvp_event(State(state), user, Path(event_id), Json(req)).await;
    }
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err(not_on_any_member());
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .rsvp_event(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &event_id,
            &FederatedRsvp {
                voter_pubkey: user.public_key.clone(),
                rsvp: req,
            },
        )
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|e| relay_error(e, "Failed to relay RSVP to peer"))
}

fn asserted(key: &str) -> Result<String, (StatusCode, String)> {
    let key = key.trim().to_string();
    if key.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    Ok(key)
}

/// POST /federation/events/channels/{channel_id}: an event an allied hub
/// creates for its member in a channel this hub owns and shares with it.
pub async fn federated_create_event(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path(channel_id): Path<String>,
    Json(req): Json<FederatedCreateEvent>,
) -> Result<(StatusCode, Json<EventResponse>), (StatusCode, String)> {
    crate::routes::posts::federated_visitor_permissions(&state, &peer, &headers, &channel_id)
        .await?
        .require(permissions::EVENTS_CREATE)?;
    crate::routes::posts::check_forum_federated_rate_limit(&state, &peer.public_key)?;
    let creator = asserted(&req.creator_pubkey)?;
    crate::routes::posts::refuse_local_author(&state, &creator).await?;
    let event = events::insert_event(
        &state,
        confined(req.event, &channel_id),
        &creator,
        Some((
            &peer.public_key,
            super::channels::peer_label(req.creator_label).as_deref(),
        )),
    )
    .await?;
    Ok((StatusCode::CREATED, Json(event)))
}

/// POST /federation/events/{event_id}/rsvp: an allied hub's member answers an
/// event of a channel this hub owns and shares with it.
pub async fn federated_rsvp_event(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path(event_id): Path<String>,
    Json(req): Json<FederatedRsvp>,
) -> Result<StatusCode, (StatusCode, String)> {
    let channel_id = events::event_channel(&state, &event_id).await?;
    let perms =
        crate::routes::posts::federated_visitor_permissions(&state, &peer, &headers, &channel_id)
            .await
            .map_err(|_| (StatusCode::NOT_FOUND, "Event not found".to_string()))?;
    if !perms.has(permissions::MESSAGES_READ) {
        return Err((StatusCode::NOT_FOUND, "Event not found".to_string()));
    }
    crate::routes::posts::check_forum_federated_rate_limit(&state, &peer.public_key)?;
    let voter = asserted(&req.voter_pubkey)?;
    crate::routes::posts::refuse_local_author(&state, &voter).await?;
    events::record_rsvp(&state, &event_id, &voter, req.rsvp).await?;
    Ok(StatusCode::NO_CONTENT)
}
