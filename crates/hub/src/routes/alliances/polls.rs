//! Polls in an alliance shared channel (Wavvon-server#711): every chat is the
//! same, so a member of any allied hub creates a poll and votes in it.
//!
//! The channel's owning hub keeps the poll, like the channel's messages. A
//! member of another hub reaches it through its own hub, which reads the polls
//! with the member vouched for (so "your vote" is the member's, not the hub's)
//! and relays a create or a vote to the owner's federation endpoints with the
//! member as the asserted author, as forum posts are relayed (forum.md §9).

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
use crate::routes::paging::PageQuery;
use crate::routes::polls::{self, CreatePollRequest, PollListItem, PollResponse, VoteRequest};
use crate::state::AppState;

/// A create relayed by the author's hub.
#[derive(Deserialize, Serialize)]
pub struct FederatedCreatePoll {
    pub creator_pubkey: String,
    /// The author as their hub names them, heading the poll's card.
    #[serde(default)]
    pub creator_label: Option<String>,
    #[serde(flatten)]
    pub poll: CreatePollRequest,
}

/// A vote relayed by the voter's hub.
#[derive(Deserialize, Serialize)]
pub struct FederatedVote {
    pub voter_pubkey: String,
    pub option_ids: Vec<String>,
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

/// GET /alliances/{alliance_id}/channels/{channel_id}/polls
pub async fn list_alliance_polls(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Query(page): Query<PageQuery>,
) -> Result<Json<Vec<PollListItem>>, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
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
        return polls::polls_page(&state, &channel_id, &reader.public_key, &page)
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
        .list_polls(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &page,
        )
        .await
        .map(Json)
        .map_err(|e| relay_error(e, "Failed to fetch polls from peer"))
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/polls
pub async fn create_alliance_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id)): Path<(String, String)>,
    Json(req): Json<CreatePollRequest>,
) -> Result<(StatusCode, Json<PollResponse>), (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if owned_here(&state, &alliance_id, &channel_id).await? {
        return polls::create_poll(State(state), user, Path(channel_id), Json(req)).await;
    }
    // The owning hub sees neither this hub's mutes nor its rate limits.
    crate::routes::messages::require_may_post(&state, &user.public_key, &channel_id).await?;
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err(not_on_any_member());
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .create_poll(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &channel_id,
            &FederatedCreatePoll {
                creator_pubkey: user.public_key.clone(),
                creator_label: Some(super::channels::relay_label(&state, &user.public_key).await),
                poll: req,
            },
        )
        .await
        .map(|p| (StatusCode::CREATED, Json(p)))
        .map_err(|e| relay_error(e, "Failed to create poll on peer"))
}

/// POST /alliances/{alliance_id}/channels/{channel_id}/polls/{poll_id}/vote
pub async fn vote_alliance_poll(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path((alliance_id, channel_id, poll_id)): Path<(String, String, String)>,
    Json(req): Json<VoteRequest>,
) -> Result<StatusCode, (StatusCode, String)> {
    models::require_alliance_visibility(&state, &user.public_key, &alliance_id).await?;
    if owned_here(&state, &alliance_id, &channel_id).await? {
        if polls::poll_channel(&state, &poll_id).await? != channel_id {
            return Err((StatusCode::NOT_FOUND, "Poll not found".to_string()));
        }
        return polls::vote_poll(State(state), user, Path(poll_id), Json(req)).await;
    }
    let Some((member, token)) = owning_member(&state, &alliance_id, &channel_id).await? else {
        return Err(not_on_any_member());
    };
    let roles = super::vouch_roles(&state.db, &alliance_id, &user.public_key).await?;
    state
        .federation_client
        .vote_poll(
            &member.hub_url,
            &token,
            &Vouch {
                alliance_id: &alliance_id,
                roles: &roles,
                member: &user.public_key,
            },
            &poll_id,
            &FederatedVote {
                voter_pubkey: user.public_key.clone(),
                option_ids: req.option_ids,
            },
        )
        .await
        .map(|()| StatusCode::NO_CONTENT)
        .map_err(|e| relay_error(e, "Failed to relay vote to peer"))
}

/// POST /federation/polls/channels/{channel_id}: a poll an allied hub creates
/// for its member in a channel this hub owns and shares with it.
pub async fn federated_create_poll(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path(channel_id): Path<String>,
    Json(req): Json<FederatedCreatePoll>,
) -> Result<(StatusCode, Json<PollResponse>), (StatusCode, String)> {
    crate::routes::posts::federated_visitor_permissions(&state, &peer, &headers, &channel_id)
        .await?
        .require(permissions::MESSAGES_SEND)?;
    crate::routes::posts::check_forum_federated_rate_limit(&state, &peer.public_key)?;
    let creator = req.creator_pubkey.trim().to_string();
    if creator.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    crate::routes::posts::refuse_local_author(&state, &creator).await?;
    let label = super::channels::peer_label(req.creator_label);
    let poll = polls::insert_poll(
        &state,
        &channel_id,
        &creator,
        &peer.public_key,
        label.as_deref(),
        req.poll,
    )
    .await?;
    Ok((StatusCode::CREATED, Json(poll)))
}

/// POST /federation/polls/{poll_id}/vote: an allied hub's member votes in a
/// poll of a channel this hub owns and shares with it.
pub async fn federated_vote_poll(
    State(state): State<Arc<AppState>>,
    peer: PeerHub,
    headers: HeaderMap,
    Path(poll_id): Path<String>,
    Json(req): Json<FederatedVote>,
) -> Result<StatusCode, (StatusCode, String)> {
    let channel_id = polls::poll_channel(&state, &poll_id).await?;
    let perms =
        crate::routes::posts::federated_visitor_permissions(&state, &peer, &headers, &channel_id)
            .await?;
    if !perms.has(permissions::MESSAGES_READ) {
        return Err((StatusCode::NOT_FOUND, "Poll not found".to_string()));
    }
    crate::routes::posts::check_forum_federated_rate_limit(&state, &peer.public_key)?;
    let voter = req.voter_pubkey.trim().to_string();
    if voter.is_empty() {
        return Err((
            StatusCode::BAD_REQUEST,
            "author_pubkey_required".to_string(),
        ));
    }
    crate::routes::posts::refuse_local_author(&state, &voter).await?;
    polls::record_vote(
        &state,
        &poll_id,
        &voter,
        VoteRequest {
            option_ids: req.option_ids,
        },
    )
    .await?;
    Ok(StatusCode::NO_CONTENT)
}
