use std::sync::Arc;

use serde_json::json;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::alliance_models::*;
use wavvon_hub::routes::chat_models::{ChannelResponse, MessageResponse};
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common;

async fn start_hub(name: &str) -> (String, Arc<AppState>, common::TestDbGuard) {
    start_hub_with(name, false).await
}

/// `allow_private`: the hub may fetch from loopback, as it must to stream an
/// allied hub's file when both run on 127.0.0.1.
async fn start_hub_with(
    name: &str,
    allow_private: bool,
) -> (String, Arc<AppState>, common::TestDbGuard) {
    let (db, guard) = self::common::create_test_db().await;

    let state = Arc::new(AppState {
        hub_name: name.to_string(),
        allow_private_webhooks: allow_private,
        ..common::base_state(db)
    });

    let app = server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let url = format!("http://127.0.0.1:{port}");

    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    (url, state, guard)
}

async fn authenticate_user(hub_url: &str, identity: &Identity) -> String {
    let client = reqwest::Client::new();
    let pub_key = identity.public_key_hex();

    let challenge: ChallengeResponse = client
        .post(format!("{hub_url}/auth/challenge"))
        .json(&json!({ "public_key": pub_key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let verify: VerifyResponse = client
        .post(format!("{hub_url}/auth/verify"))
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    verify.token
}

#[tokio::test]
async fn two_hubs_form_alliance() {
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    // Create users (owners) on each hub
    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;

    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    // Hub A: Create an alliance
    let resp = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "WoW Alliance" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let alliance: AllianceResponse = resp.json().await.unwrap();
    assert_eq!(alliance.name, "WoW Alliance");

    // Hub A: Create and share a channel
    let channel: ChannelResponse = client
        .post(format!("{hub_a_url}/channels"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "raids" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub A: Generate an invite token
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(invite.alliance_name, "WoW Alliance");

    // Hub B: Join the alliance via Hub B's own /alliances/join endpoint --
    // that endpoint calls Hub A internally AND mirrors the alliance into
    // Hub B's local DB so Hub B's list_alliances includes it.
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub A: Verify alliance has 2 members
    let detail: AllianceDetailResponse = client
        .get(format!("{hub_a_url}/alliances/{}", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(detail.members.len(), 2);

    // Hub B: Verify it sees the alliance in its own list
    let b_alliances: Vec<AllianceResponse> = client
        .get(format!("{hub_b_url}/alliances"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(b_alliances.len(), 1);
    assert_eq!(b_alliances[0].id, alliance.id);

    // Hub B: Create and share its own channel with the alliance
    let b_channel: ChannelResponse = client
        .post(format!("{hub_b_url}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "guild-chat" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": b_channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub A: List shared channels -- should now include both raids (local)
    // and guild-chat (federated from Hub B).
    let shared: Vec<SharedChannelResponse> = client
        .get(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let names: Vec<&str> = shared.iter().map(|s| s.channel_name.as_str()).collect();
    assert!(names.contains(&"raids"), "expected raids in {names:?}");
    assert!(
        names.contains(&"guild-chat"),
        "expected guild-chat (from Hub B via federation) in {names:?}"
    );
    assert_eq!(shared.len(), 2);

    // Hub B: post a message to its own #guild-chat
    let _: MessageResponse = client
        .post(format!("{hub_b_url}/channels/{}/messages", b_channel.id))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "wipe at 3" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hub A: read alliance-channel messages via the proxy. The channel belongs
    // to Hub B; Hub A federates the read and returns Hub B's messages.
    let resp = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/messages",
            alliance.id, b_channel.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "{}", resp.text().await.unwrap());
    let messages: Vec<MessageResponse> = client
        .get(format!(
            "{hub_a_url}/alliances/{}/channels/{}/messages",
            alliance.id, b_channel.id
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(messages.len(), 1);
    assert_eq!(messages[0].content, "wipe at 3");

    // Hub A: send a message to Hub B's #guild-chat via the alliance proxy.
    // It should land on Hub B with a [user via hub-a] prefix preserving
    // attribution since federation auth is hub-level.
    let resp = client
        .post(format!(
            "{hub_a_url}/alliances/{}/channels/{}/messages",
            alliance.id, b_channel.id
        ))
        .bearer_auth(&token_a)
        .json(&json!({ "content": "from hub A" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    // Read back from Hub B directly to confirm it landed.
    let messages: Vec<MessageResponse> = client
        .get(format!("{hub_b_url}/channels/{}/messages", b_channel.id))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(messages.len(), 2);
    let proxied = messages
        .iter()
        .find(|m| m.content.contains("from hub A"))
        .expect("proxied message should land on Hub B");
    assert!(
        proxied.content.contains("via hub-a"),
        "expected attribution prefix in {:?}",
        proxied.content
    );
}

// ---------------------------------------------------------------------------
// Push-invite tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn push_invite_happy_path() {
    // Hub A creates an alliance and pushes an invite directly to Hub B.
    // Hub B sees it as a pending invite and can accept it.
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    // First users on each hub automatically receive the Owner (admin) role.
    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    // Hub A: create an alliance
    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Push Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hub B: no pending invites yet
    let pending: Vec<wavvon_hub::routes::alliance_models::PendingAllianceInviteRow> = client
        .get(format!("{hub_b_url}/alliances/pending-invites"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 0);

    // Hub A: push an invite to Hub B
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/push-invite", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({
            "target_hub_url": hub_b_url,
            "own_hub_url": hub_a_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "push-invite: {}",
        resp.text().await.unwrap_or_default()
    );

    // Hub B: should now see one pending invite
    let pending: Vec<wavvon_hub::routes::alliance_models::PendingAllianceInviteRow> = client
        .get(format!("{hub_b_url}/alliances/pending-invites"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].alliance_name, "Push Alliance");

    let invite_id = pending[0].id.clone();

    // Hub B: accept the invite (supply our own URL so Hub A can call back).
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/pending-invites/{invite_id}/accept"
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "own_hub_url": hub_b_url }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "accept: {}",
        resp.text().await.unwrap_or_default()
    );

    // Hub B: pending list should now be empty
    let pending: Vec<wavvon_hub::routes::alliance_models::PendingAllianceInviteRow> = client
        .get(format!("{hub_b_url}/alliances/pending-invites"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 0);

    // Hub B: should have the alliance in its list
    let b_alliances: Vec<AllianceResponse> = client
        .get(format!("{hub_b_url}/alliances"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        b_alliances.iter().any(|a| a.id == alliance.id),
        "Hub B should have joined the alliance after accepting"
    );
}

#[tokio::test]
async fn push_invite_decline() {
    // Hub B declines an invite — it should be removed from the pending list
    // and Hub B should not appear in the alliance.
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Decline Test" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Push the invite
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/push-invite", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({
            "target_hub_url": hub_b_url,
            "own_hub_url": hub_a_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let pending: Vec<wavvon_hub::routes::alliance_models::PendingAllianceInviteRow> = client
        .get(format!("{hub_b_url}/alliances/pending-invites"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    let invite_id = pending[0].id.clone();

    // Hub B: decline
    let resp = client
        .delete(format!("{hub_b_url}/alliances/pending-invites/{invite_id}"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        204,
        "decline: {}",
        resp.text().await.unwrap_or_default()
    );

    // Pending list should be empty
    let pending: Vec<wavvon_hub::routes::alliance_models::PendingAllianceInviteRow> = client
        .get(format!("{hub_b_url}/alliances/pending-invites"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 0);

    // Hub B should NOT be in the alliance
    let b_alliances: Vec<AllianceResponse> = client
        .get(format!("{hub_b_url}/alliances"))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        b_alliances.is_empty(),
        "Hub B should not have joined after declining"
    );
}

#[tokio::test]
async fn push_invite_nonexistent_alliance_rejected() {
    let (hub_a_url, _, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _, _hub_b_guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;

    // Try to push an invite for a non-existent alliance_id — should get 404.
    let resp = client
        .post(format!("{hub_a_url}/alliances/does-not-exist/push-invite"))
        .bearer_auth(&token_a)
        .json(&json!({
            "target_hub_url": hub_b_url,
            "own_hub_url": hub_a_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}

// ---------------------------------------------------------------------------
// Alliance space-sharing v2 -- recursive (include_descendants) sharing
// ---------------------------------------------------------------------------

/// Creates a channel and returns its `ChannelResponse`. Small helper so the
/// space-sharing tests below don't repeat the request/response plumbing.
async fn create_channel(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    body: serde_json::Value,
) -> ChannelResponse {
    client
        .post(format!("{hub_url}/channels"))
        .bearer_auth(token)
        .json(&body)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn get_shared_channels(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    alliance_id: &str,
) -> Vec<SharedChannelResponse> {
    client
        .get(format!("{hub_url}/alliances/{alliance_id}/channels"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

#[tokio::test]
async fn share_category_includes_live_descendants_and_unshare_drops_subtree() {
    let (hub_url, _hub_state, _hub_guard) = start_hub("hub-a").await;
    let client = reqwest::Client::new();

    let user = Identity::generate();
    let token = authenticate_user(&hub_url, &user).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_url}/alliances"))
        .bearer_auth(&token)
        .json(&json!({ "name": "Recursive Share Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // category
    //   └── strat (text)
    //   └── loot (category)
    //         └── rolls (text)
    let category = create_channel(
        &client,
        &hub_url,
        &token,
        json!({ "name": "raid-team", "is_category": true }),
    )
    .await;
    let strat = create_channel(
        &client,
        &hub_url,
        &token,
        json!({ "name": "strat", "parent_id": category.id }),
    )
    .await;
    let loot_category = create_channel(
        &client,
        &hub_url,
        &token,
        json!({ "name": "loot", "is_category": true, "parent_id": category.id }),
    )
    .await;
    let rolls = create_channel(
        &client,
        &hub_url,
        &token,
        json!({ "name": "rolls", "parent_id": loot_category.id }),
    )
    .await;

    // Share only the top category, but recursively.
    let resp = client
        .post(format!("{hub_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token)
        .json(&json!({ "channel_id": category.id, "include_descendants": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let shared = get_shared_channels(&client, &hub_url, &token, &alliance.id).await;
    assert_eq!(shared.len(), 4, "expected the whole subtree: {shared:?}");

    let by_id = |id: &str| shared.iter().find(|s| s.channel_id == id).unwrap();

    let cat_entry = by_id(&category.id);
    assert!(cat_entry.is_category);
    assert_eq!(cat_entry.channel_type, "text");
    assert_eq!(
        cat_entry.parent_id, None,
        "root of the shared tree has no parent"
    );

    let strat_entry = by_id(&strat.id);
    assert!(!strat_entry.is_category);
    assert_eq!(strat_entry.channel_type, "text");
    assert_eq!(strat_entry.parent_id, Some(category.id.clone()));

    let loot_entry = by_id(&loot_category.id);
    assert!(loot_entry.is_category);
    assert_eq!(loot_entry.parent_id, Some(category.id.clone()));

    let rolls_entry = by_id(&rolls.id);
    assert!(!rolls_entry.is_category);
    assert_eq!(rolls_entry.channel_type, "text");
    assert_eq!(
        rolls_entry.parent_id,
        Some(loot_category.id.clone()),
        "grandchild's parent (loot) is itself in the shared set"
    );

    // Live semantics: a channel created under the shared category AFTER the
    // share still shows up without a second share call.
    let voice_comms = create_channel(
        &client,
        &hub_url,
        &token,
        json!({ "name": "voice-comms", "parent_id": category.id }),
    )
    .await;
    let shared = get_shared_channels(&client, &hub_url, &token, &alliance.id).await;
    assert_eq!(
        shared.len(),
        5,
        "newly-created child should be live-included: {shared:?}"
    );
    assert!(shared.iter().any(|s| s.channel_id == voice_comms.id));

    // Unsharing the root drops the whole subtree, including the entry we
    // added after the share.
    let resp = client
        .delete(format!(
            "{hub_url}/alliances/{}/channels/{}",
            alliance.id, category.id
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let shared = get_shared_channels(&client, &hub_url, &token, &alliance.id).await;
    assert!(
        shared.is_empty(),
        "unsharing the root should drop the whole subtree: {shared:?}"
    );
}

#[tokio::test]
async fn two_hubs_alliance_descendant_message_via_federation() {
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub_with("hub-b", true).await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Federated Subtree Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hub A: category with a descendant text channel two levels down.
    let category = create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "guild-ops", "is_category": true }),
    )
    .await;
    let sub_category = create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "raids", "is_category": true, "parent_id": category.id }),
    )
    .await;
    let descendant = create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "wipe-log", "parent_id": sub_category.id }),
    )
    .await;

    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": category.id, "include_descendants": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub B: the merged view should include the descendant channel, even
    // though only the root category was ever explicitly shared.
    let shared = get_shared_channels(&client, &hub_b_url, &token_b, &alliance.id).await;
    let descendant_entry = shared
        .iter()
        .find(|s| s.channel_id == descendant.id)
        .unwrap_or_else(|| panic!("expected descendant channel in {shared:?}"));
    assert_eq!(descendant_entry.channel_type, "text");
    assert!(!descendant_entry.is_category);

    // An id Hub A never issued is refused by Hub A, not posted without it.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, descendant.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "with a file", "attachment_ids": ["some-upload"] }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());

    // A file sent through Hub B goes on to Hub A, which keeps it; the
    // message relayed after it carries it, and Hub B serves it to its member.
    let form = reqwest::multipart::Form::new()
        .part(
            "file",
            reqwest::multipart::Part::bytes(b"wipe at 45%, see log".to_vec()).file_name("log.txt"),
        )
        .text("as_file", "true");
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/attachments",
            alliance.id, descendant.id
        ))
        .bearer_auth(&token_b)
        .multipart(form)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let upload: serde_json::Value = resp.json().await.unwrap();
    let upload_id = upload["id"].as_str().unwrap().to_string();
    assert_eq!(
        upload["url"],
        format!("/alliances/{}/uploads/{upload_id}", alliance.id)
    );
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, descendant.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "the log", "attachment_ids": [upload_id] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let on_a: Vec<MessageResponse> = client
        .get(format!("{hub_a_url}/channels/{}/messages", descendant.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(on_a.len(), 1);
    assert_eq!(on_a[0].attachments.len(), 1);
    assert_eq!(on_a[0].attachments[0].id, upload_id);
    let served = client
        .get(format!("{hub_b_url}{}", upload["url"].as_str().unwrap()))
        .send()
        .await
        .unwrap();
    assert_eq!(served.status(), 200);
    assert_eq!(&served.bytes().await.unwrap()[..], b"wipe at 45%, see log");
    // A file for a channel no member hub owns goes nowhere.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/no-such-channel/attachments",
            alliance.id
        ))
        .bearer_auth(&token_b)
        .multipart(reqwest::multipart::Form::new().part(
            "file",
            reqwest::multipart::Part::bytes(b"x".to_vec()).file_name("x.txt"),
        ))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());

    // Hub B: post a message on the descendant channel via the alliance
    // proxy. Hub B doesn't own it, so this federates to Hub A.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, descendant.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "wiped at 45%" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    // Confirm it landed on Hub A directly.
    let messages: Vec<MessageResponse> = client
        .get(format!("{hub_a_url}/channels/{}/messages", descendant.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().any(|m| m.content.contains("wiped at 45%")));

    // Hub B: read it back through the alliance proxy too.
    let messages: Vec<MessageResponse> = client
        .get(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, descendant.id
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(messages.len(), 2);
    assert!(messages.iter().any(|m| m.content.contains("wiped at 45%")));
    // The file reads through Hub B, never pointing its member at Hub A.
    let with_file = messages.iter().find(|m| !m.attachments.is_empty()).unwrap();
    assert!(with_file.attachments[0]
        .url
        .starts_with(&format!("/alliances/{}/uploads/", alliance.id)));
}

/// A sticker crosses the alliance like a file: a member of Hub B asks Hub B,
/// which has Hub A (owning the channel) hold it; the message relayed after it
/// carries it, and its bytes read through Hub B.
#[tokio::test]
async fn a_sticker_goes_to_an_allied_channel_and_reads_through_the_members_hub() {
    // Hub A fetches a sticker from Hub B too, both on loopback.
    let (hub_a_url, _a, _ga) = start_hub_with("hub-a-sticker", true).await;
    let (hub_b_url, _b, _gb) = start_hub_with("hub-b-sticker", true).await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;

    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Sticker Pact").await;
    let channel = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "lobby" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    // Hub A publishes a sticker in a pack of its own.
    let pack: serde_json::Value = client
        .post(format!("{hub_a_url}/stickers/packs"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "pact" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let img = image::RgbaImage::from_fn(32, 32, |x, y| {
        image::Rgba([7, 9, ((x + y) % 256) as u8, 255])
    });
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let resp = client
        .post(format!(
            "{hub_a_url}/stickers/packs/{}/stickers",
            pack["id"].as_str().unwrap()
        ))
        .bearer_auth(&token_a)
        .multipart(reqwest::multipart::Form::new().text("name", "wave").part(
            "file",
            reqwest::multipart::Part::bytes(png).file_name("wave.png"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let published: serde_json::Value = resp.json().await.unwrap();
    let sha = published["sha256"].as_str().unwrap().to_string();

    // A member of Hub B has Hub A hold it, through Hub B.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/stickers",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "sha256": sha, "origin_hub_url": hub_a_url }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let held: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(
        held["url"],
        format!("/alliances/{}/stickers/{sha}", alliance.id)
    );

    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "", "sticker_id": held["id"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());

    let on_a: Vec<serde_json::Value> = client
        .get(format!("{hub_a_url}/channels/{}/messages", channel.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(on_a.len(), 1);
    assert_eq!(on_a[0]["sticker"]["sha256"], sha);

    let via_b: Vec<serde_json::Value> = client
        .get(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let url = via_b[0]["sticker"]["url"].as_str().unwrap().to_string();
    assert_eq!(url, format!("/alliances/{}/stickers/{sha}", alliance.id));
    // Hub A's own sticker names Hub A as its origin, so a reader who saves it
    // does not take Hub B for a hub that holds it.
    assert_eq!(via_b[0]["sticker"]["origin_hub_url"], hub_a_url.as_str());
    let served = client
        .get(format!("{hub_b_url}{url}"))
        .send()
        .await
        .unwrap();
    assert_eq!(served.status(), 200);
    let direct = client
        .get(format!("{hub_a_url}/stickers/{sha}"))
        .send()
        .await
        .unwrap();
    assert_eq!(served.bytes().await.unwrap(), direct.bytes().await.unwrap());

    // A member of Hub B sends one of Hub B's own stickers: external to Hub A,
    // and allowed by the share's defaults as it is to @everyone at home.
    let pack_b: serde_json::Value = client
        .post(format!("{hub_b_url}/stickers/packs"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "home" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let img = image::RgbaImage::from_fn(32, 32, |x, y| {
        image::Rgba([200, ((x * y) % 256) as u8, 40, 255])
    });
    let mut png = Vec::new();
    image::DynamicImage::ImageRgba8(img)
        .write_to(&mut std::io::Cursor::new(&mut png), image::ImageFormat::Png)
        .unwrap();
    let resp = client
        .post(format!(
            "{hub_b_url}/stickers/packs/{}/stickers",
            pack_b["id"].as_str().unwrap()
        ))
        .bearer_auth(&token_b)
        .multipart(reqwest::multipart::Form::new().text("name", "berry").part(
            "file",
            reqwest::multipart::Part::bytes(png).file_name("berry.png"),
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let berry: serde_json::Value = resp.json().await.unwrap();
    let berry_sha = berry["sha256"].as_str().unwrap().to_string();
    assert_ne!(berry_sha, sha);
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/stickers",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "sha256": berry_sha, "origin_hub_url": hub_b_url, "name": "berry" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let held_berry: serde_json::Value = resp.json().await.unwrap();
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "", "sticker_id": held_berry["id"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "{}", resp.text().await.unwrap());
    let on_a: Vec<serde_json::Value> = client
        .get(format!("{hub_a_url}/channels/{}/messages", channel.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let last = on_a
        .iter()
        .find(|m| m["sticker"]["sha256"] == berry_sha.as_str());
    assert_eq!(
        last.expect("Hub B's sticker reached Hub A")["sticker"]["name"],
        "berry"
    );

    // An id Hub A never issued is refused by Hub A; a hash nothing holds reads
    // as missing through Hub B.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "", "sticker_id": "no-such-sticker" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());
    let missing = client
        .get(format!(
            "{hub_b_url}/alliances/{}/stickers/{}",
            alliance.id,
            "0".repeat(64)
        ))
        .send()
        .await
        .unwrap();
    assert_eq!(missing.status(), 404);
    // A sticker for a channel no member hub owns goes nowhere.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/no-such-channel/stickers",
            alliance.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "sha256": sha, "origin_hub_url": hub_a_url }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "{}", resp.status());
}

/// An alliance channel pages like a local one, both on the owning hub and
/// through the federation read-through: `limit` caps the page, newest first,
/// and `cursor` (the last id of the previous page) continues from there.
#[tokio::test]
async fn alliance_channel_messages_page_locally_and_through_federation() {
    let (hub_a_url, _hub_a_state, _hub_a_guard) = start_hub("hub-a-paging").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b-paging").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Paging Pact").await;
    let channel = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "log" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    for content in ["one", "two", "three"] {
        let resp = client
            .post(format!("{hub_a_url}/channels/{}/messages", channel.id))
            .bearer_auth(&token_a)
            .json(&json!({ "content": content }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 201);
    }

    for (hub_url, token) in [(&hub_a_url, &token_a), (&hub_b_url, &token_b)] {
        let page = |query: String| {
            let client = client.clone();
            let url = format!(
                "{hub_url}/alliances/{}/channels/{}/messages?{query}",
                alliance.id, channel.id
            );
            let token = token.clone();
            async move {
                client
                    .get(url)
                    .bearer_auth(token)
                    .send()
                    .await
                    .unwrap()
                    .json::<Vec<MessageResponse>>()
                    .await
                    .unwrap()
            }
        };

        let first = page("limit=2".to_string()).await;
        let contents: Vec<&str> = first.iter().map(|m| m.content.as_str()).collect();
        assert_eq!(contents, ["three", "two"], "newest page from {hub_url}");

        let rest = page(format!("limit=2&cursor={}", first[1].id)).await;
        let contents: Vec<&str> = rest.iter().map(|m| m.content.as_str()).collect();
        assert_eq!(contents, ["one"], "next page from {hub_url}");
    }
}

#[tokio::test]
async fn alliance_channel_messages_carry_the_quote_and_the_sticker() {
    let (hub_a_url, hub_a_state, _hub_a_guard) = start_hub("hub-a-quote").await;
    let (hub_b_url, _hub_b_state, _hub_b_guard) = start_hub("hub-b-quote").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Quote Pact").await;
    let channel = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "chat" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let post = |body: serde_json::Value| {
        let client = client.clone();
        let url = format!("{hub_a_url}/channels/{}/messages", channel.id);
        let token = token_a.clone();
        async move {
            let resp = client
                .post(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 201);
            resp.json::<MessageResponse>().await.unwrap()
        }
    };
    let parent = post(json!({ "content": "the question" })).await;
    post(json!({ "content": "the answer", "reply_to": parent.id })).await;
    let sticky = post(json!({ "content": "" })).await;
    // A sticker message, written the way a send leaves it: the bytes are
    // not needed to read the reference back.
    let now = 1_700_000_000_i64;
    sqlx::query(
        "INSERT INTO stickers (id, sha256, name, mime, size_bytes, width, height, uploader, created_at, last_used_at)
         VALUES ('stk1', $1, 'wave', 'image/webp', 10, 64, 64, $2, $3, $3)",
    )
    .bind("ab".repeat(32))
    .bind(user_a.public_key_hex())
    .bind(now)
    .execute(&hub_a_state.db)
    .await
    .unwrap();
    sqlx::query("UPDATE messages SET sticker_id = 'stk1' WHERE id = $1")
        .bind(&sticky.id)
        .execute(&hub_a_state.db)
        .await
        .unwrap();

    for (hub_url, token) in [(&hub_a_url, &token_a), (&hub_b_url, &token_b)] {
        let page: Vec<MessageResponse> = client
            .get(format!(
                "{hub_url}/alliances/{}/channels/{}/messages",
                alliance.id, channel.id
            ))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        let answer = page.iter().find(|m| m.content == "the answer").unwrap();
        let quote = answer
            .reply_to
            .as_ref()
            .unwrap_or_else(|| panic!("the quote, read from {hub_url}"));
        assert_eq!(quote.message_id, parent.id);
        assert_eq!(quote.content_preview, "the question");
        let sticker = page
            .iter()
            .find(|m| m.id == sticky.id)
            .and_then(|m| m.sticker.as_ref())
            .unwrap_or_else(|| panic!("the sticker, read from {hub_url}"));
        assert_eq!(sticker.name, "wave");
        // Read through the alliance, the bytes come through the reader's own hub.
        let expected = if hub_url == &hub_a_url {
            format!("/stickers/{}", "ab".repeat(32))
        } else {
            format!("/alliances/{}/stickers/{}", alliance.id, "ab".repeat(32))
        };
        assert_eq!(sticker.url, expected);
    }
}

#[tokio::test]
async fn share_banner_channel_lists_type_but_rejects_messages() {
    let (hub_url, _hub_state, _hub_guard) = start_hub("hub-a").await;
    let client = reqwest::Client::new();

    let user = Identity::generate();
    let token = authenticate_user(&hub_url, &user).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_url}/alliances"))
        .bearer_auth(&token)
        .json(&json!({ "name": "Banner Alliance" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let banner = create_channel(
        &client,
        &hub_url,
        &token,
        json!({
            "name": "announcements",
            "channel_type": "banner",
            "banner_url": "https://example.com/banner.png",
        }),
    )
    .await;
    assert_eq!(banner.channel_type, "banner");

    let resp = client
        .post(format!("{hub_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token)
        .json(&json!({ "channel_id": banner.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let shared = get_shared_channels(&client, &hub_url, &token, &alliance.id).await;
    assert_eq!(shared.len(), 1);
    assert_eq!(shared[0].channel_type, "banner");
    assert!(!shared[0].is_category);

    // Posting to a banner channel through the alliance endpoint is rejected.
    let resp = client
        .post(format!(
            "{hub_url}/alliances/{}/channels/{}/messages",
            alliance.id, banner.id
        ))
        .bearer_auth(&token)
        .json(&json!({ "content": "hello" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Reading messages on a non-message space returns an empty list rather
    // than erroring.
    let messages: Vec<MessageResponse> = client
        .get(format!(
            "{hub_url}/alliances/{}/channels/{}/messages",
            alliance.id, banner.id
        ))
        .bearer_auth(&token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(messages.is_empty());
}

// ---------------------------------------------------------------------------
// Voice in alliance channels (alliances.md "Voice in alliance channels")
// ---------------------------------------------------------------------------

/// Everything two hubs need before a visitor can be admitted: an alliance, one
/// voice-capable channel shared by hub A, and a member on each side.
///
/// Returns `(alliance_id, hub_a_channel_id, token_b, visitor_pubkey)`.
async fn alliance_with_shared_voice_channel(
    hub_a_url: &str,
    hub_b_url: &str,
    user_a: &Identity,
    user_b: &Identity,
) -> (String, String, String, String) {
    let client = reqwest::Client::new();
    let token_a = authenticate_user(hub_a_url, user_a).await;
    let token_b = authenticate_user(hub_b_url, user_b).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Voice Pact" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // A voice channel: the only kind an alliance voice grant admits to.
    let channel: ChannelResponse = client
        .post(format!("{hub_a_url}/channels"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "war-room", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "share should succeed");

    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200, "hub B should join the alliance");

    (alliance.id, channel.id, token_b, user_b.public_key_hex())
}

/// Redeem a grant at the owning hub: challenge, sign, verify with the grant
/// attached. Returns the raw `/auth/verify` response so a test can assert on a
/// refusal as easily as on a session.
async fn redeem_grant(
    hub_url: &str,
    identity: &Identity,
    grant: &serde_json::Value,
) -> reqwest::Response {
    let client = reqwest::Client::new();
    let pub_key = identity.public_key_hex();
    let challenge: ChallengeResponse = client
        .post(format!("{hub_url}/auth/challenge"))
        .json(&json!({ "public_key": pub_key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let signature = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    client
        .post(format!("{hub_url}/auth/verify"))
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
            "alliance_voice_grant": grant,
        }))
        .send()
        .await
        .unwrap()
}

/// The whole point of the feature: a member of hub B ends up holding a session
/// on hub A that can reach voice and nothing else, without becoming a member of
/// hub A in any sense.
#[tokio::test]
async fn a_member_of_an_allied_hub_is_admitted_as_a_voice_visitor() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    // Hub B mints. It has to discover that hub A owns the channel by asking,
    // which is the same federation walk the alliance message read does.
    let resp = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "hub B should mint a grant for A's channel"
    );
    let minted: serde_json::Value = resp.json().await.unwrap();
    assert_eq!(minted["owner_hub_url"], hub_a_url.as_str());
    assert_eq!(minted["channel_name"], "war-room");

    // Hub A admits.
    let resp = redeem_grant(&hub_a_url, &user_b, &minted["grant"]).await;
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 200, "hub A should admit the visitor, got {body}");
    let session: serde_json::Value = serde_json::from_str(&body).unwrap();
    assert_eq!(
        session["scope"], "alliance_voice",
        "a visitor must not get a member session"
    );
    let visitor_token = session["token"].as_str().unwrap().to_string();

    // Not a member, in the way that matters: no row at all. Anything less than
    // this and they would appear in rosters, role lists and approval queues.
    let user_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE public_key = $1")
        .bind(&visitor_pk)
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    assert_eq!(user_rows, 0, "admitting a visitor must not create a user");

    let admitted: Option<String> = sqlx::query_scalar(
        "SELECT channel_id FROM alliance_voice_visitors WHERE subject_pubkey = $1",
    )
    .bind(&visitor_pk)
    .fetch_optional(&hub_a_state.db)
    .await
    .unwrap();
    assert_eq!(
        admitted.as_deref(),
        Some(channel_id.as_str()),
        "the visit records the one channel the grant was for"
    );

    // The session works where it must, and nowhere else. `/info` is what the
    // client needs to dial the relay at all.
    let info = client
        .get(format!("{hub_a_url}/info"))
        .bearer_auth(&visitor_token)
        .send()
        .await
        .unwrap();
    assert_eq!(info.status(), 200, "a visitor must be able to read /info");

    // A browser client opens its socket with a ticket, not the token in the URL.
    let ticket = client
        .post(format!("{hub_a_url}/ws/ticket"))
        .bearer_auth(&visitor_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        ticket.status(),
        200,
        "a visitor must be able to take a socket ticket"
    );

    // The room's raised hands and stage, which every participant sees: in its
    // own room, not in another (Wavvon-clients#1064).
    for path in ["raise-hands", "voice-pins"] {
        let own = client
            .get(format!("{hub_a_url}/channels/{channel_id}/{path}"))
            .bearer_auth(&visitor_token)
            .send()
            .await
            .unwrap();
        assert_eq!(own.status(), 200, "{path} of the visited room");
        let other = client
            .get(format!("{hub_a_url}/channels/not-this-room/{path}"))
            .bearer_auth(&visitor_token)
            .send()
            .await
            .unwrap();
        assert_eq!(other.status(), 403, "{path} of another room");
    }

    for path in ["/users", "/channels", "/conversations", "/me"] {
        let resp = client
            .get(format!("{hub_a_url}{path}"))
            .bearer_auth(&visitor_token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            resp.status(),
            403,
            "{path} must be closed to a voice visitor"
        );
    }
}

/// The allowlist is the security boundary, so it has to hold for a route nobody
/// thought about when it was written. `/users` is the one that would leak this
/// hub's whole membership to a guest from another hub.
#[tokio::test]
async fn a_visitor_token_cannot_read_this_hubs_members() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    let minted: serde_json::Value = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session: serde_json::Value = redeem_grant(&hub_a_url, &user_b, &minted["grant"])
        .await
        .json()
        .await
        .unwrap();
    let visitor_token = session["token"].as_str().unwrap();

    for path in ["/users", "/channels", "/conversations"] {
        let resp = client
            .get(format!("{hub_a_url}{path}"))
            .bearer_auth(visitor_token)
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 403, "{path} must be closed to a visitor");
    }
}

/// A visitor has no `users` row and publishes nothing: its device record
/// travels inside `voice_join`, the hub checks the chain, and the roster hands
/// it to the room's peers. A forged one is refused.
#[tokio::test]
async fn a_visitor_joins_with_its_device_record_and_nothing_is_published() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let minted: serde_json::Value = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let session: serde_json::Value = redeem_grant(&hub_a_url, &user_b, &minted["grant"])
        .await
        .json()
        .await
        .unwrap();
    let visitor_token = session["token"].as_str().unwrap();

    // The visitor's identity lives on another hub, so this hub holds no chain
    // for it: the chain travels beside the record. The visitor signs with the
    // key of its session.
    use crate::device_keys_flow::{Owner, T0};
    let owner = Owner::new();
    let cert = owner.cert_for(&user_b.public_key_hex(), "visitor");
    let (_, dh_pub) = wavvon_identity::dm::generate_device_dh_keypair();
    let device_id = wavvon_identity::dm::generate_device_id();
    let dh_pub = hex::encode(dh_pub);
    let sb = wavvon_identity::DeviceKeyRecord::signing_bytes(
        &owner.id,
        &device_id,
        &user_b.public_key_hex(),
        &dh_pub,
        "visitor",
        T0,
    );
    let record = serde_json::to_value(wavvon_identity::DeviceKeyRecord {
        identity_id: owner.id.clone(),
        device_id,
        signer_pubkey: user_b.public_key_hex(),
        dh_pubkey_hex: dh_pub,
        label: "visitor".into(),
        issued_at: T0,
        signer_cert: cert,
        signature: hex::encode(user_b.sign(&sb).to_bytes()),
    })
    .unwrap();
    let chain = serde_json::to_value(owner.records()).unwrap();
    let mut forged = record.clone();
    forged["dh_pubkey_hex"] = json!("dd".repeat(32));

    use futures_util::{SinkExt, StreamExt};
    let ws_url = format!(
        "{}/ws?token={visitor_token}",
        hub_a_url.replace("http://", "ws://")
    );
    let join = |record: serde_json::Value| {
        let ws_url = ws_url.clone();
        let channel_id = channel_id.clone();
        let chain = chain.clone();
        async move {
            let (ws, _) = tokio_tungstenite::connect_async(&ws_url).await.unwrap();
            let (mut tx, mut rx) = ws.split();
            tx.send(tokio_tungstenite::tungstenite::Message::Text(
                json!({ "type": "voice_join", "channel_id": channel_id, "device_record": record, "device_chain": chain })
                    .to_string(),
            ))
            .await
            .unwrap();
            let reply = tokio::time::timeout(std::time::Duration::from_secs(10), async {
                loop {
                    if let Some(Ok(tokio_tungstenite::tungstenite::Message::Text(raw))) =
                        rx.next().await
                    {
                        let v: serde_json::Value = serde_json::from_str(&raw).unwrap_or_default();
                        if matches!(v["type"].as_str(), Some("voice_joined") | Some("error")) {
                            return v;
                        }
                    }
                }
            })
            .await
            .expect("no voice_joined or error within 10s");
            (reply, tx, rx)
        }
    };

    let (refused, _tx, _rx) = join(forged).await;
    assert_eq!(refused["type"], "error", "{refused}");

    let (reply, _tx2, _rx2) = join(record.clone()).await;
    assert_eq!(reply["type"], "voice_joined", "{reply}");
    let me = reply["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["public_key"] == user_b.public_key_hex())
        .expect("the visitor is in its own roster");
    assert_eq!(me["device_record"], record, "peers get the record inline");
    assert_eq!(me["device_chain"], chain, "and the chain it verifies under");
}

/// Hub A re-resolves the channel against its own shared set and never trusts
/// the origin's claim, so a grant naming a channel A has not shared is refused
/// even though its signature is perfectly valid.
#[tokio::test]
async fn a_grant_for_an_unshared_channel_is_refused() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    let minted: serde_json::Value = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // Hub A unshares between mint and redemption. The grant is still signed,
    // still unexpired, and must still be worthless.
    let resp = client
        .delete(format!(
            "{hub_a_url}/alliances/{alliance_id}/channels/{channel_id}"
        ))
        .bearer_auth(&authenticate_user(&hub_a_url, &user_a).await)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204, "unshare should succeed");

    let resp = redeem_grant(&hub_a_url, &user_b, &minted["grant"]).await;
    assert_eq!(resp.status(), 403);
    let body = resp.text().await.unwrap();
    assert!(
        body.contains("channel_not_shared"),
        "unsharing must invalidate an outstanding grant, got {body}"
    );

    let visitors: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alliance_voice_visitors")
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    assert_eq!(visitors, 0, "a refused grant must admit nobody");
}

/// Sets what a channel grants one alliance role (or the base role), as the
/// owning hub's admin would: through the ordinary channel-permissions route.
async fn set_channel_grant(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    channel_id: &str,
    role_id: &str,
    allow: &[&str],
    deny: &[&str],
) -> reqwest::Response {
    client
        .put(format!(
            "{hub_url}/channels/{channel_id}/permissions/{role_id}"
        ))
        .bearer_auth(token)
        .json(&json!({ "allow": allow, "deny": deny }))
        .send()
        .await
        .unwrap()
}

async fn mint_grant(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    alliance_id: &str,
    channel_id: &str,
) -> serde_json::Value {
    client
        .post(format!("{hub_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(token)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

async fn create_alliance_role(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    alliance_id: &str,
    name: &str,
) -> serde_json::Value {
    let resp = client
        .post(format!("{hub_url}/alliances/{alliance_id}/roles"))
        .bearer_auth(token)
        .json(&json!({ "name": name, "colour": "#3355ff" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201, "create alliance role");
    resp.json().await.unwrap()
}

async fn list_alliance_roles(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    alliance_id: &str,
) -> Vec<serde_json::Value> {
    client
        .get(format!("{hub_url}/alliances/{alliance_id}/roles"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Whether visitors may join a room is a permission of the alliance's base role
/// on that channel, set the way any other is.
#[tokio::test]
async fn a_visitor_is_admitted_only_if_the_channel_grants_voice_to_the_alliance() {
    // One test, many sign-ins from one address: raise the per-IP auth budget.
    std::env::set_var(wavvon_hub_env::AUTH_RATE_BURST, "200");
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    // Sharing gave the base role what the old defaults allowed.
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &minted["grant"])
            .await
            .status(),
        200,
        "a fresh share lets allies join its room"
    );

    let resp = set_channel_grant(
        &client,
        &hub_a_url,
        &token_a,
        &channel_id,
        &base,
        &[],
        &["voice.join"],
    )
    .await;
    assert_eq!(resp.status(), 200);
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    let resp = redeem_grant(&hub_a_url, &user_b, &minted["grant"]).await;
    assert_eq!(resp.status(), 403);
    assert!(resp
        .text()
        .await
        .unwrap()
        .contains("voice_join_not_granted"));

    let resp = set_channel_grant(
        &client,
        &hub_a_url,
        &token_a,
        &channel_id,
        &base,
        &["voice.join"],
        &[],
    )
    .await;
    assert_eq!(resp.status(), 200);
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &minted["grant"])
            .await
            .status(),
        200,
        "granting it again must admit the visitor again"
    );
}

/// The three owners of the feature in one walk: a role made on hub B is a role
/// on hub A, hub B says who holds it, and hub A alone decides what it may do.
/// And `@everyone` on hub A no longer reaches a visitor at all.
#[tokio::test]
async fn a_visitor_gets_what_the_channel_grants_its_vouched_role_and_not_everyone() {
    // One test, many sign-ins from one address: raise the per-IP auth budget.
    std::env::set_var(wavvon_hub_env::AUTH_RATE_BURST, "200");
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    // A role created on B is visible on A.
    let role = create_alliance_role(&client, &hub_b_url, &token_b, &alliance_id, "Pilota").await;
    let role_id = role["id"].as_str().unwrap().to_string();
    let on_a = list_alliance_roles(&client, &hub_a_url, &token_a, &alliance_id).await;
    assert_eq!(on_a[0]["name"], "Alleati");
    assert_eq!(on_a[0]["builtin"], true);
    let pilota = on_a
        .iter()
        .find(|r| r["id"] == role_id.as_str())
        .expect("a role created on hub B is listed on hub A");
    assert_eq!(pilota["name"], "Pilota");
    assert_eq!(pilota["colour"], "#3355ff");

    // Hub A closes the room to the base role and opens it to Pilota only.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            &base,
            &[],
            &["voice.join"]
        )
        .await
        .status(),
        200
    );
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            &role_id,
            &["voice.join"],
            &[]
        )
        .await
        .status(),
        200
    );

    // Hub B's member holds nothing yet: refused, even though @everyone on A
    // could join (it is untouched), because @everyone does not reach visitors.
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    assert!(minted["grant"]["payload"]
        .get("alliance_role_ids")
        .is_none());
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &minted["grant"])
            .await
            .status(),
        403
    );

    // Hub B vouches for the role.
    let resp = client
        .put(format!(
            "{hub_b_url}/alliances/{alliance_id}/roles/{role_id}/holders/{visitor_pk}"
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    assert_eq!(
        minted["grant"]["payload"]["alliance_role_ids"],
        json!([role_id])
    );
    let resp = redeem_grant(&hub_a_url, &user_b, &minted["grant"]).await;
    assert_eq!(resp.status(), 200, "the vouched role grants voice.join");

    // An id nobody on A knows, stated by a hub, grants nothing.
    let forged = {
        let mut g = minted["grant"].clone();
        g["payload"]["alliance_role_ids"] = json!(["ar-not-a-role"]);
        g
    };
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &forged).await.status(),
        403
    );

    // The visit records the roles it was admitted on.
    let stored: String = sqlx::query_scalar(
        "SELECT alliance_role_ids FROM alliance_voice_visitors WHERE subject_pubkey = $1",
    )
    .bind(&visitor_pk)
    .fetch_one(&hub_a_state.db)
    .await
    .unwrap();
    assert_eq!(stored, role_id);

    // Denying @everyone on A changes nothing for the visitor.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            "builtin-everyone",
            &[],
            &["voice.join"]
        )
        .await
        .status(),
        200
    );
    let minted = mint_grant(&client, &hub_b_url, &token_b, &alliance_id, &channel_id).await;
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &minted["grant"])
            .await
            .status(),
        200
    );
}

/// One list for the alliance, edited from any member hub, with a removal that
/// reaches everyone and takes its holders and grants with it.
#[tokio::test]
async fn the_role_list_is_shared_and_removal_takes_holders_and_grants_with_it() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;

    let role =
        create_alliance_role(&client, &hub_a_url, &token_a, &alliance_id, "Istruttore").await;
    let role_id = role["id"].as_str().unwrap().to_string();

    // Renamed from the other hub.
    let resp = client
        .put(format!(
            "{hub_b_url}/alliances/{alliance_id}/roles/{role_id}"
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "Istruttrice" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let on_a = list_alliance_roles(&client, &hub_a_url, &token_a, &alliance_id).await;
    assert!(on_a.iter().any(|r| r["name"] == "Istruttrice"));
    assert!(!on_a.iter().any(|r| r["name"] == "Istruttore"));

    // Names are unique, and "Alleati" is taken.
    for name in ["istruttrice", "Alleati"] {
        let resp = client
            .post(format!("{hub_a_url}/alliances/{alliance_id}/roles"))
            .bearer_auth(&token_a)
            .json(&json!({ "name": name }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 409, "{name}");
    }

    // The base role cannot be changed, removed or assigned.
    let base = format!("alleati-{alliance_id}");
    let resp = client
        .put(format!("{hub_a_url}/alliances/{alliance_id}/roles/{base}"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Amici" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client
        .delete(format!("{hub_a_url}/alliances/{alliance_id}/roles/{base}"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
    let resp = client
        .put(format!(
            "{hub_b_url}/alliances/{alliance_id}/roles/{base}/holders/{visitor_pk}"
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);

    // Holders are counted across the alliance but only listed at home.
    assert_eq!(
        client
            .put(format!(
                "{hub_b_url}/alliances/{alliance_id}/roles/{role_id}/holders/{visitor_pk}"
            ))
            .bearer_auth(&token_b)
            .send()
            .await
            .unwrap()
            .status(),
        204
    );
    let counted = list_alliance_roles(&client, &hub_a_url, &token_a, &alliance_id).await;
    let entry = counted
        .iter()
        .find(|r| r["id"] == role_id.as_str())
        .unwrap();
    assert_eq!(entry["holders_here"], 0);
    assert_eq!(entry["holders_total"], 1);
    let holders: serde_json::Value = client
        .get(format!(
            "{hub_b_url}/alliances/{alliance_id}/roles/{role_id}/holders"
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(holders[0]["public_key"], visitor_pk.as_str());

    // A grant that names the role, on hub A.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            &role_id,
            &["messages.read"],
            &[]
        )
        .await
        .status(),
        200
    );

    // Removing it on A removes it on B, with the holder row and the grant.
    let resp = client
        .delete(format!(
            "{hub_a_url}/alliances/{alliance_id}/roles/{role_id}"
        ))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let on_b = list_alliance_roles(&client, &hub_b_url, &token_b, &alliance_id).await;
    assert!(!on_b.iter().any(|r| r["id"] == role_id.as_str()));
    let held: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alliance_role_holders")
        .fetch_one(&hub_b_state.db)
        .await
        .unwrap();
    assert_eq!(held, 0);
    let granted: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM channel_alliance_overwrites WHERE role_id = $1")
            .bind(&role_id)
            .fetch_one(&hub_a_state.db)
            .await
            .unwrap();
    assert_eq!(granted, 0);

    // A hub that missed the removal cannot revive the role by pushing its old
    // copy: the tombstone is newer.
    let stale = json!({
        "alliance_id": alliance_id,
        "roles": [{ "id": role_id, "name": "Istruttrice", "colour": null, "updated_at": 1, "deleted": false }]
    });
    let peer_token = hub_a_state
        .federation_client
        .authenticate(&hub_a_url, &hub_b_state.hub_identity)
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_a_url}/federation/alliance-roles"))
        .bearer_auth(&peer_token)
        .json(&stale)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let on_a = list_alliance_roles(&client, &hub_a_url, &token_a, &alliance_id).await;
    assert!(!on_a.iter().any(|r| r["id"] == role_id.as_str()));
}

/// Only channel-scoped permissions may be granted to an alliance role, and
/// never a ban; the base role is addressed like any other.
#[tokio::test]
async fn hub_scoped_permissions_cannot_be_granted_to_an_alliance_role() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, _token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    for refused in [
        "moderation.kick",
        "roles.manage",
        "invites.manage",
        "hub.settings",
        "moderation.ban.permanent",
        "moderation.ban.temporary",
    ] {
        let resp = set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            &base,
            &[refused],
            &[],
        )
        .await;
        assert_eq!(resp.status(), 400, "{refused}");
    }
    for allowed in [
        "voice.kick",
        "moderation.mute",
        "messages.manage",
        "forum.posts.manage",
    ] {
        let resp = set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &channel_id,
            &base,
            &[allowed],
            &[],
        )
        .await;
        assert_eq!(resp.status(), 200, "{allowed}");
    }

    let listed: serde_json::Value = client
        .get(format!("{hub_a_url}/channels/{channel_id}/permissions"))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let alliance_roles = listed["alliance_roles"].as_array().unwrap();
    assert_eq!(alliance_roles[0]["role_id"], base.as_str());
    assert_eq!(alliance_roles[0]["builtin"], true);
    assert!(alliance_roles[0]["overwrites"]["allow"]
        .as_array()
        .unwrap()
        .iter()
        .any(|p| p == "forum.posts.manage"));
}

/// Managing the names is the alliance manager's, not any member's.
#[tokio::test]
async fn editing_the_alliance_roles_needs_the_alliance_grant() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _channel_id, _token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    // A second person on hub A, holding no roles.
    let plain = Identity::generate();
    let plain_token = authenticate_user(&hub_a_url, &plain).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{alliance_id}/roles"))
        .bearer_auth(&plain_token)
        .json(&json!({ "name": "Intruso" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 403);
}

/// What a visitor can do through the relay is what the channel grants: write
/// where the base role may, moderate only where a vouched role may.
#[tokio::test]
async fn a_relayed_message_and_its_deletion_follow_the_alliance_grants() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _voice, token_b, visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    let text = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "piste" })).await;
    assert_eq!(
        client
            .post(format!("{hub_a_url}/alliances/{alliance_id}/channels"))
            .bearer_auth(&token_a)
            .json(&json!({ "channel_id": text.id }))
            .send()
            .await
            .unwrap()
            .status(),
        200
    );

    let send = |content: &str| {
        let client = client.clone();
        let url = format!(
            "{hub_b_url}/alliances/{alliance_id}/channels/{}/messages",
            text.id
        );
        let token = token_b.clone();
        let body = json!({ "content": content });
        async move {
            client
                .post(url)
                .bearer_auth(token)
                .json(&body)
                .send()
                .await
                .unwrap()
        }
    };

    // A fresh share is writable by the base role.
    let resp = send("ciao").await;
    assert_eq!(resp.status(), 201);
    let first: MessageResponse = resp.json().await.unwrap();

    // Revoking messages.send from the base role closes it.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &base,
            &["messages.read"],
            &["messages.send"]
        )
        .await
        .status(),
        200
    );
    assert_eq!(send("no").await.status(), 403);

    // A role holder gets it back, because hub B vouches for the role.
    let role = create_alliance_role(&client, &hub_b_url, &token_b, &alliance_id, "Pilota").await;
    let role_id = role["id"].as_str().unwrap().to_string();
    client
        .put(format!(
            "{hub_b_url}/alliances/{alliance_id}/roles/{role_id}/holders/{visitor_pk}"
        ))
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap();
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &role_id,
            &["messages.send"],
            &[]
        )
        .await
        .status(),
        200
    );
    assert_eq!(send("sono pilota").await.status(), 201);

    // Deleting someone else's message needs messages.manage for the role.
    let own = client
        .post(format!("{hub_a_url}/channels/{}/messages", text.id))
        .bearer_auth(&token_a)
        .json(&json!({ "content": "del proprietario" }))
        .send()
        .await
        .unwrap()
        .json::<MessageResponse>()
        .await
        .unwrap();
    let delete = |id: &str| {
        let client = client.clone();
        let url = format!(
            "{hub_b_url}/alliances/{alliance_id}/channels/{}/messages/{id}",
            text.id
        );
        let token = token_b.clone();
        async move { client.delete(url).bearer_auth(token).send().await.unwrap() }
    };
    assert_eq!(
        delete(&own.id).await.status(),
        403,
        "refused by the owning hub"
    );
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &role_id,
            &["messages.send", "messages.manage"],
            &[]
        )
        .await
        .status(),
        200
    );
    assert_eq!(delete(&own.id).await.status(), 204);
    let _ = first;
}

/// A read the channel does not grant the alliance's roles is the owning hub's
/// refusal, and the visitor's hub passes it on as one: a 403 with a code the
/// client can show, never a 502 that makes the partner look broken.
#[tokio::test]
async fn a_refused_relayed_read_is_passed_on_with_its_code() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _voice, token_b, _visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    let text = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "chiusa" })).await;
    let forum = create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "guide", "channel_type": "forum" }),
    )
    .await;
    for id in [&text.id, &forum.id] {
        let resp = client
            .post(format!("{hub_a_url}/alliances/{alliance_id}/channels"))
            .bearer_auth(&token_a)
            .json(&json!({ "channel_id": id }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
    }
    let post: serde_json::Value = client
        .post(format!("{hub_a_url}/channels/{}/posts", forum.id))
        .bearer_auth(&token_a)
        .json(&json!({ "title": "Leggimi", "body": "o no" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let post_id = post["summary"]["id"]
        .as_str()
        .or(post["id"].as_str())
        .unwrap()
        .to_string();

    let relayed = [
        format!(
            "{hub_b_url}/alliances/{alliance_id}/channels/{}/messages",
            text.id
        ),
        format!(
            "{hub_b_url}/alliances/{alliance_id}/channels/{}/posts",
            forum.id
        ),
        format!(
            "{hub_b_url}/alliances/{alliance_id}/channels/{}/posts/{post_id}",
            forum.id
        ),
    ];

    // A fresh share is readable by the base role.
    for url in &relayed {
        let resp = client.get(url).bearer_auth(&token_b).send().await.unwrap();
        assert_eq!(resp.status(), 200, "{url}");
    }

    for id in [&text.id, &forum.id] {
        let resp = set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            id,
            &base,
            &[],
            &["messages.read"],
        )
        .await;
        assert_eq!(resp.status(), 200);
    }
    for url in &relayed {
        let resp = client.get(url).bearer_auth(&token_b).send().await.unwrap();
        assert_eq!(resp.status(), 403, "{url}");
        assert_eq!(
            resp.text().await.unwrap(),
            "alliance_read_not_granted",
            "{url}"
        );
    }
}

/// A visitor has no `users` row here by design, so the plain roster lookup
/// finds nothing and they used to render as a bare key. They are named by the
/// hub that vouched for them instead — and that hub travels with the name,
/// because the name itself is asserted rather than proven.
#[tokio::test]
async fn a_visitor_is_named_by_the_hub_that_vouched_for_them() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    let client = reqwest::Client::new();
    let minted: serde_json::Value = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = redeem_grant(&hub_a_url, &user_b, &minted["grant"]).await;
    assert_eq!(resp.status(), 200, "the visitor should be admitted");

    let (display_name, visiting_from) =
        wavvon_hub::routes::ws::voice_identity(&hub_a_state, &visitor_pk).await;
    assert_eq!(
        visiting_from.as_deref(),
        Some("hub-b"),
        "the vouching hub must reach the roster, or a hub-asserted name renders as a local one"
    );
    // Whatever hub B asserted, it is the visitor's own row that carries it —
    // never a `users` row here.
    let _ = display_name;
    let member_rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM users WHERE public_key = $1")
        .bind(&visitor_pk)
        .fetch_one(&hub_a_state.db)
        .await
        .unwrap();
    assert_eq!(member_rows, 0, "a visit must never create a member");

    // A local member keeps the plain shape: no vouching hub at all.
    let (_, owner_visiting_from) =
        wavvon_hub::routes::ws::voice_identity(&hub_a_state, &user_a.public_key_hex()).await;
    assert_eq!(owner_visiting_from, None);
}

/// A grant vouches for membership, never for identity. Presenting someone
/// else's grant fails even with a valid signature over it, because the subject
/// has to be the identity the challenge-response just proved.
#[tokio::test]
async fn a_grant_cannot_be_presented_by_someone_else() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    let minted: serde_json::Value = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": channel_id }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // A different identity entirely, authenticating correctly as itself.
    let thief = Identity::generate();
    let resp = redeem_grant(&hub_a_url, &thief, &minted["grant"]).await;
    assert_eq!(resp.status(), 403);
    assert!(resp
        .text()
        .await
        .unwrap()
        .contains("grant_subject_mismatch"));
}

/// Minting for a channel the origin hub owns itself is a client mistake worth
/// naming: the member should just join voice locally, where they have roles and
/// history, rather than visit their own hub as a guest.
#[tokio::test]
async fn minting_for_your_own_channel_is_refused_as_local() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;

    // Hub B shares one of its own channels with the same alliance.
    let b_channel: ChannelResponse = client
        .post(format!("{hub_b_url}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "guild-hall" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": b_channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let resp = client
        .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": b_channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
    assert!(resp.text().await.unwrap().contains("channel_is_local"));
}

/// Two hubs with **default settings** must be able to form an alliance.
///
/// A fresh hub is `invite_only`, and the invite gate in `/auth/verify` exempted
/// bots but not federating hubs — so hub B's federation client got "This hub
/// requires an invite code" from hub A and the join failed with a 502 blaming
/// the network. Every default hub pair, and nothing caught it: this harness
/// builds `AppState` directly and never writes the `invite_only` setting, so
/// `is_invite_only` answered false and federation auth sailed through. Found by
/// driving two real hub binaries (`e2e-topology`), which is the only place the
/// setting has its real default.
///
/// So this test sets it explicitly. A test that relies on a default it does not
/// state is a test that stops covering the thing the day the default changes.
#[tokio::test]
async fn an_invite_only_hub_still_accepts_a_federating_peer() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let user_b = Identity::generate();
    let token_b = authenticate_user(&hub_b_url, &user_b).await;

    // What a real hub looks like on first boot.
    wavvon_hub::routes::hub::upsert_setting(&hub_a_state.db, "invite_only", "true")
        .await
        .unwrap();

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Default Settings Pact" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(
        status, 200,
        "an invite_only hub must still let a peer hub federate; got {body}"
    );
}

// ---------------------------------------------------------------------------
// Per-alliance delegation (decisions.md, "Alliance permissions: one hub
// permission plus a per-alliance grant list")
// ---------------------------------------------------------------------------

async fn create_role_with(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    name: &str,
    permissions: &[&str],
) -> String {
    let role: serde_json::Value = client
        .post(format!("{hub_url}/roles"))
        .bearer_auth(token)
        .json(&json!({ "name": name, "permissions": permissions, "priority": 5 }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    role["id"].as_str().unwrap().to_string()
}

async fn assign_role_to(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    pubkey: &str,
    role_id: &str,
) {
    let resp = client
        .put(format!("{hub_url}/users/{pubkey}/roles/{role_id}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "assign role: {}", resp.status());
}

async fn create_alliance_named(
    client: &reqwest::Client,
    hub_url: &str,
    token: &str,
    name: &str,
) -> AllianceResponse {
    client
        .post(format!("{hub_url}/alliances"))
        .bearer_auth(token)
        .json(&json!({ "name": name }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Delegating one federation link no longer means handing over the hub — and
/// it delegates *one* link: the same role has no say over the alliance it was
/// not granted on.
#[tokio::test]
async fn an_alliance_manager_acts_on_that_alliance_only() {
    let (hub_url, _state, _guard) = start_hub("hub-delegate").await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = authenticate_user(&hub_url, &owner).await;

    let delegate = Identity::generate();
    let delegate_token = authenticate_user(&hub_url, &delegate).await;
    let delegate_key = delegate.public_key_hex();

    let raiders = create_alliance_named(&client, &hub_url, &owner_token, "Raiders").await;
    let neighbours = create_alliance_named(&client, &hub_url, &owner_token, "Neighbours").await;

    // Nothing about alliances in the role itself.
    let role = create_role_with(&client, &hub_url, &owner_token, "Raid Diplomat", &[]).await;
    assign_role_to(&client, &hub_url, &owner_token, &delegate_key, &role).await;

    let invite = |token: String, alliance_id: String| {
        let client = client.clone();
        let hub_url = hub_url.clone();
        async move {
            client
                .post(format!("{hub_url}/alliances/{alliance_id}/invite"))
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    assert_eq!(
        invite(delegate_token.clone(), raiders.id.clone()).await,
        403,
        "no delegation yet"
    );

    let resp = client
        .put(format!(
            "{hub_url}/alliances/{}/managers/{role}",
            raiders.id
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        204,
        "granting the list is roles.manage's call"
    );

    assert_eq!(
        invite(delegate_token.clone(), raiders.id.clone()).await,
        200,
        "the delegated alliance is theirs to invite into"
    );
    assert_eq!(
        invite(delegate_token.clone(), neighbours.id.clone()).await,
        403,
        "the other alliance is not — that is the whole point of a per-alliance list"
    );

    let listed: Vec<serde_json::Value> = client
        .get(format!("{hub_url}/alliances/{}/managers", raiders.id))
        .bearer_auth(&delegate_token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["role_id"], role);
    assert_eq!(listed[0]["role_name"], "Raid Diplomat");

    // Revoked, and the door closes again.
    let resp = client
        .delete(format!(
            "{hub_url}/alliances/{}/managers/{role}",
            raiders.id
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    assert_eq!(invite(delegate_token, raiders.id).await, 403);
}

/// The trap from the design: sharing a channel is also a channel act, so
/// managing the alliance is not enough on its own. Without this, whoever
/// handles one federation link could expose a private channel they cannot
/// read.
#[tokio::test]
async fn sharing_needs_the_channel_permission_too() {
    let (hub_url, _state, _guard) = start_hub("hub-share-gate").await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = authenticate_user(&hub_url, &owner).await;

    let delegate = Identity::generate();
    let delegate_token = authenticate_user(&hub_url, &delegate).await;
    let delegate_key = delegate.public_key_hex();

    let alliance = create_alliance_named(&client, &hub_url, &owner_token, "Pact").await;
    let staff = create_channel(&client, &hub_url, &owner_token, json!({ "name": "staff" })).await;

    // A diplomat with no channel authority at all.
    let role = create_role_with(&client, &hub_url, &owner_token, "Diplomat", &[]).await;
    assign_role_to(&client, &hub_url, &owner_token, &delegate_key, &role).await;
    let resp = client
        .put(format!(
            "{hub_url}/alliances/{}/managers/{role}",
            alliance.id
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let share = |token: String| {
        let client = client.clone();
        let hub_url = hub_url.clone();
        let alliance_id = alliance.id.clone();
        let channel_id = staff.id.clone();
        async move {
            client
                .post(format!("{hub_url}/alliances/{alliance_id}/channels"))
                .bearer_auth(token)
                .json(&json!({ "channel_id": channel_id }))
                .send()
                .await
                .unwrap()
                .status()
                .as_u16()
        }
    };

    assert_eq!(
        share(delegate_token.clone()).await,
        403,
        "managing the alliance must not be enough to expose a channel"
    );

    // Same person, once they may manage the channel as well.
    let channels_role = create_role_with(
        &client,
        &hub_url,
        &owner_token,
        "Channel Keeper",
        &["channels.manage"],
    )
    .await;
    assign_role_to(
        &client,
        &hub_url,
        &owner_token,
        &delegate_key,
        &channels_role,
    )
    .await;

    assert_eq!(
        share(delegate_token).await,
        200,
        "both halves, now it shares"
    );
}

/// A delegate cannot widen their own delegation: editing the grant list is
/// `roles.manage`, not managing the alliance.
#[tokio::test]
async fn an_alliance_manager_cannot_grant_the_list() {
    let (hub_url, _state, _guard) = start_hub("hub-no-widening").await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = authenticate_user(&hub_url, &owner).await;

    let delegate = Identity::generate();
    let delegate_token = authenticate_user(&hub_url, &delegate).await;
    let delegate_key = delegate.public_key_hex();

    let alliance = create_alliance_named(&client, &hub_url, &owner_token, "Pact").await;
    let role = create_role_with(&client, &hub_url, &owner_token, "Diplomat", &[]).await;
    let other = create_role_with(&client, &hub_url, &owner_token, "Everyone Else", &[]).await;
    assign_role_to(&client, &hub_url, &owner_token, &delegate_key, &role).await;

    let resp = client
        .put(format!(
            "{hub_url}/alliances/{}/managers/{role}",
            alliance.id
        ))
        .bearer_auth(&owner_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let resp = client
        .put(format!(
            "{hub_url}/alliances/{}/managers/{other}",
            alliance.id
        ))
        .bearer_auth(&delegate_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        403,
        "a delegate handing the alliance to another role is exactly what roles.manage gates"
    );
}

/// Whoever may edit the grant list may read it, without managing the
/// alliance; a member holding neither may not.
#[tokio::test]
async fn roles_manage_reads_the_grant_list_it_edits() {
    let (hub_url, _state, _guard) = start_hub("hub-managers-read").await;
    let client = reqwest::Client::new();

    let owner = Identity::generate();
    let owner_token = authenticate_user(&hub_url, &owner).await;

    let editor = Identity::generate();
    let editor_token = authenticate_user(&hub_url, &editor).await;
    let bystander = Identity::generate();
    let bystander_token = authenticate_user(&hub_url, &bystander).await;

    let alliance = create_alliance_named(&client, &hub_url, &owner_token, "Pact").await;
    let editors = create_role_with(
        &client,
        &hub_url,
        &owner_token,
        "Editors",
        &["roles.manage"],
    )
    .await;
    assign_role_to(
        &client,
        &hub_url,
        &owner_token,
        &editor.public_key_hex(),
        &editors,
    )
    .await;

    let list = |token: String| {
        let client = client.clone();
        let url = format!("{hub_url}/alliances/{}/managers", alliance.id);
        async move {
            client
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status()
        }
    };

    assert_eq!(list(editor_token).await, 200, "roles.manage reads the list");
    assert_eq!(
        list(bystander_token).await,
        403,
        "neither managing the alliance nor holding roles.manage"
    );
}

/// An alliance invite used to be a signature over the alliance id: one token
/// per alliance, valid forever, and `/alliances/{id}/join` took it from
/// anyone. Now it is spent on use, and joining needs a peer session.
#[tokio::test]
async fn an_alliance_invite_is_spent_on_use_and_join_needs_a_peer() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Spent" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    // No session at all: refused before the token is even looked at.
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/join", alliance.id))
        .json(&json!({ "invite_token": invite.token, "hub_url": hub_b_url }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_client_error(), "got {}", resp.status());

    let joined = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(joined.status(), 200);

    // The same token again, from a third key: spent.
    let fed = wavvon_hub::federation::client::FederationClient::new();
    let third = Identity::generate();
    let peer_token = fed.authenticate(&hub_a_url, &third).await.unwrap();
    let again = fed
        .post_alliance_join(
            &hub_a_url,
            &peer_token,
            &alliance.id,
            &invite.token,
            "http://127.0.0.1:9",
        )
        .await
        .unwrap();
    assert_eq!(again.status(), 403);
}

/// A peer's session can end on the other side (ban, leave, recovery). The
/// cached token was never dropped, so every call to that peer failed until
/// the process restarted. A refused token is now forgotten and the call
/// retried once with a fresh session.
#[tokio::test]
async fn a_peer_session_that_ended_is_replaced_not_reused() {
    let (hub_a_url, hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Resumed" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let b_channel: ChannelResponse = client
        .post(format!("{hub_b_url}/channels"))
        .bearer_auth(&token_b)
        .json(&json!({ "name": "guild-chat" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    client
        .post(format!("{hub_b_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_b)
        .json(&json!({ "channel_id": b_channel.id }))
        .send()
        .await
        .unwrap();

    let read = || {
        let client = client.clone();
        let url = format!(
            "{hub_a_url}/alliances/{}/channels/{}/messages",
            alliance.id, b_channel.id
        );
        let token = token_a.clone();
        async move {
            client
                .get(url)
                .bearer_auth(token)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    assert_eq!(read().await, 200);

    // Hub B ends hub A's session behind its back.
    sqlx::query("DELETE FROM sessions WHERE public_key = $1")
        .bind(hub_a_state.hub_identity.public_key_hex())
        .execute(&hub_b_state.db)
        .await
        .unwrap();
    assert_eq!(read().await, 200, "the stale token must be replaced");
}

/// A voice grant is signed over its own domain tag (Wavvon-server#111). An
/// untagged grant from a hub that predates the tag still admits; one signed
/// under some other tag the origin's key uses does not.
#[tokio::test]
async fn a_voice_grant_is_domain_tagged() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, channel_id, token_b, _pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let mint = || async {
        client
            .post(format!("{hub_b_url}/alliances/{alliance_id}/voice-grant"))
            .bearer_auth(&token_b)
            .json(&json!({ "channel_id": channel_id }))
            .send()
            .await
            .unwrap()
            .json::<serde_json::Value>()
            .await
            .unwrap()
    };
    let payload_json = |grant: &serde_json::Value| {
        let g: wavvon_hub::routes::alliances::AllianceVoiceGrant =
            serde_json::from_value(grant.clone()).unwrap();
        serde_json::to_string(&g.payload).unwrap()
    };

    // As minted: tagged, and it signs the tagged bytes.
    let minted = mint().await;
    let tagged =
        wavvon_identity::voice_grant_signing_bytes(payload_json(&minted["grant"]).as_bytes());
    wavvon_identity::verify_signature(
        &hub_b_state.hub_identity.public_key_hex(),
        &tagged,
        &hex::decode(minted["grant"]["signature"].as_str().unwrap()).unwrap(),
    )
    .expect("a fresh grant is signed over the tagged bytes");
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &minted["grant"])
            .await
            .status(),
        200
    );

    // Re-signed untagged, the way an older origin hub mints.
    let mut legacy = mint().await["grant"].clone();
    legacy["signature"] = json!(hex::encode(
        hub_b_state
            .hub_identity
            .sign(payload_json(&legacy).as_bytes())
            .to_bytes()
    ));
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &legacy).await.status(),
        200
    );

    // Signed by the same key under another purpose's tag.
    let mut other = mint().await["grant"].clone();
    let mut wrong = b"wavvon/alliance-member/v1\0".to_vec();
    wrong.extend_from_slice(payload_json(&other).as_bytes());
    other["signature"] = json!(hex::encode(
        hub_b_state.hub_identity.sign(&wrong).to_bytes()
    ));
    assert_eq!(
        redeem_grant(&hub_a_url, &user_b, &other).await.status(),
        403
    );
}

/// #313: a pushed alliance invite names its sender, which admins are shown;
/// it must come from that hub, authenticated.
#[tokio::test]
async fn a_pushed_invite_must_come_from_the_hub_it_names() {
    let (hub_url, _state, _guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();
    let invite = |from: &str| {
        json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "alliance_id": "a1",
            "alliance_name": "Totally Legit",
            "from_hub_url": "https://famous.example",
            "from_hub_name": "Famous Hub",
            "from_hub_public_key": from,
            "invite_token": "t",
        })
    };

    let anonymous = client
        .post(format!("{hub_url}/federation/alliance-invite"))
        .json(&invite("ab".repeat(32).as_str()))
        .send()
        .await
        .unwrap();
    assert_eq!(anonymous.status(), 401);

    let sender = Identity::generate();
    let token = wavvon_hub::federation::client::FederationClient::new()
        .authenticate(&hub_url, &sender)
        .await
        .unwrap();
    let forged = client
        .post(format!("{hub_url}/federation/alliance-invite"))
        .bearer_auth(&token)
        .json(&invite("ab".repeat(32).as_str()))
        .send()
        .await
        .unwrap();
    assert_eq!(forged.status(), 403);

    let honest = client
        .post(format!("{hub_url}/federation/alliance-invite"))
        .bearer_auth(&token)
        .json(&invite(&sender.public_key_hex()))
        .send()
        .await
        .unwrap();
    assert_eq!(honest.status(), 200);
}

/// #304: an invite to an alliance this hub already belongs to is refused
/// before the inviter is contacted, since its member list could only add
/// the inviter to that alliance.
#[tokio::test]
async fn an_invite_to_an_alliance_already_joined_is_refused() {
    let (hub_url, _state, _guard) = start_hub("hub-a").await;
    let client = reqwest::Client::new();
    let token = authenticate_user(&hub_url, &Identity::generate()).await;
    let alliance: AllianceResponse = client
        .post(format!("{hub_url}/alliances"))
        .bearer_auth(&token)
        .json(&json!({ "name": "Mine" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let resp = client
        .post(format!("{hub_url}/alliances/join"))
        .bearer_auth(&token)
        .json(&json!({
            "inviter_hub_url": "http://127.0.0.1:9",
            "alliance_id": alliance.id,
            "invite_token": "anything",
            "own_hub_url": hub_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 409);
}

/// #536: the invited hub is not a member and cannot ask the alliance, so the
/// inviter states its members and how many channels they share. The count
/// spans members (hub B's channel is asked over federation) and leaves
/// categories out.
#[tokio::test]
async fn a_pushed_invite_names_the_members_and_counts_shared_channels() {
    let (hub_a_url, _a, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _b, _gb) = start_hub("hub-b").await;
    let (hub_c_url, _c, _gc) = start_hub("hub-c").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;
    let token_c = authenticate_user(&hub_c_url, &Identity::generate()).await;

    let alliance: AllianceResponse = client
        .post(format!("{hub_a_url}/alliances"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Cieli del Nord" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(alliance.member_hub_names.is_empty());

    let share = |hub: String, token: String, body: serde_json::Value| {
        let client = client.clone();
        let id = alliance.id.clone();
        async move {
            let resp = client
                .post(format!("{hub}/alliances/{id}/channels"))
                .bearer_auth(&token)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(resp.status(), 200);
        }
    };

    // Hub A: a category shared with its one channel, and a lone channel.
    let category = create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "raids", "is_category": true }),
    )
    .await;
    create_channel(
        &client,
        &hub_a_url,
        &token_a,
        json!({ "name": "strat", "parent_id": category.id }),
    )
    .await;
    let general = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "general" })).await;
    share(
        hub_a_url.clone(),
        token_a.clone(),
        json!({ "channel_id": category.id, "include_descendants": true }),
    )
    .await;
    share(
        hub_a_url.clone(),
        token_a.clone(),
        json!({ "channel_id": general.id }),
    )
    .await;

    // Hub B joins and shares one channel of its own.
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let b_chat = create_channel(&client, &hub_b_url, &token_b, json!({ "name": "b-chat" })).await;
    share(
        hub_b_url.clone(),
        token_b.clone(),
        json!({ "channel_id": b_chat.id }),
    )
    .await;

    // Hub A pushes an invite to hub C.
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/push-invite", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "target_hub_url": hub_c_url, "own_hub_url": hub_a_url }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "push-invite: {}",
        resp.text().await.unwrap_or_default()
    );

    let pending: Vec<PendingAllianceInviteRow> = client
        .get(format!("{hub_c_url}/alliances/pending-invites"))
        .bearer_auth(&token_c)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].from_hub_name, "hub-a");
    // Oldest first, but both joined within the same second here.
    let mut members = pending[0].member_hub_names.clone().unwrap_or_default();
    members.sort();
    assert_eq!(members, vec!["hub-a".to_string(), "hub-b".to_string()]);
    assert_eq!(pending[0].shared_channel_count, Some(3));

    // The members themselves list each other by name.
    for (hub, token, partner) in [
        (&hub_a_url, &token_a, "hub-b"),
        (&hub_b_url, &token_b, "hub-a"),
    ] {
        let listed: Vec<AllianceResponse> = client
            .get(format!("{hub}/alliances"))
            .bearer_auth(token)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].member_hub_names, vec![partner.to_string()]);
    }
}

/// #536: an invite from a hub that predates the names lists them as null, and
/// a sender cannot park an unbounded list here.
#[tokio::test]
async fn pushed_invite_names_are_optional_and_bounded() {
    let (hub_url, _state, _guard) = start_hub("hub-b").await;
    let client = reqwest::Client::new();
    let admin = authenticate_user(&hub_url, &Identity::generate()).await;
    let sender = Identity::generate();
    let token = wavvon_hub::federation::client::FederationClient::new()
        .authenticate(&hub_url, &sender)
        .await
        .unwrap();
    let invite = |extra: serde_json::Value| {
        let mut body = json!({
            "id": uuid::Uuid::new_v4().to_string(),
            "alliance_id": "a1",
            "alliance_name": "Old Pact",
            "from_hub_url": "https://old.example",
            "from_hub_name": "Old Hub",
            "from_hub_public_key": sender.public_key_hex(),
            "invite_token": "t",
        });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };

    let too_many: Vec<String> = (0..257).map(|i| format!("hub {i}")).collect();
    for extra in [
        json!({ "member_hub_names": too_many }),
        json!({ "member_hub_names": ["x".repeat(201)] }),
        json!({ "shared_channel_count": -1 }),
    ] {
        let resp = client
            .post(format!("{hub_url}/federation/alliance-invite"))
            .bearer_auth(&token)
            .json(&invite(extra))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 400);
    }

    let resp = client
        .post(format!("{hub_url}/federation/alliance-invite"))
        .bearer_auth(&token)
        .json(&invite(json!({})))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let pending: serde_json::Value = client
        .get(format!("{hub_url}/alliances/pending-invites"))
        .bearer_auth(&admin)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let rows = pending.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert!(rows[0]["member_hub_names"].is_null());
    assert!(rows[0]["shared_channel_count"].is_null());
}

/// Every chat is the same (Wavvon-server#711): a member of an allied hub
/// creates a poll in a shared channel and votes in it through their own hub,
/// and the owning hub keeps both under that member, not under the relaying hub.
#[tokio::test]
async fn a_poll_in_a_shared_channel_is_created_and_voted_from_an_allied_hub() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _voice, token_b, _visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    let text = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "piazza" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{alliance_id}/channels"))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": text.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let polls_b = format!(
        "{hub_b_url}/alliances/{alliance_id}/channels/{}/polls",
        text.id
    );
    let poll_body = json!({
        "id": "7f0c6a52-6d0e-4c0f-9d53-1f1f0a3c2b11",
        "question": "Sabato o domenica?",
        "options": [{ "id": "sab", "text": "Sabato" }, { "id": "dom", "text": "Domenica" }],
    });
    let create = || {
        client
            .post(&polls_b)
            .bearer_auth(&token_b)
            .json(&poll_body)
            .send()
    };

    // Sending is the channel's to grant: once it is withheld from the
    // alliance's base role, the owning hub refuses and hub B passes it on.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &base,
            &[],
            &["messages.send"]
        )
        .await
        .status(),
        200
    );
    assert_eq!(create().await.unwrap().status(), 403);
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &base,
            &["messages.read", "messages.send"],
            &[]
        )
        .await
        .status(),
        200
    );
    let resp = create().await.unwrap();
    assert_eq!(resp.status(), 201);
    let poll: serde_json::Value = resp.json().await.unwrap();

    // Sent again through hub B, it is the same poll on hub A.
    let again: serde_json::Value = create().await.unwrap().json().await.unwrap();
    assert_eq!(again, poll);
    assert_eq!(poll["id"], poll_body["id"]);
    let poll_id = poll["id"].as_str().unwrap().to_string();
    let b_key = poll["creator_pubkey"].as_str().unwrap().to_string();
    assert_ne!(b_key, user_a.public_key_hex());

    // Its card names the person, as a relayed message does.
    let cards: serde_json::Value = client
        .get(format!("{hub_a_url}/channels/{}/messages", text.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        cards
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["content"].as_str().is_some_and(
                |c| c.starts_with('[') && c.ends_with("] **Poll:** Sabato o domenica?")
            ) && m["poll_id"] == poll["id"]),
        "no named card in {cards}"
    );

    // The owner votes at home, the ally through hub B.
    let resp = client
        .post(format!("{hub_a_url}/polls/{poll_id}/vote"))
        .bearer_auth(&token_a)
        .json(&json!({ "option_ids": ["sab"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let resp = client
        .post(format!("{polls_b}/{poll_id}/vote"))
        .bearer_auth(&token_b)
        .json(&json!({ "option_ids": ["dom"] }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let mine = |list: serde_json::Value| -> (i64, Vec<String>) {
        let p = &list[0];
        let voted = p["options"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|o| o["voted"].as_bool().unwrap())
            .map(|o| o["id"].as_str().unwrap().to_string())
            .collect();
        (p["total_votes"].as_i64().unwrap(), voted)
    };
    let from_b: serde_json::Value = client
        .get(&polls_b)
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mine(from_b), (2, vec!["dom".to_string()]));
    let from_a: serde_json::Value = client
        .get(format!("{hub_a_url}/channels/{}/polls", text.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(mine(from_a.clone()), (2, vec!["sab".to_string()]));
    assert_eq!(from_a[0]["created_by"], b_key.as_str());

    // The federation route answers allied hubs only: a member calling it
    // directly cannot vote under someone else's name.
    let forged = client
        .post(format!("{hub_a_url}/federation/polls/{poll_id}/vote"))
        .bearer_auth(&token_b)
        .json(&json!({ "voter_pubkey": user_a.public_key_hex(), "option_ids": ["dom"] }))
        .send()
        .await
        .unwrap();
    assert!(forged.status().is_client_error());
}

/// Two allied hubs organise a common event in the channel they share
/// (Wavvon-server#711): a member of the allied hub creates it and answers it
/// through their own hub; the owning hub keeps both under that member, and the
/// event stays in the channel even if asked to be hub-wide.
#[tokio::test]
async fn an_event_in_a_shared_channel_is_created_and_answered_from_an_allied_hub() {
    let (hub_a_url, _hub_a_state, _ga) = start_hub("hub-a").await;
    let (hub_b_url, _hub_b_state, _gb) = start_hub("hub-b").await;
    let client = reqwest::Client::new();

    let user_a = Identity::generate();
    let user_b = Identity::generate();
    let (alliance_id, _voice, token_b, _visitor_pk) =
        alliance_with_shared_voice_channel(&hub_a_url, &hub_b_url, &user_a, &user_b).await;
    let token_a = authenticate_user(&hub_a_url, &user_a).await;
    let base = format!("alleati-{alliance_id}");

    let text = create_channel(&client, &hub_a_url, &token_a, json!({ "name": "raduno" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{alliance_id}/channels"))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": text.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let events_b = format!(
        "{hub_b_url}/alliances/{alliance_id}/channels/{}/events",
        text.id
    );
    let body = json!({
        "title": "Torneo comune",
        "starts_at": 4_000_000_000i64,
        "hub_wide": true,
    });
    let create = || {
        client
            .post(&events_b)
            .bearer_auth(&token_b)
            .json(&body)
            .send()
    };

    // A share lets the allies make events, as a member at home may.
    let resp = create().await.unwrap();
    assert_eq!(resp.status(), 201);
    let event: serde_json::Value = resp.json().await.unwrap();

    // Its card names the person, as a relayed message does.
    let cards: serde_json::Value = client
        .get(format!("{hub_a_url}/channels/{}/messages", text.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert!(
        cards.as_array().unwrap().iter().any(|m| m["content"]
            .as_str()
            .is_some_and(|c| c.starts_with('[')
                && c.contains(" via ")
                && c.contains("**Torneo comune**"))),
        "no named card in {cards}"
    );

    // And withholding it is the channel's to do.
    assert_eq!(
        set_channel_grant(
            &client,
            &hub_a_url,
            &token_a,
            &text.id,
            &base,
            &["messages.read"],
            &["events.create"]
        )
        .await
        .status(),
        200
    );
    assert_eq!(create().await.unwrap().status(), 403);
    let event_id = event["id"].as_str().unwrap().to_string();
    assert_eq!(
        event["hub_wide"], false,
        "an alliance event is never hub-wide"
    );
    assert_eq!(event["channel_id"], text.id.as_str());
    let b_key = event["creator_pubkey"].as_str().unwrap().to_string();
    assert_ne!(b_key, user_a.public_key_hex());

    let resp = client
        .post(format!("{hub_a_url}/events/{event_id}/rsvp"))
        .bearer_auth(&token_a)
        .json(&json!({ "status": "maybe" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);
    let resp = client
        .post(format!("{events_b}/{event_id}/rsvp"))
        .bearer_auth(&token_b)
        .json(&json!({ "status": "going" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 204);

    let from_b: serde_json::Value = client
        .get(&events_b)
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(from_b.as_array().unwrap().len(), 1);
    assert_eq!(from_b[0]["my_rsvp"], "going");
    assert_eq!(from_b[0]["rsvp_counts"]["going"], 1);
    assert_eq!(from_b[0]["rsvp_counts"]["maybe"], 1);

    let from_a: serde_json::Value = client
        .get(format!("{hub_a_url}/events?channel_id={}", text.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(from_a[0]["my_rsvp"], "maybe");
    assert_eq!(from_a[0]["creator_pubkey"], b_key.as_str());

    // A hub-wide event of the owning hub anchored on the shared channel posts
    // its card there, so the alliance sees it like any event of the channel.
    let resp = client
        .post(format!("{hub_a_url}/events"))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": text.id, "title": "Solo nostro", "starts_at": 4_000_000_100i64, "hub_wide": true }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 201);
    let from_b: serde_json::Value = client
        .get(&events_b)
        .bearer_auth(&token_b)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(
        from_b.as_array().unwrap().len(),
        2,
        "anchored here, so the channel shows it"
    );
}

#[tokio::test]
async fn an_allys_rename_reaches_the_other_members() {
    let (hub_a_url, _a, _ga) = start_hub("hub-a-rename").await;
    let (hub_b_url, state_b, _gb) = start_hub("hub-b-rename").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;
    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Rename Pact").await;
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);

    let info: serde_json::Value = client
        .get(format!("{hub_a_url}/info"))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let key_a = info["public_key"].as_str().unwrap().to_string();
    let name_on_b = || async {
        sqlx::query_scalar::<_, String>(
            "SELECT hub_name FROM alliance_members WHERE hub_public_key = $1",
        )
        .bind(&key_a)
        .fetch_one(&state_b.db)
        .await
        .unwrap()
    };
    let before = name_on_b().await;

    let resp = client
        .patch(format!("{hub_a_url}/hub"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Hub Alpha" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    assert_eq!(name_on_b().await, before, "nothing pushes the rename");

    wavvon_hub::alliance_names_worker::refresh_ally_names(&state_b).await;
    assert_eq!(name_on_b().await, "Hub Alpha");
}

#[tokio::test]
async fn a_hub_that_joins_after_a_rename_learns_the_new_name() {
    let (hub_a_url, state_a, _ga) = start_hub("hub-a-late").await;
    let (hub_c_url, state_c, _gc) = start_hub("hub-c-late").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_c = authenticate_user(&hub_c_url, &Identity::generate()).await;
    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Late Pact").await;

    let resp = client
        .patch(format!("{hub_a_url}/hub"))
        .bearer_auth(&token_a)
        .json(&json!({ "name": "Hub Alpha" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.text().await.unwrap());
    let own: String =
        sqlx::query_scalar("SELECT hub_name FROM alliance_members WHERE hub_public_key = $1")
            .bind(state_a.hub_identity.public_key_hex())
            .fetch_one(&state_a.db)
            .await
            .unwrap();
    assert_eq!(own, "Hub Alpha", "a hub's own row follows its name");

    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_c_url}/alliances/join"))
        .bearer_auth(&token_c)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_c_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let on_c: String =
        sqlx::query_scalar("SELECT hub_name FROM alliance_members WHERE hub_public_key = $1")
            .bind(state_a.hub_identity.public_key_hex())
            .fetch_one(&state_c.db)
            .await
            .unwrap();
    assert_eq!(on_c, "Hub Alpha");
}

#[tokio::test]
async fn an_owner_hub_that_does_not_answer_is_unreachable_not_gone() {
    let (hub_a_url, state_a, _ga) = start_hub("hub-a-down").await;
    let (hub_b_url, state_b, _gb) = start_hub("hub-b-down").await;
    let client = reqwest::Client::new();
    let token_a = authenticate_user(&hub_a_url, &Identity::generate()).await;
    let token_b = authenticate_user(&hub_b_url, &Identity::generate()).await;
    let alliance = create_alliance_named(&client, &hub_a_url, &token_a, "Down Pact").await;
    let channel =
        create_channel(&client, &hub_a_url, &token_a, json!({ "name": "war-room" })).await;
    let resp = client
        .post(format!("{hub_a_url}/alliances/{}/channels", alliance.id))
        .bearer_auth(&token_a)
        .json(&json!({ "channel_id": channel.id }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let invite: AllianceInviteResponse = client
        .post(format!("{hub_a_url}/alliances/{}/invite", alliance.id))
        .bearer_auth(&token_a)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let resp = client
        .post(format!("{hub_b_url}/alliances/join"))
        .bearer_auth(&token_b)
        .json(&json!({
            "inviter_hub_url": hub_a_url,
            "alliance_id": alliance.id,
            "invite_token": invite.token,
            "own_hub_url": hub_b_url,
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let listed = get_shared_channels(&client, &hub_b_url, &token_b, &alliance.id).await;
    let entry = listed.iter().find(|c| c.channel_id == channel.id).unwrap();
    assert!(!entry.unreachable);

    // Hub A stops answering: B now knows it only at an address nothing serves.
    sqlx::query(
        "UPDATE alliance_members SET hub_url = 'http://127.0.0.1:9' WHERE hub_public_key = $1",
    )
    .bind(state_a.hub_identity.public_key_hex())
    .execute(&state_b.db)
    .await
    .unwrap();

    let listed = get_shared_channels(&client, &hub_b_url, &token_b, &alliance.id).await;
    let entry = listed
        .iter()
        .find(|c| c.channel_id == channel.id)
        .unwrap_or_else(|| panic!("the channel must stay listed: {listed:?}"));
    assert!(entry.unreachable);

    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/{}/messages",
            alliance.id, channel.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "anyone there?" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 502);
    assert_eq!(
        resp.headers()["x-wavvon-error-code"].to_str().unwrap(),
        "alliance_owner_unreachable"
    );

    // A channel nobody ever listed is still simply not found.
    let resp = client
        .post(format!(
            "{hub_b_url}/alliances/{}/channels/no-such-channel/messages",
            alliance.id
        ))
        .bearer_auth(&token_b)
        .json(&json!({ "content": "hello?" }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), 404);
}
