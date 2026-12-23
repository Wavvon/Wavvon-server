use serde_json::json;
use wavvon_identity::Identity;

use crate::common;

#[tokio::test]
async fn friend_request_accept_flow() {
    let server = common::setup().await;

    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    let bob_token = common::authenticate(&server, &bob).await;

    // Alice sends friend request to Bob
    server
        .post("/friends")
        .authorization_bearer(&alice_token)
        .json(&json!({ "target_public_key": bob.public_key_hex() }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    // Bob sees pending request
    let resp = server
        .get("/friends/pending")
        .authorization_bearer(&bob_token)
        .await;
    let pending: serde_json::Value = resp.json();
    assert_eq!(pending.as_array().unwrap().len(), 1);

    // Alice's friends list is empty (request not yet accepted)
    let resp = server
        .get("/friends")
        .authorization_bearer(&alice_token)
        .await;
    let friends: serde_json::Value = resp.json();
    assert_eq!(friends.as_array().unwrap().len(), 0);

    // Bob accepts
    server
        .post(&format!("/friends/{}/accept", alice.public_key_hex()))
        .authorization_bearer(&bob_token)
        .await
        .assert_status_ok();

    // Both have each other in friends list
    let resp = server
        .get("/friends")
        .authorization_bearer(&alice_token)
        .await;
    let friends: serde_json::Value = resp.json();
    assert_eq!(friends.as_array().unwrap().len(), 1);

    let resp = server
        .get("/friends")
        .authorization_bearer(&bob_token)
        .await;
    let friends: serde_json::Value = resp.json();
    assert_eq!(friends.as_array().unwrap().len(), 1);
}

#[tokio::test]
async fn cannot_friend_yourself() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let token = common::authenticate(&server, &alice).await;

    let resp = server
        .post("/friends")
        .authorization_bearer(&token)
        .json(&json!({ "target_public_key": alice.public_key_hex() }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn remove_friend() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    let bob_token = common::authenticate(&server, &bob).await;

    // Establish friendship
    server
        .post("/friends")
        .authorization_bearer(&alice_token)
        .json(&json!({ "target_public_key": bob.public_key_hex() }))
        .await;
    server
        .post(&format!("/friends/{}/accept", alice.public_key_hex()))
        .authorization_bearer(&bob_token)
        .await;

    // Alice removes Bob
    server
        .delete(&format!("/friends/{}", bob.public_key_hex()))
        .authorization_bearer(&alice_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // Both lists are empty
    let resp = server
        .get("/friends")
        .authorization_bearer(&alice_token)
        .await;
    let friends: serde_json::Value = resp.json();
    assert_eq!(friends.as_array().unwrap().len(), 0);

    let resp = server
        .get("/friends")
        .authorization_bearer(&bob_token)
        .await;
    let friends: serde_json::Value = resp.json();
    assert_eq!(friends.as_array().unwrap().len(), 0);
}

#[tokio::test]
async fn a_request_whose_home_hubs_cannot_be_found_is_refused() {
    let server = common::setup().await;

    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    // Bob is not a member of this hub — he lives on remote_hub.
    let bob = Identity::generate();
    let remote_hub = "https://other-hub.example.com";

    // The hub where Alice met Bob cannot say which are Bob's home hubs, so
    // nothing would carry the request: Alice is told, nothing is stored.
    let resp = server
        .post("/friends")
        .authorization_bearer(&alice_token)
        .json(&json!({
            "target_public_key": bob.public_key_hex(),
            "hub_url": remote_hub,
            "display_name": "Bob from remote",
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    assert_eq!(
        resp.header("x-wavvon-error-code").to_str().unwrap(),
        "friend_home_hubs_unknown"
    );
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM friends")
        .fetch_one(&server.state().db)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

#[tokio::test]
async fn same_hub_friend_omits_hub_url_in_response() {
    let server = common::setup().await;

    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    let bob_token = common::authenticate(&server, &bob).await;

    // Establish a same-hub friendship the normal way (no hub_url)
    server
        .post("/friends")
        .authorization_bearer(&alice_token)
        .json(&json!({ "target_public_key": bob.public_key_hex() }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    server
        .post(&format!("/friends/{}/accept", alice.public_key_hex()))
        .authorization_bearer(&bob_token)
        .await
        .assert_status_ok();

    let resp = server
        .get("/friends")
        .authorization_bearer(&alice_token)
        .await;
    let friends = resp.json::<serde_json::Value>();
    let arr = friends.as_array().unwrap();
    assert_eq!(arr.len(), 1);
    // Same-hub friends don't carry a hub_url — the friend lives on this hub.
    assert!(
        arr[0]["hub_url"].is_null(),
        "same-hub friend should have null hub_url"
    );
}

#[tokio::test]
async fn accept_nonexistent_request_returns_404() {
    let server = common::setup().await;
    let alice = Identity::generate();
    let alice_token = common::authenticate(&server, &alice).await;
    let bob = Identity::generate();
    common::authenticate(&server, &bob).await;

    let resp = server
        .post(&format!("/friends/{}/accept", bob.public_key_hex()))
        .authorization_bearer(&alice_token)
        .await;
    resp.assert_status(axum::http::StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// Requests travel between home hubs (Wavvon-server#733, Wavvon-clients#1059)
// ---------------------------------------------------------------------------

async fn until<F, Fut>(state: &wavvon_hub::state::AppState, mut done: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    for _ in 0..50 {
        if done().await {
            return;
        }
        wavvon_hub::friend_worker::tick(state).await.unwrap();
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let errors: Vec<(String, Option<String>)> =
        sqlx::query_as("SELECT recipient_hub_url, last_error FROM friend_outbox")
            .fetch_all(&state.db)
            .await
            .unwrap();
    panic!("the friend operation never arrived: {errors:?}");
}

async fn list(hub: &str, path: &str, token: &str) -> Vec<serde_json::Value> {
    reqwest::Client::new()
        .get(format!("{hub}{path}"))
        .bearer_auth(token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap()
}

/// Maria's home hub is A, Franco's is B. She asks from A, naming B as where
/// she met him; he sees it on B, accepts there, and she sees him on A.
#[tokio::test]
async fn a_request_reaches_the_other_persons_home_hub_and_back() {
    use crate::device_keys_flow::{http_device_token, join_and_designate, start_real_hub};
    let (hub_a, a_state, _ga) = start_real_hub("hub-a").await;
    let (hub_b, b_state, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let maria = common::Owner::new();
    join_and_designate(&hub_a, &maria, std::slice::from_ref(&hub_a)).await;
    let franco = common::Owner::new();
    join_and_designate(&hub_b, &franco, std::slice::from_ref(&hub_b)).await;
    let maria_token = http_device_token(
        &hub_a,
        &maria.master_device,
        &maria.master_cert(),
        &maria.records(),
    )
    .await;
    let franco_token = http_device_token(
        &hub_b,
        &franco.master_device,
        &franco.master_cert(),
        &franco.records(),
    )
    .await;

    let resp = client
        .post(format!("{hub_a}/friends"))
        .bearer_auth(&maria_token)
        .json(&json!({ "target_public_key": franco.id, "hub_url": hub_b }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    until(&a_state, || async {
        !list(&hub_b, "/friends/pending", &franco_token)
            .await
            .is_empty()
    })
    .await;
    let pending = list(&hub_b, "/friends/pending", &franco_token).await;
    assert_eq!(pending[0]["public_key"], maria.id);
    assert_eq!(pending[0]["hub_url"], hub_a);

    let resp = client
        .patch(format!("{hub_b}/me"))
        .bearer_auth(&franco_token)
        .json(&json!({ "display_name": "Franco" }))
        .send()
        .await
        .unwrap();
    assert!(resp.status().is_success(), "{}", resp.status());

    let resp = client
        .post(format!("{hub_b}/friends/{}/accept", maria.id))
        .bearer_auth(&franco_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::OK);
    until(&b_state, || async {
        !list(&hub_a, "/friends", &maria_token).await.is_empty()
    })
    .await;
    // Maria sees Franco by name, and his home hub is where a removal starts.
    let mine = list(&hub_a, "/friends", &maria_token).await;
    assert_eq!(mine[0]["public_key"], franco.id);
    assert_eq!(mine[0]["display_name"], "Franco");
    assert_eq!(mine[0]["hub_url"], hub_b);
    assert_eq!(
        list(&hub_b, "/friends", &franco_token).await[0]["public_key"],
        maria.id
    );

    // Removing on one side removes on the other.
    let resp = client
        .delete(format!("{hub_a}/friends/{}", franco.id))
        .bearer_auth(&maria_token)
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::NO_CONTENT);
    until(&a_state, || async {
        list(&hub_b, "/friends", &franco_token).await.is_empty()
    })
    .await;
}

/// A hub that is not on the actor's home hub list cannot speak for them.
#[tokio::test]
async fn a_hub_that_is_not_the_actors_home_hub_is_refused() {
    use crate::device_keys_flow::{join_and_designate, start_real_hub};
    let (hub_a, _a_state, _ga) = start_real_hub("hub-a").await;
    let (hub_b, b_state, _gb) = start_real_hub("hub-b").await;
    let (hub_c, c_state, _gc) = start_real_hub("hub-c").await;

    let maria = common::Owner::new();
    join_and_designate(&hub_a, &maria, std::slice::from_ref(&hub_a)).await;
    let franco = common::Owner::new();
    join_and_designate(&hub_b, &franco, std::slice::from_ref(&hub_b)).await;

    // C claims to act for Maria, from its own address and then from A's.
    let token = wavvon_hub::federation::peer_token(&c_state, &hub_b)
        .await
        .unwrap();
    for actor_hub in [&hub_c, &hub_a] {
        let resp = reqwest::Client::new()
            .post(format!("{hub_b}/federation/friends"))
            .bearer_auth(&token)
            .json(&json!({
                "kind": "request",
                "requester": maria.id,
                "target": franco.id,
                "actor_hub_url": actor_hub,
                "created_at": 0,
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), reqwest::StatusCode::FORBIDDEN, "{actor_hub}");
    }
    let rows: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM friends")
        .fetch_one(&b_state.db)
        .await
        .unwrap();
    assert_eq!(rows, 0);
}

/// Two people who share a home hub: a request sent from the sender's other
/// home hub, naming a hub that knows nothing of the recipient, still reaches
/// them through the shared one.
#[tokio::test]
async fn a_request_finds_the_recipient_through_a_home_hub_they_share() {
    use crate::device_keys_flow::{http_device_token, join_and_designate, start_real_hub};
    let (hub_a, a_state, _ga) = start_real_hub("hub-a").await;
    let (hub_c, _c_state, _gc) = start_real_hub("hub-c").await;

    let maria = common::Owner::new();
    join_and_designate(&hub_a, &maria, &[hub_a.clone(), hub_c.clone()]).await;
    join_and_designate(&hub_c, &maria, &[hub_a.clone(), hub_c.clone()]).await;
    let dora = common::Owner::new();
    join_and_designate(&hub_c, &dora, std::slice::from_ref(&hub_c)).await;
    let maria_token = http_device_token(
        &hub_a,
        &maria.master_device,
        &maria.master_cert(),
        &maria.records(),
    )
    .await;
    let dora_token = http_device_token(
        &hub_c,
        &dora.master_device,
        &dora.master_cert(),
        &dora.records(),
    )
    .await;

    let resp = reqwest::Client::new()
        .post(format!("{hub_a}/friends"))
        .bearer_auth(&maria_token)
        .json(&json!({ "target_public_key": dora.id, "hub_url": hub_a }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);
    until(&a_state, || async {
        !list(&hub_c, "/friends/pending", &dora_token)
            .await
            .is_empty()
    })
    .await;
}
