use serde_json::json;
use wavvon_identity::Identity;

use crate::common;

// A ban list names its issuer in the payload. The worker took that name on
// trust and never checked the signature, so one source could claim another
// source's key and replace that source's bans with its own.

async fn serve(body: serde_json::Value) -> String {
    let app = axum::Router::new().route(
        "/federation/banlist",
        axum::routing::get(move || {
            let b = body.clone();
            async move { axum::Json(b) }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

fn list(issuer: &Identity, signer: &Identity, target: &str) -> serde_json::Value {
    let payload = json!({
        "issuer_pubkey": issuer.public_key_hex(),
        "issued_at": 1,
        "entries": [{ "master_pubkey": target, "reason": null, "added_at": 1 }],
    });
    let sig = signer.sign(serde_json::to_string(&payload).unwrap().as_bytes());
    json!({ "payload": payload, "signature": hex::encode(sig.to_bytes()) })
}

async fn synced(state: &wavvon_hub::state::AppState, url: &str, issuer: &Identity) -> i64 {
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at) VALUES ($1, 'soft-flag', 0)",
    )
    .bind(url)
    .execute(&state.db)
    .await
    .unwrap();
    wavvon_hub::banlist_worker::sync_one_source(state, url).await;
    sqlx::query_scalar("SELECT COUNT(*) FROM federated_bans WHERE source_hub_pubkey = $1")
        .bind(issuer.public_key_hex())
        .fetch_one(&state.db)
        .await
        .unwrap()
}

#[tokio::test]
async fn a_list_signed_by_its_issuer_is_synced() {
    let (db, _guard) = common::create_test_db().await;
    let state = common::base_state(db);
    let hub = Identity::generate();
    let url = serve(list(&hub, &hub, &"a".repeat(64))).await;
    assert_eq!(synced(&state, &url, &hub).await, 1);
}

#[tokio::test]
async fn a_list_claiming_someone_elses_key_is_ignored() {
    let (db, _guard) = common::create_test_db().await;
    let state = common::base_state(db);
    let victim = Identity::generate();
    let forger = Identity::generate();
    let url = serve(list(&victim, &forger, &"b".repeat(64))).await;
    assert_eq!(synced(&state, &url, &victim).await, 0);
}

// A soft-flag source used to admit a listed person with no sign to anyone:
// a moderator learned of it only by asking /moderation/history about that one
// member. The hub now raises an item (#486).

async fn pending_flags(server: &common::TestHarness, token: &str) -> serde_json::Value {
    server
        .get("/moderation/banlist-flags")
        .authorization_bearer(token)
        .await
        .json()
}

async fn subscribe_soft_flag(state: &wavvon_hub::state::AppState, url: &str) {
    sqlx::query(
        "INSERT INTO federated_ban_sources (url, policy, added_at) VALUES ($1, 'soft-flag', 0)",
    )
    .bind(url)
    .execute(&state.db)
    .await
    .unwrap();
}

#[tokio::test]
async fn a_sync_that_lists_a_member_raises_one_item() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    let source = Identity::generate();
    let url = serve(list(&source, &source, &member.public_key_hex())).await;
    subscribe_soft_flag(server.state(), &url).await;

    wavvon_hub::banlist_worker::sync_one_source(server.state(), &url).await;
    let flags = pending_flags(&server, &owner_token).await;
    let flags = flags.as_array().unwrap();
    assert_eq!(flags.len(), 1, "{flags:?}");
    assert_eq!(flags[0]["subject_pubkey"], member.public_key_hex());
    assert_eq!(flags[0]["source_hub_pubkey"], source.public_key_hex());

    server
        .get("/moderation/banlist-flags")
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    let id = flags[0]["id"].as_str().unwrap().to_string();
    server
        .post(&format!("/moderation/banlist-flags/{id}/dismiss"))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // The next sync finds the same entry: a dismissed item stays dismissed.
    wavvon_hub::banlist_worker::sync_one_source(server.state(), &url).await;
    assert_eq!(pending_flags(&server, &owner_token).await, json!([]));
}

#[tokio::test]
async fn admitting_a_listed_person_raises_an_item() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let newcomer = Identity::generate();
    let source = Identity::generate();
    let url = serve(list(&source, &source, &newcomer.public_key_hex())).await;
    subscribe_soft_flag(server.state(), &url).await;
    wavvon_hub::banlist_worker::sync_one_source(server.state(), &url).await;
    assert_eq!(pending_flags(&server, &owner_token).await, json!([]));

    common::authenticate(&server, &newcomer).await;
    let flags = pending_flags(&server, &owner_token).await;
    assert_eq!(flags.as_array().unwrap().len(), 1, "{flags:?}");
    assert_eq!(flags[0]["subject_pubkey"], newcomer.public_key_hex());
}

// The Ban and Reports pages name a followed list by its hub's name, not a
// public key, and count its entries (#533).

async fn serve_named(body: serde_json::Value, name: &str) -> String {
    let info = json!({ "name": name, "version": "0" });
    let app = axum::Router::new()
        .route(
            "/federation/banlist",
            axum::routing::get(move || {
                let b = body.clone();
                async move { axum::Json(b) }
            }),
        )
        .route(
            "/info",
            axum::routing::get(move || {
                let i = info.clone();
                async move { axum::Json(i) }
            }),
        );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    url
}

#[tokio::test]
async fn a_followed_list_is_served_with_its_hub_name_and_entry_count() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    common::authenticate(&server, &member).await;
    let source = Identity::generate();
    let url = serve_named(
        list(&source, &source, &member.public_key_hex()),
        "Tavola Rotonda",
    )
    .await;
    subscribe_soft_flag(server.state(), &url).await;

    let sources: serde_json::Value = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(sources[0]["name"].is_null(), "no name before a sync");
    assert_eq!(sources[0]["entry_count"], 0);

    wavvon_hub::banlist_worker::sync_one_source(server.state(), &url).await;
    let sources: serde_json::Value = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(sources[0]["name"], "Tavola Rotonda");
    assert_eq!(sources[0]["entry_count"], 1);

    let flags = pending_flags(&server, &owner_token).await;
    assert_eq!(flags[0]["source_name"], "Tavola Rotonda", "{flags}");
}

#[tokio::test]
async fn a_source_that_cannot_say_its_name_keeps_the_one_it_had() {
    let server = common::setup().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    let source = Identity::generate();
    let url = serve(list(&source, &source, &"c".repeat(64))).await;
    subscribe_soft_flag(server.state(), &url).await;
    sqlx::query("UPDATE federated_ban_sources SET name = 'Tavola Rotonda' WHERE url = $1")
        .bind(&url)
        .execute(&server.state().db)
        .await
        .unwrap();

    wavvon_hub::banlist_worker::sync_one_source(server.state(), &url).await;
    let sources: serde_json::Value = server
        .get("/admin/banlist/sources")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(sources[0]["name"], "Tavola Rotonda");
    assert_eq!(sources[0]["entry_count"], 1);
}
