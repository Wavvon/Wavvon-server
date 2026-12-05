//! A program added on Settings › Programmi: its key, then an invite bound to
//! that key. Redeeming it seats the program approved, past `require_approval`
//! and the join application, and lets it declare its profile and needs
//! without `apps.register` (Wavvon-server#541, apps.md §1–2).

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_identity::Identity;
use wavvon_test_server::{TestResponse, TestServer};

use crate::common;

async fn verify(server: &TestServer, identity: &Identity, invite_code: Option<&str>) -> String {
    let pub_key = identity.public_key_hex();
    let challenge: Value = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await
        .json();
    let challenge = challenge["challenge"].as_str().unwrap().to_string();
    let signature = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge).unwrap()).unwrap(),
    );
    let mut body = json!({
        "public_key": pub_key,
        "challenge": challenge,
        "signature": hex::encode(signature.to_bytes()),
    });
    if let Some(code) = invite_code {
        body["invite_code"] = json!(code);
    }
    let resp = server.post("/auth/verify").json(&body).await;
    resp.assert_status_ok();
    resp.json::<Value>()["token"].as_str().unwrap().to_string()
}

async fn invite(server: &TestServer, owner: &str, body: Value) -> String {
    let resp = server
        .post("/invites")
        .authorization_bearer(owner)
        .json(&body)
        .await;
    resp.assert_status(StatusCode::CREATED);
    resp.json::<Value>()["code"].as_str().unwrap().to_string()
}

async fn approval_status(server: &TestServer, token: &str) -> String {
    let me: Value = server.get("/me").authorization_bearer(token).await.json();
    me["approval_status"].as_str().unwrap().to_string()
}

async fn declare(server: &TestServer, token: &str) -> TestResponse {
    server
        .put("/me/app/profile")
        .authorization_bearer(token)
        .json(&json!({
            "name": "Meteo di bordo",
            "needs": [{ "permission": "apps.register" }, { "permission": "members.read" }],
        }))
        .await
}

/// A hub with approval and an application both on, as the issue asks.
async fn gated_hub() -> (common::TestHarness, String) {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner)
        .json(&json!({ "require_approval": true }))
        .await
        .assert_status_ok();
    server
        .put("/admin/application")
        .authorization_bearer(&owner)
        .json(&json!({
            "id": "app-1",
            "enabled": true,
            "questions": [{ "id": "how", "prompt": "How did you find us?", "kind": "text",
                            "required": true, "display_order": 1, "max_len": 200 }],
        }))
        .await
        .assert_status_ok();
    (server, owner)
}

#[tokio::test]
async fn a_bound_invite_seats_a_program_that_declares_itself_and_waits_for_grants() {
    let (server, owner) = gated_hub().await;
    let program = Identity::generate();
    let code = invite(
        &server,
        &owner,
        json!({ "bound_pubkey": program.public_key_hex() }),
    )
    .await;

    let token = verify(&server, &program, Some(&code)).await;
    assert_eq!(approval_status(&server, &token).await, "approved");
    server
        .get("/channels")
        .authorization_bearer(&token)
        .await
        .assert_status_ok();
    let pending: Value = server
        .get("/hub/pending")
        .authorization_bearer(&owner)
        .await
        .json();
    assert!(pending.as_array().unwrap().is_empty(), "nothing queued");

    // No role, yet it may say who it is and what it needs.
    declare(&server, &token).await.assert_status_success();
    let mine: Value = server
        .get("/me/app")
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(mine["needs"][0]["permission"], "apps.register");
    assert_eq!(mine["needs"][0]["held"], false);

    let apps: Value = server
        .get("/admin/apps")
        .authorization_bearer(&owner)
        .await
        .json();
    let entry = apps
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["pubkey"] == program.public_key_hex())
        .expect("the program shows on the admin page")
        .clone();
    assert_eq!(entry["name"], "Meteo di bordo");
    assert!(entry.get("role").is_none(), "declaring made no role");

    // Declaring granted nothing: slash commands still want apps.register.
    let commands = json!({ "commands": [{ "name": "meteo", "description": "Bollettino" }] });
    server
        .put("/me/app/commands")
        .authorization_bearer(&token)
        .json(&commands)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    server
        .post(&format!(
            "/admin/apps/{}/needs/grant",
            program.public_key_hex()
        ))
        .authorization_bearer(&owner)
        .json(&json!({ "permission": "apps.register" }))
        .await
        .assert_status_ok();
    server
        .put("/me/app/commands")
        .authorization_bearer(&token)
        .json(&commands)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn a_bearer_invite_still_waits_for_the_application() {
    let (server, owner) = gated_hub().await;
    let code = invite(&server, &owner, json!({})).await;
    let token = verify(&server, &Identity::generate(), Some(&code)).await;
    assert_eq!(approval_status(&server, &token).await, "pending");
}

#[tokio::test]
async fn a_member_without_a_bound_seat_or_apps_register_cannot_declare() {
    let server = common::setup().await;
    let _owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;
    declare(&server, &member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .get("/me/app")
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

/// The seat is the membership's: leaving ends it, and coming back through an
/// ordinary door does not bring it back.
#[tokio::test]
async fn the_bound_seat_ends_with_the_membership() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let program = Identity::generate();
    let code = invite(
        &server,
        &owner,
        json!({ "bound_pubkey": program.public_key_hex() }),
    )
    .await;
    let token = verify(&server, &program, Some(&code)).await;
    declare(&server, &token).await.assert_status_success();

    server
        .delete("/me")
        .authorization_bearer(&token)
        .await
        .assert_status_success();

    let again = verify(&server, &program, None).await;
    declare(&server, &again)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}

/// The other redemption path: a member already seated redeems an invite bound
/// to it at `POST /join/{code}`, and from then on may declare itself.
#[tokio::test]
async fn a_bound_invite_redeemed_at_join_gives_the_seat_too() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let program = Identity::generate();
    let token = common::authenticate(&server, &program).await;
    declare(&server, &token)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    let code = invite(
        &server,
        &owner,
        json!({ "bound_pubkey": program.public_key_hex() }),
    )
    .await;
    server
        .post(&format!("/join/{code}"))
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    declare(&server, &token).await.assert_status_success();
}
