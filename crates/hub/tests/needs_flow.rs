//! A program declares the permissions it needs; an admin grants them in one
//! click, through a role made for it. The declaration grants nothing.

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

struct Hub {
    server: common::TestHarness,
    owner: String,
    app_pk: String,
    app: String,
    general: String,
}

async fn hub() -> Hub {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission)
         VALUES ('builtin-everyone', 'apps.register') ON CONFLICT DO NOTHING",
    )
    .execute(&server.state().db)
    .await
    .unwrap();
    let ident = Identity::generate();
    let app = common::authenticate(&server, &ident).await;
    let general: Value = server
        .post("/channels")
        .authorization_bearer(&owner)
        .json(&json!({ "name": "meteo" }))
        .await
        .json();
    Hub {
        server,
        owner,
        app_pk: ident.public_key_hex(),
        app,
        general: general["id"].as_str().unwrap().to_string(),
    }
}

async fn declare(h: &Hub, needs: Value) -> wavvon_test_server::TestResponse {
    h.server
        .put("/me/app/profile")
        .authorization_bearer(&h.app)
        .json(&json!({ "name": "Meteo di bordo", "needs": needs }))
        .await
}

async fn admin_view(h: &Hub) -> Value {
    let v: Value = h
        .server
        .get("/admin/apps")
        .authorization_bearer(&h.owner)
        .await
        .json();
    v.as_array()
        .unwrap()
        .iter()
        .find(|a| a["pubkey"] == h.app_pk)
        .unwrap()
        .clone()
}

fn held(entry: &Value) -> Vec<bool> {
    entry["needs"]
        .as_array()
        .unwrap()
        .iter()
        .map(|n| n["held"].as_bool().unwrap())
        .collect()
}

#[tokio::test]
async fn needs_are_declared_read_back_and_grant_nothing() {
    let h = hub().await;
    declare(
        &h,
        json!([
            { "permission": "messages.send", "channel_id": h.general },
            { "permission": "members.read" },
        ]),
    )
    .await
    .assert_status_success();

    let entry = admin_view(&h).await;
    assert_eq!(entry["needs"][0]["permission"], "messages.send");
    assert_eq!(entry["needs"][0]["channel_name"], "meteo");
    assert_eq!(entry["needs"][1]["permission"], "members.read");
    // members.read is not on @everyone, and sending in #meteo is, so only the
    // first is held without any grant.
    assert_eq!(held(&entry), vec![true, false]);
    assert!(entry.get("role").is_none(), "declaring made no role");

    let me: Value = h
        .server
        .get("/me/app")
        .authorization_bearer(&h.app)
        .await
        .json();
    assert_eq!(me["needs"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn omitting_needs_keeps_them_and_an_empty_list_clears_them() {
    let h = hub().await;
    declare(&h, json!([{ "permission": "members.read" }]))
        .await
        .assert_status_success();
    h.server
        .put("/me/app/profile")
        .authorization_bearer(&h.app)
        .json(&json!({ "name": "Meteo di bordo" }))
        .await
        .assert_status_success();
    assert_eq!(admin_view(&h).await["needs"].as_array().unwrap().len(), 1);
    declare(&h, json!([])).await.assert_status_success();
    assert!(admin_view(&h).await["needs"].as_array().unwrap().is_empty());
}

#[tokio::test]
async fn bad_declarations_are_refused() {
    let h = hub().await;
    declare(&h, json!([{ "permission": "no.such.thing" }]))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    declare(
        &h,
        json!([{ "permission": "members.read", "channel_id": h.general }]),
    )
    .await
    .assert_status(StatusCode::BAD_REQUEST);
    declare(
        &h,
        json!([{ "permission": "messages.send", "channel_id": "nope" }]),
    )
    .await
    .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn granting_makes_the_programs_role_then_adds_to_it() {
    let h = hub().await;
    declare(
        &h,
        json!([
            { "permission": "members.read" },
            { "permission": "messages.manage", "channel_id": h.general },
            { "permission": "events.create" },
        ]),
    )
    .await
    .assert_status_success();
    assert_eq!(held(&admin_view(&h).await), vec![false, false, true]);

    let first: Value = h
        .server
        .post(&format!("/admin/apps/{}/needs/grant", h.app_pk))
        .authorization_bearer(&h.owner)
        .json(&json!({ "permission": "members.read" }))
        .await
        .json();
    assert_eq!(first["role"]["name"], "Meteo di bordo");
    assert_eq!(held(&first), vec![true, false, true]);
    let role_id = first["role"]["id"].as_str().unwrap().to_string();

    let all: Value = h
        .server
        .post(&format!("/admin/apps/{}/needs/grant-all", h.app_pk))
        .authorization_bearer(&h.owner)
        .await
        .json();
    assert_eq!(held(&all), vec![true, true, true]);
    assert_eq!(
        all["role"]["id"], role_id,
        "the same role, not a second one"
    );

    // An ordinary role: visible in Roles, the hub-wide permission on it, the
    // channel one an overwrite.
    let roles: Value = h
        .server
        .get("/roles")
        .authorization_bearer(&h.owner)
        .await
        .json();
    let role = roles
        .as_array()
        .unwrap()
        .iter()
        .find(|r| r["id"] == role_id)
        .expect("listed in Roles");
    assert!(role["permissions"]
        .as_array()
        .unwrap()
        .contains(&json!("members.read")));
    let overwrite: bool = sqlx::query_scalar(
        "SELECT allow FROM channel_permission_overwrites
         WHERE channel_id = $1 AND role_id = $2 AND permission = 'messages.manage'",
    )
    .bind(&h.general)
    .bind(&role_id)
    .fetch_one(&h.server.state().db)
    .await
    .unwrap();
    assert!(overwrite);
}

#[tokio::test]
async fn only_a_declared_need_can_be_granted() {
    let h = hub().await;
    declare(&h, json!([{ "permission": "members.read" }]))
        .await
        .assert_status_success();
    h.server
        .post(&format!("/admin/apps/{}/needs/grant", h.app_pk))
        .authorization_bearer(&h.owner)
        .json(&json!({ "permission": "roles.manage" }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    h.server
        .post("/admin/apps/not-a-program/needs/grant-all")
        .authorization_bearer(&h.owner)
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn granting_needs_roles_manage_and_a_permission_you_hold() {
    let h = hub().await;
    declare(&h, json!([{ "permission": "members.read" }]))
        .await
        .assert_status_success();

    let stranger = common::authenticate(&h.server, &Identity::generate()).await;
    h.server
        .get("/admin/apps")
        .authorization_bearer(&stranger)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    h.server
        .post(&format!("/admin/apps/{}/needs/grant-all", h.app_pk))
        .authorization_bearer(&stranger)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // A delegate with roles.manage but not members.read cannot hand it out.
    let delegate_id = Identity::generate();
    let delegate = common::authenticate(&h.server, &delegate_id).await;
    let role: Value = h
        .server
        .post("/roles")
        .authorization_bearer(&h.owner)
        .json(&json!({ "name": "Role keeper", "permissions": ["roles.manage"], "priority": 10 }))
        .await
        .json();
    h.server
        .put(&format!(
            "/users/{}/roles/{}",
            delegate_id.public_key_hex(),
            role["id"].as_str().unwrap()
        ))
        .authorization_bearer(&h.owner)
        .await
        .assert_status_success();
    h.server
        .post(&format!("/admin/apps/{}/needs/grant-all", h.app_pk))
        .authorization_bearer(&delegate)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(held(&admin_view(&h).await), vec![false]);
}

#[tokio::test]
async fn the_programs_role_goes_when_the_program_does() {
    let h = hub().await;
    declare(&h, json!([{ "permission": "members.read" }]))
        .await
        .assert_status_success();
    let granted: Value = h
        .server
        .post(&format!("/admin/apps/{}/needs/grant-all", h.app_pk))
        .authorization_bearer(&h.owner)
        .await
        .json();
    let role_id = granted["role"]["id"].as_str().unwrap().to_string();

    h.server
        .post("/moderation/kick")
        .authorization_bearer(&h.owner)
        .json(&json!({ "target_public_key": h.app_pk }))
        .await
        .assert_status_ok();

    let left: i64 = sqlx::query_scalar(
        "SELECT (SELECT COUNT(*) FROM roles WHERE id = $1)
              + (SELECT COUNT(*) FROM app_needs WHERE app_pubkey = $2)
              + (SELECT COUNT(*) FROM app_roles WHERE app_pubkey = $2)",
    )
    .bind(&role_id)
    .bind(&h.app_pk)
    .fetch_one(&h.server.state().db)
    .await
    .unwrap();
    assert_eq!(left, 0);
}
