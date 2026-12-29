use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

async fn add(server: &common::TestHarness, token: &str, body: Value) -> Value {
    let resp = server
        .post("/admin/invite-clients")
        .authorization_bearer(token)
        .json(&body)
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    resp.json()
}

async fn invite_code(server: &common::TestHarness, token: &str) -> String {
    let invite: Value = server
        .post("/invites")
        .authorization_bearer(token)
        .json(&json!({}))
        .await
        .json();
    invite["code"].as_str().unwrap().to_string()
}

async fn browser_page(server: &common::TestHarness, code: &str) -> String {
    let resp = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "text/html")
        .await;
    resp.assert_status_success();
    resp.text()
}

#[tokio::test]
async fn the_admin_lists_adds_edits_reorders_and_removes_and_anyone_can_read() {
    let (server, token) = common::setup_with_owner().await;

    let a = add(
        &server,
        &token,
        json!({ "name": "Web A", "address": "https://a.example", "kind": "web", "recommended": true }),
    )
    .await;
    let b = add(&server, &token, json!({ "name": "My app", "kind": "app" })).await;
    assert_eq!(a["position"], 0);
    assert_eq!(b["position"], 1);
    assert_eq!(b["address"], "");

    let resp = server
        .patch(&format!(
            "/admin/invite-clients/{}",
            a["id"].as_str().unwrap()
        ))
        .authorization_bearer(&token)
        .json(&json!({ "name": "Web A2", "recommended": false }))
        .await;
    resp.assert_status_ok();
    assert_eq!(resp.json::<Value>()["name"], "Web A2");

    let ids = [b["id"].as_str().unwrap(), a["id"].as_str().unwrap()];
    server
        .put("/admin/invite-clients/order")
        .authorization_bearer(&token)
        .json(&json!({ "ids": ids }))
        .await
        .assert_status_ok();

    // The public read needs no session.
    let public: Vec<Value> = server.get("/invite-clients").await.json();
    assert_eq!(public.len(), 2);
    assert_eq!(public[0]["id"], ids[0]);
    assert_eq!(public[1]["name"], "Web A2");

    let admin: Vec<Value> = server
        .get("/admin/invite-clients")
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(admin.len(), 2);

    server
        .delete(&format!("/admin/invite-clients/{}", ids[0]))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let public: Vec<Value> = server.get("/invite-clients").await.json();
    assert_eq!(public.len(), 1);
}

#[tokio::test]
async fn only_hub_settings_may_change_the_list_and_bad_entries_are_refused() {
    let (server, owner) = common::setup_with_owner().await;
    let member = common::authenticate(&server, &Identity::generate()).await;
    let body = json!({ "name": "X", "address": "https://x.example", "kind": "web" });

    server
        .post("/admin/invite-clients")
        .authorization_bearer(&member)
        .json(&body)
        .await
        .assert_status_forbidden();
    server
        .get("/admin/invite-clients")
        .authorization_bearer(&member)
        .await
        .assert_status_forbidden();

    for bad in [
        json!({ "name": "X", "address": "javascript:alert(1)", "kind": "web" }),
        json!({ "name": "X", "address": "ftp://x.example", "kind": "web" }),
        json!({ "name": "X", "address": "https://u:p@x.example", "kind": "web" }),
        json!({ "name": "X", "kind": "web" }),
        json!({ "name": "X", "address": "https://x.example", "kind": "app" }),
        json!({ "name": "X", "address": "https://x.example", "kind": "desktop" }),
        json!({ "name": "  ", "address": "https://x.example", "kind": "web" }),
    ] {
        server
            .post("/admin/invite-clients")
            .authorization_bearer(&owner)
            .json(&bad)
            .await
            .assert_status(axum::http::StatusCode::BAD_REQUEST);
    }

    let one = add(&server, &owner, body).await;
    server
        .put("/admin/invite-clients/order")
        .authorization_bearer(&owner)
        .json(&json!({ "ids": [] }))
        .await
        .assert_status(axum::http::StatusCode::BAD_REQUEST);
    server
        .patch(&format!(
            "/admin/invite-clients/{}",
            one["id"].as_str().unwrap()
        ))
        .authorization_bearer(&owner)
        .json(&json!({ "address": "javascript:alert(1)" }))
        .await
        .assert_status(axum::http::StatusCode::BAD_REQUEST);
    server
        .delete("/admin/invite-clients/missing")
        .authorization_bearer(&owner)
        .await
        .assert_status_not_found();
}

#[tokio::test]
async fn the_invite_page_with_nothing_to_list_shows_the_hub_address() {
    let (server, token) = common::setup_with_owner().await;
    let code = invite_code(&server, &token).await;
    let page = browser_page(&server, &code).await;
    assert!(page.contains("enter the hub's address"), "{page}");
    assert!(page.contains(&format!("/join/{code}")));
    assert!(!page.contains("<script"));
}

#[tokio::test]
async fn the_invite_page_lists_each_entry_with_its_invite_link() {
    let (server, token) = common::setup_with_owner().await;
    add(
        &server,
        &token,
        json!({ "name": "Web <A>", "address": "https://a.example/app", "kind": "web", "recommended": true }),
    )
    .await;
    add(&server, &token, json!({ "name": "Desktop", "kind": "app" })).await;
    let code = invite_code(&server, &token).await;

    let resp = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "text/html")
        .add_header("host", "hub.test")
        .await;
    resp.assert_status_success();
    let page = resp.text();
    assert!(page.contains("https://a.example/app?invite="), "{page}");
    assert!(page.contains("Web &lt;A&gt;") && page.contains("recommended"));
    assert!(
        page.contains(&format!("wavvon://hub.test/{code}")),
        "{page}"
    );
    assert!(
        page.contains(&format!("http%3A%2F%2Fhub.test%2Fjoin%2F{code}")),
        "{page}"
    );

    // A program still gets the preview.
    let api = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "application/json")
        .await;
    assert_eq!(api.json::<Value>()["code"], code);
}

#[tokio::test]
async fn a_hosted_client_is_listed_first_and_still_reachable_when_entries_exist() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><html><head></head><body>client</body></html>",
    )
    .unwrap();
    let (server, token) = common::setup_with_owner_and_web_client(dir.path()).await;
    let code = invite_code(&server, &token).await;

    let only_hosted = browser_page(&server, &code).await;
    assert!(
        only_hosted.contains("client</body>"),
        "no entries: straight to the client"
    );

    add(
        &server,
        &token,
        json!({ "name": "Other", "address": "https://o.example", "kind": "web" }),
    )
    .await;
    let page = browser_page(&server, &code).await;
    assert!(page.contains("Open this invite with") && page.contains("?client=hosted"));
    assert!(page.contains("Other"));

    let hosted = server
        .get(&format!("/join/{code}?client=hosted"))
        .add_header("accept", "text/html")
        .await;
    assert!(hosted.text().contains("client</body>"));
}

#[tokio::test]
async fn the_invite_page_does_not_answer_for_a_retired_code() {
    let (server, token) = common::setup_with_owner().await;
    add(
        &server,
        &token,
        json!({ "name": "Other", "address": "https://o.example", "kind": "web" }),
    )
    .await;
    server
        .get("/join/nosuchcode")
        .add_header("accept", "text/html")
        .await
        .assert_status_not_found();
}
