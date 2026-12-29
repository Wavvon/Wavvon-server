use std::sync::Arc;

use wavvon_hub::server;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

use crate::common;

// A failed query used to answer with the database's own error text. The body
// now carries only the request id, and the id matches the response header.
#[tokio::test]
async fn a_500_carries_the_request_id_and_no_database_text() {
    let (db, _guard) = common::create_test_db().await;
    let state = Arc::new(common::base_state(db.clone()));
    let server = TestServer::new(server::create_router(state));
    let token = common::authenticate(&server, &Identity::generate()).await;

    db.close().await;
    let resp = server.get("/me").authorization_bearer(&token).await;

    resp.assert_status_internal_server_error();
    let id = resp.header("x-request-id");
    let body = resp.text();
    assert_eq!(
        body,
        format!("Internal server error (request {})", id.to_str().unwrap())
    );
}

// A refusal keeps its English text and names its fixed code and the values
// of its template, which a browser may read (Wavvon-server#633).
#[tokio::test]
async fn a_refusal_carries_its_code_and_values() {
    let (server, token) = common::setup_with_owner().await;
    let create = || {
        server
            .post("/channels")
            .authorization_bearer(&token)
            .json(&serde_json::json!({ "name": "città" }))
    };
    create()
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    let resp = create().await;
    resp.assert_status(axum::http::StatusCode::CONFLICT);
    assert_eq!(resp.text(), "Channel 'città' already exists");
    assert_eq!(
        resp.header("x-wavvon-error-code").to_str().unwrap(),
        "channel_already_exists"
    );
    assert_eq!(
        resp.header("x-wavvon-error-args").to_str().unwrap(),
        r#"["citt\u00e0"]"#
    );
    let preflight = server
        .get("/health")
        .add_header("origin", "https://client.example")
        .await;
    let exposed = preflight
        .headers()
        .get("access-control-expose-headers")
        .map(|v| v.to_str().unwrap().to_string())
        .unwrap_or_default();
    assert!(exposed.contains("x-wavvon-error-code"), "{exposed}");
}
