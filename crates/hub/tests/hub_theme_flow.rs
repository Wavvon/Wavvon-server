use std::io::Write;

use axum::body::Bytes;
use axum::http::StatusCode;
use wavvon_identity::Identity;
use zip::write::SimpleFileOptions;

use crate::common;

fn pack(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    for (name, data) in entries {
        w.start_file(*name, SimpleFileOptions::default()).unwrap();
        w.write_all(data).unwrap();
    }
    w.finish().unwrap().into_inner()
}

const MANIFEST: &str = r##"{"format":"wavvon.theme","version":1,"name":"Sakura","colors":{"dark":{"--accent":"#ff8fb1"}},"preview":"preview.png"}"##;

fn named(name: &str, accent: &str) -> Vec<u8> {
    let manifest = MANIFEST.replace("Sakura", name).replace("#ff8fb1", accent);
    pack(&[("theme.json", manifest.as_bytes()), ("preview.png", b"png")])
}

async fn create(server: &common::TestHarness, token: &str, package: Vec<u8>) -> serde_json::Value {
    let resp = server
        .post("/hub/themes")
        .authorization_bearer(token)
        .bytes(Bytes::from(package))
        .await;
    resp.assert_status(StatusCode::CREATED);
    resp.json()
}

async fn list(server: &common::TestHarness, token: &str) -> Vec<serde_json::Value> {
    let resp = server.get("/hub/themes").authorization_bearer(token).await;
    resp.assert_status_ok();
    resp.json()
}

#[tokio::test]
async fn a_collection_with_one_in_use() {
    let (server, token) = common::setup_with_owner().await;
    let first_pkg = named("Sakura", "#ff8fb1");
    let second_pkg = named("Midnight", "#112233");

    let first = create(&server, &token, first_pkg.clone()).await;
    let second = create(&server, &token, second_pkg.clone()).await;
    assert_eq!(first["name"], "Sakura");
    assert_eq!(first["in_use"], false);
    assert_eq!(first["has_preview"], true);
    let id1 = first["id"].as_str().unwrap().to_string();
    let id2 = second["id"].as_str().unwrap().to_string();
    assert_ne!(id1, id2);
    let sha1 = first["sha256"].as_str().unwrap().to_string();
    let sha2 = second["sha256"].as_str().unwrap().to_string();

    let listed = list(&server, &token).await;
    assert_eq!(listed.len(), 2);
    assert_eq!(listed[0]["id"], id1);
    assert!(listed.iter().all(|t| t["in_use"] == false));
    let uploaded_at = first["uploaded_at"].as_str().unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs() as i64;
    assert!((now - 120..=now + 5)
        .map(wavvon_hub::auth::handlers::iso_from_unix)
        .any(|s| s == uploaded_at));

    // None in use: members see nothing.
    let info: serde_json::Value = server.get("/info").await.json();
    assert!(info.get("theme").is_none());
    let caps = info["capabilities"].as_array().unwrap();
    assert!(caps.contains(&"hub.theme".into()));
    assert!(caps.contains(&"hub.themes".into()));
    server
        .get(&format!("/hub/theme/{sha1}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    // Use the first one.
    let used = server
        .put(&format!("/hub/themes/{id1}/use"))
        .authorization_bearer(&token)
        .await;
    used.assert_status_ok();
    assert_eq!(used.json::<serde_json::Value>()["in_use"], true);
    let info: serde_json::Value = server.get("/info").await.json();
    assert_eq!(info["theme"]["sha256"], sha1);
    assert_eq!(info["theme"]["has_preview"], true);
    let got = server.get(&format!("/hub/theme/{sha1}")).await;
    got.assert_status_ok();
    assert_eq!(got.as_bytes().as_ref(), first_pkg.as_slice());
    assert!(got
        .header("cache-control")
        .to_str()
        .unwrap()
        .contains("immutable"));
    server
        .get(&format!("/hub/theme/{sha1}/preview"))
        .await
        .assert_status_ok();
    server
        .get(&format!("/hub/theme/{sha2}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    // Switching moves the flag: still exactly one in use.
    server
        .put(&format!("/hub/themes/{id2}/use"))
        .authorization_bearer(&token)
        .await
        .assert_status_ok();
    let listed = list(&server, &token).await;
    let in_use: Vec<_> = listed.iter().filter(|t| t["in_use"] == true).collect();
    assert_eq!(in_use.len(), 1);
    assert_eq!(in_use[0]["id"], id2);
    let info: serde_json::Value = server.get("/info").await.json();
    assert_eq!(info["theme"]["sha256"], sha2);
    server
        .get(&format!("/hub/theme/{sha1}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    // Replacing the one in use changes the public hash; the old one is gone.
    let edited_pkg = named("Midnight", "#445566");
    let replaced = server
        .put(&format!("/hub/themes/{id2}"))
        .authorization_bearer(&token)
        .bytes(Bytes::from(edited_pkg.clone()))
        .await;
    replaced.assert_status_ok();
    let replaced: serde_json::Value = replaced.json();
    assert_eq!(replaced["in_use"], true);
    assert_eq!(replaced["id"], id2);
    let sha2b = replaced["sha256"].as_str().unwrap().to_string();
    assert_ne!(sha2b, sha2);
    let info: serde_json::Value = server.get("/info").await.json();
    assert_eq!(info["theme"]["sha256"], sha2b);
    server
        .get(&format!("/hub/theme/{sha2}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .get(&format!("/hub/theme/{sha2b}"))
        .await
        .assert_status_ok();

    // Replacing one not in use does not touch what members see.
    server
        .put(&format!("/hub/themes/{id1}"))
        .authorization_bearer(&token)
        .bytes(Bytes::from(named("Sakura", "#aabbcc")))
        .await
        .assert_status_ok();
    let info: serde_json::Value = server.get("/info").await.json();
    assert_eq!(info["theme"]["sha256"], sha2b);

    // Any theme's package downloads for the admin, not in use or not.
    let dl = server
        .get(&format!("/hub/themes/{id2}/package"))
        .authorization_bearer(&token)
        .await;
    dl.assert_status_ok();
    assert_eq!(dl.as_bytes().as_ref(), edited_pkg.as_slice());
    let dl1 = server
        .get(&format!("/hub/themes/{id1}/package"))
        .authorization_bearer(&token)
        .await;
    dl1.assert_status_ok();
    assert_eq!(
        dl1.as_bytes().as_ref(),
        named("Sakura", "#aabbcc").as_slice()
    );

    // Deleting the one in use leaves none, and picks nothing else.
    server
        .delete(&format!("/hub/themes/{id2}"))
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let info: serde_json::Value = server.get("/info").await.json();
    assert!(info.get("theme").is_none());
    server
        .get(&format!("/hub/theme/{sha2b}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    let listed = list(&server, &token).await;
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0]["in_use"], false);
}

#[tokio::test]
async fn unknown_ids_are_not_found() {
    let (server, token) = common::setup_with_owner().await;
    let pkg = named("Sakura", "#ff8fb1");
    server
        .put("/hub/themes/nope")
        .authorization_bearer(&token)
        .bytes(Bytes::from(pkg))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .delete("/hub/themes/nope")
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .put("/hub/themes/nope/use")
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .get("/hub/themes/nope/package")
        .authorization_bearer(&token)
        .await
        .assert_status(StatusCode::NOT_FOUND);
    server
        .get("/hub/theme/0000")
        .await
        .assert_status(StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn invalid_packages_are_refused_with_the_reason() {
    let (server, token) = common::setup_with_owner().await;
    let good = create(&server, &token, named("Sakura", "#ff8fb1")).await;
    let id = good["id"].as_str().unwrap();
    let bad_token = MANIFEST.replace("#ff8fb1", "url(https://x)");
    let bad = [
        pack(&[
            ("theme.json", MANIFEST.as_bytes()),
            ("../preview.png", b"x"),
        ]),
        pack(&[("theme.json", bad_token.as_bytes()), ("preview.png", b"x")]),
        pack(&[("theme.json", MANIFEST.as_bytes()), ("preview.bmp", b"x")]),
        b"not a zip".to_vec(),
    ];
    for body in bad {
        let resp = server
            .post("/hub/themes")
            .authorization_bearer(&token)
            .bytes(Bytes::from(body.clone()))
            .await;
        resp.assert_status(StatusCode::BAD_REQUEST);
        assert!(!resp.text().is_empty());
        server
            .put(&format!("/hub/themes/{id}"))
            .authorization_bearer(&token)
            .bytes(Bytes::from(body))
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    assert_eq!(list(&server, &token).await.len(), 1);
}

#[tokio::test]
async fn every_admin_route_needs_appearance() {
    let (server, token) = common::setup_with_owner().await;
    let theme = create(&server, &token, named("Sakura", "#ff8fb1")).await;
    let id = theme["id"].as_str().unwrap();
    let member = common::authenticate(&server, &Identity::generate()).await;
    let pkg = named("Sakura", "#ff8fb1");

    server
        .get("/hub/themes")
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .post("/hub/themes")
        .authorization_bearer(&member)
        .bytes(Bytes::from(pkg.clone()))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .put(&format!("/hub/themes/{id}"))
        .authorization_bearer(&member)
        .bytes(Bytes::from(pkg))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .delete(&format!("/hub/themes/{id}"))
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .put(&format!("/hub/themes/{id}/use"))
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    server
        .get(&format!("/hub/themes/{id}/package"))
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert_eq!(list(&server, &token).await.len(), 1);
}

#[tokio::test]
async fn a_hub_holds_at_most_fifty_themes() {
    let (server, token) = common::setup_with_owner().await;
    let pkg = named("Sakura", "#ff8fb1");
    for _ in 0..50 {
        create(&server, &token, pkg.clone()).await;
    }
    server
        .post("/hub/themes")
        .authorization_bearer(&token)
        .bytes(Bytes::from(pkg))
        .await
        .assert_status(StatusCode::CONFLICT);
    assert_eq!(list(&server, &token).await.len(), 50);
}

#[tokio::test]
async fn the_old_routes_are_gone() {
    let (server, token) = common::setup_with_owner().await;
    let resp = server
        .put("/hub/theme")
        .authorization_bearer(&token)
        .bytes(Bytes::from(named("Sakura", "#ff8fb1")))
        .await;
    assert_ne!(resp.status_code(), StatusCode::OK);
    let resp = server
        .delete("/hub/theme")
        .authorization_bearer(&token)
        .await;
    assert!(!resp.status_code().is_success());
}
