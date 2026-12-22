//! The hub crest (hub-crest.md): a hub's own crest with levels from a badge,
//! and a crest worn by a member, shown as the hub's policy allows.

use axum::http::StatusCode;
use serde_json::json;
use wavvon_identity::Identity;

use crate::common;

const HUB_URL: &str = "https://crest.test";

fn png_data_url(w: u32, h: u32) -> String {
    use base64::Engine;
    let img = image::RgbaImage::from_pixel(w, h, image::Rgba([30, 58, 138, 255]));
    let mut bytes = std::io::Cursor::new(Vec::new());
    img.write_to(&mut bytes, image::ImageFormat::Png).unwrap();
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(bytes.into_inner())
    )
}

async fn badge_with_two_levels(server: &common::TestHarness, owner: &str) -> String {
    let def: serde_json::Value = server
        .post("/admin/badge-defs")
        .authorization_bearer(owner)
        .json(&json!({ "name": "Veteran", "rule": "manual",
                        "levels": [{ "level": 0, "name": "Cadet" }, { "level": 0, "name": "Pilot", "threshold": 1 }] }))
        .await
        .json();
    def["id"].as_str().unwrap().to_string()
}

fn editor(level: i32, text: &str) -> serde_json::Value {
    json!({ "level": level, "kind": "editor", "icon": "🚀", "text": text, "colors": ["#1e3a8a", "#0ea5e9"] })
}

#[tokio::test]
async fn a_crest_follows_the_badge_level_and_only_members_hold_one() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    common::authenticate(&server, &member).await;
    let badge = badge_with_two_levels(&server, &owner).await;

    let crest: serde_json::Value = server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(
            &json!({ "enabled": true, "badge_id": badge, "show_join_button": false,
                        "levels": [editor(0, "ORB9"), editor(1, "CADETTO"), editor(2, "PILOTA")] }),
        )
        .await
        .json();
    assert_eq!(crest["levels"].as_array().unwrap().len(), 3);
    assert_eq!(crest["levels"][1]["name"], "Cadet");
    assert_eq!(crest["show_join_button"], false);
    // A hub that never renamed itself still has a name: the one /info shows.
    assert!(!crest["hub_name"].as_str().unwrap().is_empty());

    // The hub card's counts ride on the public read, members rounded to ten.
    let public: serde_json::Value = server.get("/crest").await.json();
    assert_eq!(public["member_count_approx"].as_i64().unwrap() % 10, 0);
    assert!(public["online_count"].is_i64());

    let pk = member.public_key_hex();
    let held: serde_json::Value = server.get(&format!("/crest/{pk}")).await.json();
    assert_eq!(held["level"], 0);

    server
        .post(&format!("/admin/badge-defs/{badge}/grant"))
        .authorization_bearer(&owner)
        .json(&json!({ "subjects": [pk] }))
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let held: serde_json::Value = server.get(&format!("/crest/{pk}")).await.json();
    assert_eq!(held["level"], 1);

    let stranger = Identity::generate().public_key_hex();
    server
        .get(&format!("/crest/{stranger}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);

    server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(&json!({ "enabled": false, "levels": [editor(0, "ORB9")] }))
        .await
        .assert_status_ok();
    server
        .get(&format!("/crest/{pk}"))
        .await
        .assert_status(StatusCode::NOT_FOUND);
    // A hub that gives no crest has no card, and publishes no counts.
    let public: serde_json::Value = server.get("/crest").await.json();
    assert!(public.get("online_count").is_none());
}

#[tokio::test]
async fn a_crest_definition_is_checked() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;
    let put = |body: serde_json::Value, token: String| {
        let req = server
            .put("/admin/crest")
            .authorization_bearer(&token)
            .json(&body);
        async move { req.await.status_code() }
    };

    assert_eq!(
        put(
            json!({ "enabled": true, "levels": [editor(0, "ORB9")] }),
            member
        )
        .await,
        StatusCode::FORBIDDEN
    );
    for body in [
        json!({ "enabled": true, "levels": [editor(0, "ELEVENCHARS")] }),
        json!({ "enabled": true, "levels": [editor(1, "ORB9")] }),
        json!({ "enabled": true, "levels": [] }),
        json!({ "enabled": true, "levels": [{ "level": 0, "kind": "editor", "text": "ORB9", "colors": [] }] }),
        json!({ "enabled": true, "levels": [{ "level": 0, "kind": "image", "image": png_data_url(144, 72) }] }),
        json!({ "enabled": true, "levels": [{ "level": 0, "kind": "image", "alt": "Orbit", "image": png_data_url(100, 50) }] }),
    ] {
        assert_eq!(put(body, owner.clone()).await, StatusCode::BAD_REQUEST);
    }
}

#[tokio::test]
async fn an_image_crest_is_served_and_kept_when_not_resent() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let level =
        json!({ "level": 0, "kind": "image", "alt": "Orbit 9", "image": png_data_url(144, 72) });
    server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(&json!({ "enabled": true, "levels": [level] }))
        .await
        .assert_status_ok();

    let crest: serde_json::Value = server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(&json!({ "enabled": true, "levels": [{ "level": 0, "kind": "image", "alt": "Orbit 9" }] }))
        .await
        .json();
    let url = crest["levels"][0]["image_url"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(url.starts_with("/crest/image/0"));
    let resp = server.get(&url).await;
    resp.assert_status_ok();
    assert_eq!(resp.header("content-type"), "image/webp");
}

#[tokio::test]
async fn a_worn_crest_shows_with_the_member_as_policy_allows() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = Identity::generate();
    let token = common::authenticate(&server, &member).await;
    let pk = member.public_key_hex();
    sqlx::query("INSERT INTO hub_settings (key, value) VALUES ('hub_url', $1)")
        .bind(HUB_URL)
        .execute(&server.state().db)
        .await
        .unwrap();

    // No crest given yet: wearing it is refused.
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "crest_hub_url": HUB_URL }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(&json!({ "enabled": true, "levels": [editor(0, "ORB9")] }))
        .await
        .assert_status_ok();
    // Every member's list learns of the change from the socket, not a reload.
    let mut events = server.state().chat_tx.subscribe();
    let mut member_updated = move || loop {
        let (_, json) = events.try_recv().expect("a member_updated frame");
        let v: serde_json::Value = serde_json::from_str(&json).unwrap();
        if v["type"] == "member_updated" {
            return v;
        }
    };
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "crest_hub_url": HUB_URL }))
        .await
        .assert_status_ok();
    assert_eq!(member_updated()["crest"]["text"], "ORB9");

    let crest_of = |list: serde_json::Value| {
        list.as_array()
            .unwrap()
            .iter()
            .find(|u| u["public_key"] == pk)
            .map(|u| u["crest"].clone())
            .unwrap()
    };
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner)
        .await
        .json();
    let crest = crest_of(users);
    assert_eq!(crest["text"], "ORB9");
    assert_eq!(crest["hub_url"], HUB_URL);
    assert_eq!(crest["verified"], true);

    let profile: serde_json::Value = server
        .get(&format!("/users/{pk}/profile"))
        .authorization_bearer(&owner)
        .await
        .json();
    assert_eq!(profile["crest"]["text"], "ORB9");

    // The owner changes the look: a member already wearing it sees the new
    // one at once, not after the next stale pass.
    server
        .put("/admin/crest")
        .authorization_bearer(&owner)
        .json(&json!({ "enabled": true, "levels": [editor(0, "NEW1")] }))
        .await
        .assert_status_ok();
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner)
        .await
        .json();
    assert_eq!(crest_of(users)["text"], "NEW1");
    // And open clients are told, without the member doing anything (#699).
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    let redrawn = member_updated();
    assert_eq!(redrawn["public_key"], pk);
    assert_eq!(redrawn["crest"]["text"], "NEW1");

    // With "allies", this hub's own crest still shows, with or without hub_url.
    server
        .put("/admin/crest/policy")
        .authorization_bearer(&owner)
        .json(&json!({ "policy": "allies" }))
        .await
        .assert_status_ok();
    sqlx::query("DELETE FROM hub_settings WHERE key = 'hub_url'")
        .execute(&server.state().db)
        .await
        .unwrap();
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner)
        .await
        .json();
    assert_eq!(crest_of(users)["text"], "NEW1");
    sqlx::query("INSERT INTO hub_settings (key, value) VALUES ('hub_url', $1)")
        .bind(HUB_URL)
        .execute(&server.state().db)
        .await
        .unwrap();

    for policy in [
        json!({ "policy": "none" }),
        json!({ "policy": "all", "blocklist": [HUB_URL] }),
    ] {
        server
            .put("/admin/crest/policy")
            .authorization_bearer(&owner)
            .json(&policy)
            .await
            .assert_status_ok();
        let users: serde_json::Value = server
            .get("/users")
            .authorization_bearer(&owner)
            .await
            .json();
        assert!(crest_of(users).is_null());
    }

    server
        .put("/admin/crest/policy")
        .authorization_bearer(&owner)
        .json(&json!({ "policy": "all" }))
        .await
        .assert_status_ok();
    server
        .patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "crest_hub_url": "" }))
        .await
        .assert_status_ok();
    let cleared = member_updated();
    assert!(cleared.as_object().unwrap().contains_key("crest"));
    assert!(cleared["crest"].is_null());
    let users: serde_json::Value = server
        .get("/users")
        .authorization_bearer(&owner)
        .await
        .json();
    assert!(crest_of(users).is_null());
}
