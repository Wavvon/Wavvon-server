//! Saved widgets (Wavvon-server#341, #551). A widget's answer is cached per
//! widget id, so each test reads only the widgets it created.

use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common::{self, TestHarness};

async fn create(h: &TestHarness, token: &str, body: Value) -> Value {
    let resp = h
        .post("/admin/widgets")
        .authorization_bearer(token)
        .json(&body)
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    resp.json()
}

/// The Join button needs the hub's public address to build the invite link.
async fn set_public_url(h: &TestHarness) {
    *h.state().canonical_url.write().await = Some("https://hub.example".to_string());
}

/// Seats a named member and marks them online.
async fn online(h: &TestHarness, name: &str) -> (Identity, String) {
    let id = Identity::generate();
    let token = common::authenticate(h, &id).await;
    h.patch("/me")
        .authorization_bearer(&token)
        .json(&json!({ "display_name": name }))
        .await
        .assert_status_success();
    h.state()
        .online_users
        .write()
        .await
        .insert(id.public_key_hex(), 1);
    (id, token)
}

#[tokio::test]
async fn an_admin_creates_lists_updates_and_deletes_widgets() {
    let (h, owner) = common::setup_with_owner().await;

    let empty: Value = h
        .get("/admin/widgets")
        .authorization_bearer(&owner)
        .await
        .json();
    assert!(
        empty.as_array().unwrap().is_empty(),
        "a fresh hub has no widget"
    );

    let w = create(
        &h,
        &owner,
        json!({
            "name": "Italian site", "mode": "names", "theme": "auto",
            "note": "For the forum sidebar", "order": ["button", "header", "who"],
            "align": "center", "button_place": "below_full", "density": "roomy",
            "invite_code": "abc123", "accent": "#AA00FF", "button_label": "Vieni",
            "show_banner": true, "avatars": true, "max_names": 5,
            "width": 300, "height": 400
        }),
    )
    .await;
    let id = w["id"].as_str().unwrap().to_string();
    assert_eq!(id.len(), 10);
    assert_eq!(w["accent"], "#aa00ff");
    assert_eq!(w["voice_rooms"], Value::Null);
    assert_eq!(w["max_names"], 5);
    assert_eq!(w["note"], "For the forum sidebar");
    assert_eq!(w["order"], json!(["button", "header", "who"]));
    assert_eq!(
        (&w["align"], &w["button_place"], &w["density"]),
        (&json!("center"), &json!("below_full"), &json!("roomy"))
    );
    assert!(w.get("lang").is_none(), "{w}");
    assert!(w["created_at"].as_i64().unwrap() > 0);

    let list: Value = h
        .get("/admin/widgets")
        .authorization_bearer(&owner)
        .await
        .json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["name"], "Italian site");

    let put = h
        .put(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&owner)
        .json(&json!({ "name": "Renamed", "mode": "counts" }))
        .await;
    put.assert_status_ok();
    let put: Value = put.json();
    assert_eq!(put["name"], "Renamed");
    assert_eq!(
        put["density"], "normal",
        "a replace resets what it leaves out"
    );
    assert!(put["note"].is_null());
    assert_eq!(put["created_at"], w["created_at"]);
    assert!(put["invite_code"].is_null());

    h.put("/admin/widgets/nosuchid")
        .authorization_bearer(&owner)
        .json(&json!({ "name": "x", "mode": "counts" }))
        .await
        .assert_status_not_found();

    h.delete(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&owner)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    h.delete(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&owner)
        .await
        .assert_status_not_found();
    let list: Value = h
        .get("/admin/widgets")
        .authorization_bearer(&owner)
        .await
        .json();
    assert!(list.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn every_admin_route_refuses_a_caller_without_hub_settings() {
    let (h, owner) = common::setup_with_owner().await;
    let w = create(&h, &owner, json!({ "name": "W", "mode": "counts" })).await;
    let id = w["id"].as_str().unwrap();
    let (_, member) = online(&h, "Alice").await;
    let body = json!({ "name": "W", "mode": "counts" });

    h.get("/admin/widgets")
        .authorization_bearer(&member)
        .await
        .assert_status_forbidden();
    h.post("/admin/widgets")
        .authorization_bearer(&member)
        .json(&body)
        .await
        .assert_status_forbidden();
    h.put(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&member)
        .json(&body)
        .await
        .assert_status_forbidden();
    h.delete(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&member)
        .await
        .assert_status_forbidden();
    h.post("/admin/widgets/preview")
        .authorization_bearer(&member)
        .json(&body)
        .await
        .assert_status_forbidden();
    h.post("/admin/widgets/preview")
        .json(&body)
        .await
        .assert_status_unauthorized();
    h.get(&format!("/widget/{id}")).await.assert_status_ok();
}

#[tokio::test]
async fn a_bad_configuration_is_refused() {
    let (h, owner) = common::setup_with_owner().await;
    for body in [
        json!({ "name": "W", "mode": "off" }),
        json!({ "name": "", "mode": "counts" }),
        json!({ "name": "W", "mode": "counts", "theme": "sepia" }),
        json!({ "name": "W", "mode": "counts", "order": ["header", "who"] }),
        json!({ "name": "W", "mode": "counts", "align": "right" }),
        json!({ "name": "W", "mode": "counts", "button_place": "top" }),
        json!({ "name": "W", "mode": "counts", "density": "airy" }),
        json!({ "name": "W", "mode": "counts", "online_label": "x".repeat(33) }),
        json!({ "name": "W", "mode": "counts", "note": "x".repeat(201) }),
        json!({ "name": "W", "mode": "counts", "accent": "red" }),
        json!({ "name": "W", "mode": "counts", "max_names": 0 }),
        json!({ "name": "W", "mode": "counts", "width": 100 }),
        json!({ "name": "W", "mode": "counts", "invite_code": "a b" }),
        json!({ "name": "W", "mode": "voice", "voice_rooms": ["no-such-channel"] }),
    ] {
        let resp = h
            .post("/admin/widgets")
            .authorization_bearer(&owner)
            .json(&body)
            .await;
        resp.assert_status_bad_request();
    }
    for unknown in [json!({ "surprise": 1 }), json!({ "lang": "en" })] {
        let mut body = json!({ "name": "W", "mode": "counts" });
        body.as_object_mut()
            .unwrap()
            .extend(unknown.as_object().unwrap().clone());
        h.post("/admin/widgets")
            .authorization_bearer(&owner)
            .json(&body)
            .await
            .assert_status(axum::http::StatusCode::UNPROCESSABLE_ENTITY);
    }
}

#[tokio::test]
async fn a_hub_holds_at_most_fifty_widgets() {
    let (h, owner) = common::setup_with_owner().await;
    for i in 0..50 {
        create(
            &h,
            &owner,
            json!({ "name": format!("W{i}"), "mode": "counts" }),
        )
        .await;
    }
    let over = h
        .post("/admin/widgets")
        .authorization_bearer(&owner)
        .json(&json!({ "name": "one too many", "mode": "counts" }))
        .await;
    over.assert_status(axum::http::StatusCode::CONFLICT);
    assert!(over.text().contains("50"), "{}", over.text());
}

#[tokio::test]
async fn the_page_and_the_data_show_only_what_may_be_shown() {
    let (h, owner) = common::setup_with_owner().await;
    let (visible, _) = online(&h, "Alice").await;
    let (invisible, _) = online(&h, "Bob").await;
    let (opted_out, tok) = online(&h, "Carol").await;
    sqlx::query("UPDATE users SET presence_status = 'invisible' WHERE public_key = $1")
        .bind(invisible.public_key_hex())
        .execute(&h.state().db)
        .await
        .unwrap();
    let me: Value = h
        .patch("/me")
        .authorization_bearer(&tok)
        .json(&json!({ "widget_hidden": true }))
        .await
        .json();
    assert_eq!(me["widget_hidden"], true);

    let w = create(
        &h,
        &owner,
        json!({ "name": "W", "mode": "names", "invite_code": "abc123" }),
    )
    .await;
    let id = w["id"].as_str().unwrap();

    let resp = h.get(&format!("/widget/{id}.json")).await;
    resp.assert_status_ok();
    assert_eq!(
        resp.header("access-control-allow-origin").to_str().unwrap(),
        "*"
    );
    let text = resp.text();
    let body: Value = serde_json::from_str(&text).unwrap();
    let names: Vec<&str> = body["members"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["Alice"], "{text}");
    assert_eq!(body["online_count"], 1);
    for i in [&visible, &invisible, &opted_out] {
        assert!(!text.contains(&i.public_key_hex()), "a key leaked: {text}");
    }

    let page = h.get(&format!("/widget/{id}")).await;
    page.assert_status_ok();
    let csp = page.header("content-security-policy");
    let csp = csp.to_str().unwrap();
    assert!(csp.contains("frame-ancestors *"), "{csp}");
    assert!(csp.contains("default-src 'none'"), "{csp}");
    assert!(csp.contains("img-src data: 'self'"), "{csp}");
    assert!(!csp.contains("script-src"), "{csp}");
    let html = page.text();
    assert!(html.contains("Alice") && !html.contains("Carol"), "{html}");
    assert!(html.contains("1 online"), "{html}");
    assert!(!html.contains("<script"), "{html}");
}

#[tokio::test]
async fn counts_drop_names_and_labels_replace_the_english_words() {
    let (h, owner) = common::setup_with_owner().await;
    set_public_url(&h).await;
    online(&h, "Alice").await;
    let counts = create(&h, &owner, json!({ "name": "C", "mode": "counts" })).await;
    let body: Value = h
        .get(&format!("/widget/{}.json", counts["id"].as_str().unwrap()))
        .await
        .json();
    assert_eq!(body["online_count"], 1);
    assert!(body.get("members").is_none(), "{body}");

    let id = counts["id"].as_str().unwrap();
    let html = h.get(&format!("/widget/{id}")).await.text();
    assert!(
        html.contains("<html lang=en>") && html.contains("1 online"),
        "{html}"
    );

    let labelled = create(
        &h,
        &owner,
        json!({
            "name": "L", "mode": "counts", "invite_code": "x",
            "online_label": " peons ", "note": "Private: do not show"
        }),
    )
    .await;
    let lid = labelled["id"].as_str().unwrap();
    let html = h.get(&format!("/widget/{lid}")).await.text();
    assert!(
        html.contains("1 peons") && html.contains(">Join</a>"),
        "{html}"
    );
    assert!(!html.contains("Private"), "the note is the admin's: {html}");
    let body = h.get(&format!("/widget/{lid}.json")).await.text();
    assert!(!body.contains("Private"), "{body}");
}

#[tokio::test]
async fn names_are_capped_with_a_more_line_and_avatars_are_optional() {
    let (h, owner) = common::setup_with_owner().await;
    for name in ["Ann", "Ben", "Cat"] {
        let (_, tok) = online(&h, name).await;
        h.patch("/me")
            .authorization_bearer(&tok)
            .json(&json!({ "avatar": "data:image/png;base64,AAAA" }))
            .await
            .assert_status_success();
    }
    let capped = create(
        &h,
        &owner,
        json!({
            "name": "c", "mode": "names", "max_names": 2, "avatars": true,
            "more_label": "altri"
        }),
    )
    .await;
    let html = h
        .get(&format!("/widget/{}", capped["id"].as_str().unwrap()))
        .await
        .text();
    assert!(html.contains("Ann") && html.contains("Ben"), "{html}");
    assert!(!html.contains("Cat"), "{html}");
    assert!(html.contains("+1 altri"), "{html}");
    assert!(html.contains("<img class=a src=\"data:image/png"), "{html}");
    assert!(html.contains("3 online"), "{html}");

    let plain = create(
        &h,
        &owner,
        json!({ "name": "p", "mode": "names", "max_names": 10 }),
    )
    .await;
    let pid = plain["id"].as_str().unwrap();
    let html = h.get(&format!("/widget/{pid}")).await.text();
    assert!(html.contains("Cat") && !html.contains("more"), "{html}");
    assert!(!html.contains("class=a"), "avatars are off: {html}");
    let body: Value = h.get(&format!("/widget/{pid}.json")).await.json();
    assert!(body["members"][0].get("avatar").is_none(), "{body}");
    let body: Value = h
        .get(&format!("/widget/{}.json", capped["id"].as_str().unwrap()))
        .await
        .json();
    assert_eq!(body["more"], 1);
    assert_eq!(body["members"].as_array().unwrap().len(), 2);
}

#[tokio::test]
async fn a_remote_avatar_never_becomes_an_image_source() {
    let (h, owner) = common::setup_with_owner().await;
    let (_, tok) = online(&h, "Ann").await;
    h.patch("/me")
        .authorization_bearer(&tok)
        .json(&json!({ "avatar": "https://tracker.example/a.png" }))
        .await
        .assert_status_success();
    let w = create(
        &h,
        &owner,
        json!({ "name": "w", "mode": "names", "avatars": true }),
    )
    .await;
    let html = h
        .get(&format!("/widget/{}", w["id"].as_str().unwrap()))
        .await
        .text();
    assert!(!html.contains("tracker.example"), "{html}");
}

#[tokio::test]
async fn theme_accent_and_button_label_shape_the_page() {
    let (h, owner) = common::setup_with_owner().await;
    set_public_url(&h).await;
    let auto = create(
        &h,
        &owner,
        json!({
            "name": "a", "mode": "counts", "theme": "auto", "invite_code": "x",
            "accent": "#112233", "button_label": "Hop in"
        }),
    )
    .await;
    let html = h
        .get(&format!("/widget/{}", auto["id"].as_str().unwrap()))
        .await
        .text();
    assert!(
        html.contains("@media (prefers-color-scheme:dark)"),
        "{html}"
    );
    assert!(html.contains("background:#112233"), "{html}");
    assert!(html.contains(">Hop in</a>"), "{html}");

    let dark = create(
        &h,
        &owner,
        json!({ "name": "d", "mode": "counts", "theme": "dark" }),
    )
    .await;
    let html = h
        .get(&format!("/widget/{}", dark["id"].as_str().unwrap()))
        .await
        .text();
    assert!(!html.contains("prefers-color-scheme"), "{html}");
    assert!(html.contains("--bg:#16171a"), "{html}");
    assert!(!html.contains("class=j"), "no invite, no button: {html}");
    assert!(
        !html.contains("#d99a2b") || !html.contains("class=j"),
        "{html}"
    );

    let light = create(
        &h,
        &owner,
        json!({ "name": "l", "mode": "counts", "invite_code": "x" }),
    )
    .await;
    let html = h
        .get(&format!("/widget/{}", light["id"].as_str().unwrap()))
        .await
        .text();
    assert!(html.contains("background:#d99a2b"), "{html}");
    assert!(
        html.contains("href=\"https://hub.example/join/x\""),
        "{html}"
    );
}

#[tokio::test]
async fn the_banner_shows_only_when_asked_and_the_hub_has_one() {
    let (h, owner) = common::setup_with_owner().await;
    let w = create(
        &h,
        &owner,
        json!({ "name": "b", "mode": "counts", "show_banner": true }),
    )
    .await;
    let url = format!("/widget/{}", w["id"].as_str().unwrap());
    assert!(!h.get(&url).await.text().contains("hub/landing-image"));

    sqlx::query("INSERT INTO hub_settings (key, value) VALUES ('landing_image_mime', 'image/png') ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value")
        .execute(&h.state().db)
        .await
        .unwrap();
    // The first answer is cached for a few seconds; an update drops it.
    h.put(&format!("/admin/widgets/{}", w["id"].as_str().unwrap()))
        .authorization_bearer(&owner)
        .json(&json!({ "name": "b", "mode": "counts", "show_banner": true }))
        .await
        .assert_status_ok();
    assert!(h
        .get(&url)
        .await
        .text()
        .contains("src=\"/hub/landing-image\""));

    let off = create(&h, &owner, json!({ "name": "o", "mode": "counts" })).await;
    let html = h
        .get(&format!("/widget/{}", off["id"].as_str().unwrap()))
        .await
        .text();
    assert!(!html.contains("hub/landing-image"), "{html}");
}

#[tokio::test]
async fn voice_lists_visible_rooms_and_honours_a_chosen_set() {
    let (h, owner) = common::setup_with_owner().await;
    let (alice, _) = online(&h, "Alice").await;
    let mut ids = Vec::new();
    for name in ["Lounge", "Mod office", "Games"] {
        let ch: Value = h
            .post("/channels")
            .authorization_bearer(&owner)
            .json(&json!({ "name": name, "channel_type": "voice" }))
            .await
            .json();
        ids.push(ch["id"].as_str().unwrap().to_string());
    }
    h.put(&format!(
        "/channels/{}/permissions/builtin-everyone",
        ids[1]
    ))
    .authorization_bearer(&owner)
    .json(&json!({ "allow": [], "deny": ["voice.join", "messages.read"] }))
    .await
    .assert_status_success();
    for id in &ids {
        h.state()
            .voice_channels
            .write()
            .await
            .entry(id.clone())
            .or_default()
            .insert(alice.public_key_hex(), None);
    }

    let all = create(&h, &owner, json!({ "name": "all", "mode": "voice" })).await;
    let text = h
        .get(&format!("/widget/{}.json", all["id"].as_str().unwrap()))
        .await
        .text();
    assert!(text.contains("Lounge") && text.contains("Games"), "{text}");
    assert!(!text.contains("Mod office"), "a staff room leaked: {text}");

    // A chosen set narrows it, and cannot widen it to a staff room.
    let some = create(
        &h,
        &owner,
        json!({ "name": "some", "mode": "voice", "voice_rooms": [ids[0], ids[1]] }),
    )
    .await;
    assert_eq!(some["voice_rooms"].as_array().unwrap().len(), 2);
    let text = h
        .get(&format!("/widget/{}.json", some["id"].as_str().unwrap()))
        .await
        .text();
    assert!(text.contains("Lounge"), "{text}");
    assert!(
        !text.contains("Games") && !text.contains("Mod office"),
        "{text}"
    );
}

#[tokio::test]
async fn preview_renders_the_page_the_saved_widget_would_serve() {
    let (h, owner) = common::setup_with_owner().await;
    online(&h, "Alice").await;
    let config = json!({
        "name": "Draft", "mode": "names", "theme": "auto", "density": "compact",
        "invite_code": "abc", "accent": "#445566", "avatars": true
    });
    let w = create(&h, &owner, config.clone()).await;
    let public = h
        .get(&format!("/widget/{}", w["id"].as_str().unwrap()))
        .await
        .text();
    let preview = h
        .post("/admin/widgets/preview")
        .authorization_bearer(&owner)
        .json(&config)
        .await;
    preview.assert_status_ok();
    assert_eq!(
        preview.header("cache-control").to_str().unwrap(),
        "no-store"
    );
    assert!(preview
        .header("content-security-policy")
        .to_str()
        .unwrap()
        .contains("frame-ancestors *"));
    assert_eq!(preview.text(), public);

    let nameless = h
        .post("/admin/widgets/preview")
        .authorization_bearer(&owner)
        .json(&json!({ "mode": "counts" }))
        .await;
    nameless.assert_status_ok();
    assert!(nameless.text().contains("online"));
    h.post("/admin/widgets/preview")
        .authorization_bearer(&owner)
        .json(&json!({ "mode": "off" }))
        .await
        .assert_status_bad_request();
}

#[tokio::test]
async fn a_deleted_or_unknown_widget_answers_not_found_on_both_routes() {
    let (h, owner) = common::setup_with_owner().await;
    let w = create(&h, &owner, json!({ "name": "W", "mode": "counts" })).await;
    let id = w["id"].as_str().unwrap();
    h.get(&format!("/widget/{id}")).await.assert_status_ok();
    h.get(&format!("/widget/{id}.json"))
        .await
        .assert_status_ok();

    h.delete(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&owner)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    for path in [format!("/widget/{id}"), format!("/widget/{id}.json")] {
        let resp = h.get(&path).await;
        resp.assert_status_not_found();
        assert_eq!(resp.text(), "Not found");
    }
    h.get("/widget/neverexisted")
        .await
        .assert_status_not_found();
    h.get("/widget").await.assert_status_not_found();
    h.get("/public/widget.json").await.assert_status_not_found();
    h.get("/admin/settings/widget")
        .authorization_bearer(&owner)
        .await
        .assert_status_not_found();
}

#[tokio::test]
async fn an_update_reaches_the_public_page_at_once() {
    let (h, owner) = common::setup_with_owner().await;
    let w = create(&h, &owner, json!({ "name": "W", "mode": "counts" })).await;
    let id = w["id"].as_str().unwrap();
    assert!(h
        .get(&format!("/widget/{id}"))
        .await
        .text()
        .contains(" online</p>"));
    h.put(&format!("/admin/widgets/{id}"))
        .authorization_bearer(&owner)
        .json(&json!({ "name": "W", "mode": "counts", "online_label": "here" }))
        .await
        .assert_status_ok();
    assert!(h
        .get(&format!("/widget/{id}"))
        .await
        .text()
        .contains(" here</p>"));
}

#[tokio::test]
async fn the_parts_follow_the_order_and_the_button_can_join_the_header() {
    let (h, owner) = common::setup_with_owner().await;
    set_public_url(&h).await;
    online(&h, "Alice").await;
    let page = |order: Value, place: &str| {
        let body = json!({
            "mode": "names", "invite_code": "x", "order": order, "button_place": place
        });
        let h = &h;
        let owner = owner.clone();
        async move {
            let resp = h
                .post("/admin/widgets/preview")
                .authorization_bearer(&owner)
                .json(&body)
                .await;
            resp.assert_status_ok();
            resp.text()
        }
    };
    let html = page(json!(["button", "who", "header"]), "below_full").await;
    let (j, a, n) = (
        html.find("class=j").unwrap(),
        html.find("Alice").unwrap(),
        html.find("<header>").unwrap(),
    );
    assert!(j < a && a < n, "{html}");
    assert!(html.contains("align-self:stretch"), "{html}");

    let html = page(json!(["header", "who", "button"]), "header").await;
    let header = &html[html.find("<header>").unwrap()..html.find("</header>").unwrap()];
    assert!(header.contains("class=j"), "{html}");
    assert_eq!(html.matches("class=j").count(), 1, "{html}");
}
