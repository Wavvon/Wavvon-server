//! An allied channel is an ordinary channel (alliance-channels.md): members of
//! other hubs use it through the ordinary routes of their own hub, live, as
//! themselves. Three hubs, since what one ally writes has to reach the others.

use std::sync::Arc;
use std::time::Duration;

use futures_util::StreamExt;
use reqwest::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;

use crate::common::{self, eventually};

struct Hub {
    url: String,
    state: Arc<AppState>,
    owner: String,
    owner_key: String,
    _guard: common::TestDbGuard,
}

async fn hub(name: &str) -> Hub {
    // Everyone here shares one address.
    std::env::set_var("WAVVON_AUTH_RATE_BURST", "200");
    let (db, guard) = common::create_test_db().await;
    let state = Arc::new(AppState {
        hub_name: name.to_string(),
        allow_private_webhooks: true,
        ..common::base_state(db)
    });
    let app = wavvon_hub::server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });
    wavvon_hub::allied::guest::spawn(state.clone());
    wavvon_hub::allied::members::spawn_watch(state.clone());
    let (owner, owner_key) = join(&url, &format!("{name}-owner")).await;
    Hub {
        url,
        state,
        owner,
        owner_key,
        _guard: guard,
    }
}

async fn session(url: &str, id: &Identity) -> String {
    let c = reqwest::Client::new();
    let key = id.public_key_hex();
    let ch: Value = c
        .post(format!("{url}/auth/challenge"))
        .json(&json!({ "public_key": key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bytes = hex::decode(ch["challenge"].as_str().unwrap()).unwrap();
    let sig = id.sign(&wavvon_identity::auth_challenge_signing_bytes(&bytes).unwrap());
    let v: Value = c
        .post(format!("{url}/auth/verify"))
        .json(&json!({
            "public_key": key,
            "challenge": ch["challenge"],
            "signature": hex::encode(sig.to_bytes()),
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["token"].as_str().expect("a session").to_string()
}

async fn join_as(url: &str, id: &Identity, name: &str) -> String {
    let token = session(url, id).await;
    let (s, _) = call(url, &token, "PATCH", "/me", json!({ "display_name": name })).await;
    assert!(s.is_success(), "naming {name}: {s}");
    token
}

async fn join(url: &str, name: &str) -> (String, String) {
    let id = Identity::generate();
    (join_as(url, &id, name).await, id.public_key_hex())
}

async fn call(
    url: &str,
    token: &str,
    method: &str,
    path: &str,
    body: Value,
) -> (StatusCode, Value) {
    let mut rb = reqwest::Client::new()
        .request(method.parse().unwrap(), format!("{url}{path}"))
        .bearer_auth(token);
    if !body.is_null() {
        rb = rb.json(&body);
    }
    let resp = rb.send().await.unwrap();
    let status = resp.status();
    let text = resp.text().await.unwrap();
    let v = serde_json::from_str(&text).unwrap_or(Value::String(text));
    (status, v)
}

async fn get(url: &str, token: &str, path: &str) -> (StatusCode, Value) {
    call(url, token, "GET", path, Value::Null).await
}

/// `owner` founds an alliance, shares a new channel of `kind` in it and the
/// others join. Returns the alliance and the channel, once every link is up.
async fn ally(owner: &Hub, others: &[&Hub], kind: &str) -> (String, String) {
    let (_, a) = call(
        &owner.url,
        &owner.owner,
        "POST",
        "/alliances",
        json!({ "name": "Pact" }),
    )
    .await;
    let alliance = a["id"].as_str().unwrap().to_string();
    let channel = share(owner, &alliance, kind).await;
    for h in others {
        let (_, invite) = call(
            &owner.url,
            &owner.owner,
            "POST",
            &format!("/alliances/{alliance}/invite"),
            Value::Null,
        )
        .await;
        let (s, b) = call(
            &h.url,
            &h.owner,
            "POST",
            "/alliances/join",
            json!({
                "inviter_hub_url": owner.url,
                "alliance_id": alliance,
                "invite_token": invite["token"],
                "own_hub_url": h.url,
            }),
        )
        .await;
        assert_eq!(s, 200, "join: {b}");
    }
    for h in others {
        reachable(h, &channel).await;
    }
    (alliance, channel)
}

async fn share(owner: &Hub, alliance: &str, kind: &str) -> String {
    let (s, c) = call(
        &owner.url,
        &owner.owner,
        "POST",
        "/channels",
        json!({ "name": format!("shared-{kind}"), "channel_type": kind }),
    )
    .await;
    assert!(s.is_success(), "channel: {c}");
    let channel = c["id"].as_str().unwrap().to_string();
    let (s, b) = call(
        &owner.url,
        &owner.owner,
        "POST",
        &format!("/alliances/{alliance}/channels"),
        json!({ "channel_id": channel }),
    )
    .await;
    assert_eq!(s, 200, "share: {b}");
    channel
}

async fn reachable(h: &Hub, channel: &str) {
    eventually("the shared channel to reach the ally", || async {
        h.state.allied.knows(channel).await
    })
    .await;
}

async fn grant(owner: &Hub, channel: &str, role: &str, allow: &[&str]) {
    let (s, b) = call(
        &owner.url,
        &owner.owner,
        "PUT",
        &format!("/channels/{channel}/permissions/{role}"),
        json!({ "allow": allow, "deny": [] }),
    )
    .await;
    assert!(s.is_success(), "grant: {b}");
}

type Socket =
    tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>;

async fn socket(url: &str, token: &str) -> Socket {
    let ws = format!("{}/ws?token={token}", url.replace("http://", "ws://"));
    let (mut s, _) = tokio_tungstenite::connect_async(ws).await.unwrap();
    wait_for(&mut s, "hello", |_| true).await;
    s
}

/// The next event of `kind` that fits, within what a person calls "at once".
async fn wait_for(s: &mut Socket, kind: &str, fits: impl Fn(&Value) -> bool) -> Value {
    let mut seen = Vec::new();
    tokio::time::timeout(Duration::from_secs(4), async {
        loop {
            let m = s.next().await.expect("socket open").unwrap();
            let Ok(text) = m.into_text() else { continue };
            let Ok(v) = serde_json::from_str::<Value>(&text) else {
                continue;
            };
            if v["type"] == kind && fits(&v) {
                return v;
            }
            seen.push(v);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {kind} event among {seen:?}"))
}

async fn silent(s: &mut Socket, kind: &str) {
    let heard = tokio::time::timeout(Duration::from_millis(600), async {
        loop {
            let m = s.next().await.expect("socket open").unwrap();
            let Ok(text) = m.into_text() else { continue };
            if serde_json::from_str::<Value>(&text).is_ok_and(|v| v["type"] == kind) {
                return;
            }
        }
    })
    .await;
    assert!(heard.is_err(), "a {kind} event reached someone it must not");
}

#[tokio::test]
async fn a_message_is_the_persons_and_reaches_every_hub_live() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (_, ch) = ally(&a, &[&b, &c], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let (carl, _) = join(&c.url, "Carl").await;
    let (mut on_a, mut on_b, mut on_c) = (
        socket(&a.url, &a.owner).await,
        socket(&b.url, &bea).await,
        socket(&c.url, &carl).await,
    );

    let id = uuid::Uuid::new_v4().to_string();
    let messages = format!("/channels/{ch}/messages");
    let body = json!({ "id": id, "content": "ciao a tutti" });
    let (s, sent) = call(&b.url, &bea, "POST", &messages, body.clone()).await;
    assert_eq!(s, 201, "{sent}");
    assert_eq!(
        sent["sender"], bea_key,
        "written by the person, not their hub"
    );
    assert_eq!(sent["content"], "ciao a tutti", "no label in the text");
    for ws in [&mut on_a, &mut on_b, &mut on_c] {
        let e = wait_for(ws, "message", |e| e["message"]["id"] == id).await;
        assert_eq!(e["message"]["sender"], bea_key);
        assert_eq!(e["message"]["sender_name"], "Bea");
    }
    // The same request again is the same message.
    let (s, _) = call(&b.url, &bea, "POST", &messages, body).await;
    assert_eq!(s, 201);
    silent(&mut on_c, "message").await;

    // Edit, react, reply, pin and delete, each seen at once elsewhere.
    let one = format!("{messages}/{id}");
    let (s, e) = call(&b.url, &bea, "PATCH", &one, json!({ "content": "ciao!" })).await;
    assert_eq!(s, 200, "{e}");
    wait_for(&mut on_c, "message_edited", |e| {
        e["message"]["content"] == "ciao!"
    })
    .await;

    let (s, r) = call(
        &c.url,
        &carl,
        "POST",
        &format!("{one}/reactions"),
        json!({ "emoji": "👍" }),
    )
    .await;
    assert!(s.is_success(), "{r}");
    wait_for(&mut on_b, "reactions_updated", |e| e["message_id"] == id).await;
    let (_, mine) = get(&c.url, &carl, &messages).await;
    assert_eq!(mine[0]["reactions"][0]["me"], true);
    let (_, others) = get(&b.url, &bea, &messages).await;
    assert_eq!(others[0]["reactions"][0]["me"], false);

    let reply = json!({ "content": "eccomi", "reply_to": id });
    let (s, r) = call(&c.url, &carl, "POST", &messages, reply).await;
    assert_eq!(s, 201, "{r}");
    let e = wait_for(&mut on_b, "message", |e| {
        e["message"]["content"] == "eccomi"
    })
    .await;
    assert_eq!(e["message"]["reply_to"]["sender"], bea_key);

    let (s, _) = call(&c.url, &carl, "PATCH", &one, json!({ "content": "x" })).await;
    assert_eq!(s, 403, "someone else's message");
    let (s, _) = call(&c.url, &carl, "DELETE", &one, Value::Null).await;
    assert_eq!(s, 403, "someone else's message");
    let (s, _) = call(&b.url, &bea, "DELETE", &one, Value::Null).await;
    assert_eq!(s, 204);
    wait_for(&mut on_c, "message_deleted", |e| e["message_id"] == id).await;
    wait_for(&mut on_a, "message_deleted", |e| e["message_id"] == id).await;
}

#[tokio::test]
async fn typing_reaches_the_others_and_not_the_one_who_types() {
    use futures_util::SinkExt;
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, ch) = ally(&a, &[&b], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let (ben, _) = join(&b.url, "Ben").await;
    let mut on_a = socket(&a.url, &a.owner).await;
    let mut on_bea = socket(&b.url, &bea).await;
    let mut on_ben = socket(&b.url, &ben).await;
    // Typing carries the name the owner knows them by, once they are listed.
    listed(&a, &ch, "Bea").await;
    let frame = json!({ "type": "typing", "channel_id": ch, "typing": true }).to_string();
    on_bea
        .send(tokio_tungstenite::tungstenite::Message::Text(frame.into()))
        .await
        .unwrap();
    for ws in [&mut on_a, &mut on_ben] {
        let e = wait_for(ws, "typing", |_| true).await;
        assert_eq!(e["public_key"], bea_key);
        assert_eq!(e["display_name"], "Bea");
    }
    silent(&mut on_bea, "typing").await;
}

async fn names(h: &Hub, token: &str, ch: &str) -> Vec<(String, String, bool)> {
    let (s, v) = get(&h.url, token, &format!("/channels/{ch}/members")).await;
    assert_eq!(s, 200, "{v}");
    v.as_array()
        .unwrap()
        .iter()
        .map(|m| {
            (
                m["display_name"].as_str().unwrap_or("").to_string(),
                m["hub_name"].as_str().unwrap().to_string(),
                m["online"].as_bool().unwrap(),
            )
        })
        .collect()
}

async fn listed(h: &Hub, ch: &str, name: &str) {
    eventually("the person to be listed", || async {
        names(h, &h.owner, ch).await.iter().any(|m| m.0 == name)
    })
    .await;
}

#[tokio::test]
async fn the_member_list_is_everyone_who_may_read_on_every_hub() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, ch) = ally(&a, &[&b, &c], "text").await;
    let (bea, _) = join(&b.url, "Bea").await;
    let (_, _) = join(&c.url, "Carl").await;
    listed(&a, &ch, "Bea").await;
    listed(&a, &ch, "Carl").await;
    // Nobody opened the channel, and every hub gives the same list.
    let on_a = names(&a, &a.owner, &ch).await;
    let expected = [
        ("alfa-owner", "alfa"),
        ("Bea", "bravo"),
        ("bravo-owner", "bravo"),
        ("Carl", "charlie"),
        ("charlie-owner", "charlie"),
    ];
    for (name, from) in expected {
        assert!(
            on_a.contains(&(name.into(), from.into(), false)),
            "{name} in {on_a:?}"
        );
    }
    assert_eq!(on_a.len(), expected.len());
    assert_eq!(names(&b, &bea, &ch).await, on_a);

    // Online follows the socket; invisible reads offline.
    let mut watch = socket(&c.url, &c.owner).await;
    let bea_ws = socket(&b.url, &bea).await;
    wait_for(&mut watch, "channel_members_changed", |e| {
        e["channel_id"] == ch
    })
    .await;
    let is_online = |want: bool| {
        let (c, ch) = (&c, &ch);
        move || async move {
            names(c, &c.owner, ch)
                .await
                .iter()
                .any(|m| m.0 == "Bea" && m.2 == want)
        }
    };
    eventually("Bea to be online", is_online(true)).await;
    sqlx::query("UPDATE users SET presence_status = 'invisible' WHERE display_name = 'Bea'")
        .execute(&b.state.db)
        .await
        .unwrap();
    b.state.allied.touch();
    eventually("an invisible Bea to read offline", is_online(false)).await;
    drop(bea_ws);

    // Closing the channel to the alliance empties it of visitors, at once.
    let base = format!("alleati-{alliance}");
    grant(&a, &ch, &base, &[]).await;
    let (s, _) = get(&b.url, &bea, &format!("/channels/{ch}/messages")).await;
    assert_eq!(s, 403);
    let left = names(&a, &a.owner, &ch).await;
    assert_eq!(left.len(), 1, "{left:?}");
}

#[tokio::test]
async fn a_visitors_crest_shows_on_every_hub_with_its_image() {
    use base64::Engine;
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (_, ch) = ally(&a, &[&b, &c], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    sqlx::query("INSERT INTO hub_settings (key, value) VALUES ('hub_url', $1)")
        .bind(&b.url)
        .execute(&b.state.db)
        .await
        .unwrap();
    let mut png = std::io::Cursor::new(Vec::new());
    image::RgbaImage::from_pixel(144, 72, image::Rgba([200, 60, 20, 255]))
        .write_to(&mut png, image::ImageFormat::Png)
        .unwrap();
    let png = base64::engine::general_purpose::STANDARD.encode(png.into_inner());
    let level = json!({ "level": 0, "kind": "image", "alt": "Bravo",
        "image": format!("data:image/png;base64,{png}") });
    let (s, _) = call(
        &b.url,
        &b.owner,
        "PUT",
        "/admin/crest",
        json!({ "enabled": true, "levels": [level] }),
    )
    .await;
    assert_eq!(s, 200);
    let (s, body) = call(
        &b.url,
        &bea,
        "PATCH",
        "/me",
        json!({ "crest_hub_url": b.url }),
    )
    .await;
    assert_eq!(s, 200, "{body}");

    // The hub that owns the channel and the other ally both show it, and each
    // serves the image itself.
    for h in [&a, &c] {
        let crest = || async {
            let (_, list) = get(&h.url, &h.owner, &format!("/channels/{ch}/members")).await;
            let bea = list
                .as_array()?
                .iter()
                .find(|m| m["public_key"] == bea_key)?;
            bea.get("crest").cloned()
        };
        eventually("Bea's crest to show", || async { crest().await.is_some() }).await;
        let path = crest().await.unwrap()["image_url"]
            .as_str()
            .unwrap()
            .to_string();
        let img = reqwest::get(format!("{}{path}", h.url)).await.unwrap();
        assert_eq!(img.status(), 200, "{path}");
        assert_eq!(img.headers()["content-type"], "image/webp");
        let (_, card) = get(
            &h.url,
            &h.owner,
            &format!("/users/{bea_key}/profile?channel_id={ch}"),
        )
        .await;
        assert_eq!(card["crest"]["alt"], "Bravo", "{card}");
    }
    // A hub nobody is allied with is not asked for an image.
    let stray = format!(
        "{}/crests/image/{}?from={}",
        a.url,
        "0".repeat(64),
        "1".repeat(64)
    );
    assert_eq!(reqwest::get(stray).await.unwrap().status(), 404);

    // The owner hub's own rule still decides what shows on it.
    let (s, _) = call(
        &a.url,
        &a.owner,
        "PUT",
        "/admin/crest/policy",
        json!({ "policy": "none", "blocklist": [] }),
    )
    .await;
    assert_eq!(s, 200);
    let (_, list) = get(&a.url, &a.owner, &format!("/channels/{ch}/members")).await;
    assert!(
        list.as_array()
            .unwrap()
            .iter()
            .all(|m| m.get("crest").is_none()),
        "{list}"
    );
}

#[tokio::test]
async fn an_alliance_role_opens_a_channel_only_to_its_holders() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let (ben, _) = join(&b.url, "Ben").await;
    let (s, role) = call(
        &a.url,
        &a.owner,
        "POST",
        &format!("/alliances/{alliance}/roles"),
        json!({ "name": "Officers", "colour": "#3355ff" }),
    )
    .await;
    assert_eq!(s, 201, "{role}");
    let role = role["id"].as_str().unwrap();
    grant(&a, &ch, &format!("alleati-{alliance}"), &[]).await;
    grant(&a, &ch, role, &["messages.read", "messages.send"]).await;
    let holder = format!("/alliances/{alliance}/roles/{role}/holders/{bea_key}");
    eventually("the role to reach the other hub", || async {
        call(&b.url, &b.owner, "PUT", &holder, Value::Null)
            .await
            .0
            .is_success()
    })
    .await;

    let messages = format!("/channels/{ch}/messages");
    eventually("the holder to read", || async {
        get(&b.url, &bea, &messages).await.0 == 200
    })
    .await;
    assert_eq!(get(&b.url, &ben, &messages).await.0, 403);
    eventually("the list to show it closed", || async {
        let path = format!("/alliances/{alliance}/channels");
        get(&b.url, &ben, &path).await.1[0]["accessible"] == false
    })
    .await;

    // A live socket follows: Bea hears, Ben does not.
    let mut on_bea = socket(&b.url, &bea).await;
    let mut on_ben = socket(&b.url, &ben).await;
    let (s, _) = call(
        &a.url,
        &a.owner,
        "POST",
        &messages,
        json!({ "content": "officers" }),
    )
    .await;
    assert_eq!(s, 201);
    wait_for(&mut on_bea, "message", |_| true).await;
    silent(&mut on_ben, "message").await;
    let (_, m) = get(&b.url, &bea, &format!("/channels/{ch}/members")).await;
    let bea_row = m
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["public_key"] == bea_key)
        .unwrap()
        .clone();
    assert_eq!(bea_row["group_role"], "Officers");
    assert_eq!(bea_row["hub_url"], b.url, "where to write to her");

    // Taken away, it stops at once, on the socket that is already open, and
    // the client is told to look at its channels again.
    let (s, _) = call(&b.url, &b.owner, "DELETE", &holder, Value::Null).await;
    assert!(s.is_success());
    wait_for(&mut on_bea, "channels_updated", |_| true).await;
    let path = format!("/alliances/{alliance}/channels");
    assert_eq!(get(&b.url, &bea, &path).await.1[0]["accessible"], false);
    eventually("the socket to be cut off", || async {
        get(&b.url, &bea, &messages).await.0 == 403
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    call(
        &a.url,
        &a.owner,
        "POST",
        &messages,
        json!({ "content": "again" }),
    )
    .await;
    silent(&mut on_bea, "message").await;
}

#[tokio::test]
async fn several_forums_work_like_a_forum_at_home() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, builds) = ally(&a, &[&b, &c], "forum").await;
    // Another forum in the same alliance, on another hub.
    let raids = share(&b, &alliance, "forum").await;
    tokio::join!(reachable(&a, &raids), reachable(&c, &raids));
    let (carl, carl_key) = join(&c.url, "Carl").await;
    let (bea, _) = join(&b.url, "Bea").await;
    let mut on_b = socket(&b.url, &bea).await;

    for forum in [&builds, &raids] {
        let posts = format!("/channels/{forum}/posts");
        let post = json!({ "title": "Tank build", "body": "scudo" });
        let mut made = (StatusCode::FORBIDDEN, Value::Null);
        for _ in 0..50 {
            made = call(&c.url, &carl, "POST", &posts, post.clone()).await;
            if made.0 != 403 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (s, p) = made;
        assert_eq!(s, 201, "{p}");
        assert_eq!(p["author_pubkey"], carl_key);
        let id = p["id"].as_str().unwrap();
        wait_for(&mut on_b, "forum_event", |e| e["channel_id"] == **forum).await;

        let one = format!("{posts}/{id}");
        let (s, r) = call(
            &b.url,
            &bea,
            "POST",
            &format!("{one}/replies"),
            json!({ "body": "bella" }),
        )
        .await;
        assert_eq!(s, 201, "{r}");
        let (s, _) = call(
            &c.url,
            &carl,
            "PATCH",
            &one,
            json!({ "title": "Tank build 2" }),
        )
        .await;
        assert_eq!(s, 200);
        let (s, _) = call(&c.url, &c.owner, "PATCH", &one, json!({ "title": "x" })).await;
        assert_eq!(s, 403, "someone else's post");
        let (_, seen) = get(&a.url, &a.owner, &one).await;
        assert_eq!(seen["title"], "Tank build 2");
        assert_eq!(seen["reply_count"], 1);
        let (s, found) = get(&c.url, &carl, &format!("{posts}/search?q=tank")).await;
        assert_eq!(s, 200, "{found}");
        let (s, _) = call(&c.url, &carl, "POST", &format!("{one}/pin"), Value::Null).await;
        assert!(s.is_client_error(), "pinning is not granted: {s}");
        let (s, _) = call(&c.url, &carl, "DELETE", &one, Value::Null).await;
        assert_eq!(s, 204);
    }
}

#[tokio::test]
async fn polls_and_events_are_made_and_answered_from_an_ally() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, ch) = ally(&a, &[&b], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let mut on_a = socket(&a.url, &a.owner).await;

    let poll = json!({ "question": "Quando?", "options": [{ "id": "1", "text": "oggi" }, { "id": "2", "text": "domani" }] });
    let (s, p) = call(&b.url, &bea, "POST", &format!("/channels/{ch}/polls"), poll).await;
    assert_eq!(s, 201, "{p}");
    let poll = p["id"].as_str().unwrap();
    let card = wait_for(&mut on_a, "message", |e| e["message"]["poll_id"] == poll).await;
    assert_eq!(card["message"]["sender"], bea_key);
    let vote = json!({ "option_ids": ["2"] });
    let (s, v) = call(
        &b.url,
        &bea,
        "POST",
        &format!("/polls/{poll}/vote?channel_id={ch}"),
        vote,
    )
    .await;
    assert_eq!(s, 204, "{v}");
    let e = wait_for(&mut on_a, "poll_vote_updated", |_| true).await;
    assert_eq!(e["totals"]["2"], 1);
    let (s, one) = get(&b.url, &bea, &format!("/polls/{poll}?channel_id={ch}")).await;
    assert_eq!((s, &one["your_vote"][0]), (StatusCode::OK, &json!("2")));

    let event = json!({ "channel_id": ch, "title": "Raid", "starts_at": 4_000_000_000i64 });
    let (s, e) = call(&b.url, &bea, "POST", "/events", event).await;
    assert_eq!(s, 201, "{e}");
    let event = e["id"].as_str().unwrap();
    let (s, r) = call(
        &b.url,
        &bea,
        "POST",
        &format!("/events/{event}/rsvp?channel_id={ch}"),
        json!({ "status": "going" }),
    )
    .await;
    assert!(s.is_success(), "{r}");
    let (s, list) = get(&b.url, &bea, &format!("/events?channel_id={ch}")).await;
    assert_eq!(s, 200);
    assert_eq!(list[0]["my_rsvp"], "going", "{list}");
    let (s, _) = call(
        &b.url,
        &b.owner,
        "DELETE",
        &format!("/events/{event}?channel_id={ch}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 403, "someone else's event");
    let (s, _) = call(
        &b.url,
        &bea,
        "DELETE",
        &format!("/events/{event}?channel_id={ch}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 204);
}

#[tokio::test]
async fn unread_and_mentions_reach_a_visitor_through_their_own_hub() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, ch) = ally(&a, &[&b], "text").await;
    let (bea, _) = join(&b.url, "Bea").await;
    listed(&a, &ch, "Bea").await;
    let messages = format!("/channels/{ch}/messages");
    for text in ["uno", "due per @Bea"] {
        let (s, _) = call(
            &a.url,
            &a.owner,
            "POST",
            &messages,
            json!({ "content": text }),
        )
        .await;
        assert_eq!(s, 201);
    }
    let count = |v: &Value| {
        v.as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel_id"] == *ch)
            .map(|c| {
                (
                    c["unread_count"].as_i64().unwrap(),
                    c["mention_count"].as_i64().unwrap(),
                )
            })
    };
    let (s, unread) = get(&b.url, &bea, "/channels/unread").await;
    assert_eq!(s, 200);
    assert_eq!(count(&unread).map(|c| c.0), Some(2), "{unread}");
    eventually("the red number, counted by her own hub", || async {
        count(&get(&b.url, &bea, "/channels/unread").await.1) == Some((2, 1))
    })
    .await;
    eventually("the mention in the inbox of her own hub", || async {
        let (_, n) = get(&b.url, &bea, "/notifications").await;
        n[0]["excerpt"] == "due per @Bea" && n[0]["read"] == false
    })
    .await;
    let (s, _) = call(
        &b.url,
        &bea,
        "POST",
        &format!("/channels/{ch}/read"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 200);
    let (_, unread) = get(&b.url, &bea, "/channels/unread").await;
    assert_eq!(count(&unread), Some((0, 0)));
    let (_, n) = get(&b.url, &bea, "/notifications").await;
    assert_eq!(n[0]["read"], true);

    // Unread again from the message that mentions her.
    let from = json!({ "message_id": n[0]["message_id"] });
    let read = format!("/channels/{ch}/read");
    assert_eq!(call(&b.url, &bea, "POST", &read, from).await.0, 200);
    let (_, unread) = get(&b.url, &bea, "/channels/unread").await;
    assert_eq!(count(&unread), Some((1, 1)));
}

#[tokio::test]
async fn a_forum_s_posts_and_replies_are_unread_until_its_channel_is_read() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, forum) = ally(&a, &[&b], "forum").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    listed(&a, &forum, "Bea").await;
    let mut on_b = socket(&b.url, &bea).await;
    let unread = |url: String, token: String, forum: String| async move {
        let (_, v) = get(&url, &token, "/channels/unread").await;
        let row = v
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel_id"] == *forum);
        row.map(|c| c["unread_count"].as_i64().unwrap())
    };
    let of_bea = || unread(b.url.clone(), bea.clone(), forum.clone());
    let posts = format!("/channels/{forum}/posts");
    let post = json!({ "title": "Raid", "body": "Sunday" });
    let (s, p) = call(&a.url, &a.owner, "POST", &posts, post).await;
    assert_eq!(s, 201, "{p}");
    let replies = format!("{posts}/{}/replies", p["id"].as_str().unwrap());
    let reply = json!({ "body": "at nine" });
    assert_eq!(call(&a.url, &a.owner, "POST", &replies, reply).await.0, 201);
    assert_eq!(of_bea().await, Some(2));

    // What someone writes is not news to them, and the event says who wrote it.
    let mine = json!({ "body": "I am in" });
    assert_eq!(call(&b.url, &bea, "POST", &replies, mine).await.0, 201);
    wait_for(&mut on_b, "forum_event", |e| {
        e["event"]["type"] == "reply_created" && e["event"]["author_pubkey"] == bea_key
    })
    .await;
    assert_eq!(of_bea().await, Some(2));

    let read = format!("/channels/{forum}/read");
    assert_eq!(call(&b.url, &bea, "POST", &read, Value::Null).await.0, 200);
    assert_eq!(of_bea().await, Some(0));
}

#[tokio::test]
async fn a_member_of_both_hubs_is_not_spoken_for() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, ch) = ally(&a, &[&b], "text").await;
    let dana = Identity::generate();
    let at_home = join_as(&a.url, &dana, "Dana").await;
    let abroad = join_as(&b.url, &dana, "Dana di Bravo").await;
    let messages = format!("/channels/{ch}/messages");
    let (s, e) = call(
        &b.url,
        &abroad,
        "POST",
        &messages,
        json!({ "content": "x" }),
    )
    .await;
    assert_eq!(
        (s, e),
        (StatusCode::FORBIDDEN, json!("member_of_owning_hub"))
    );
    // And their client is told before they try.
    let mine = format!("/channels/{ch}/my-permissions");
    let (_, there) = call(&b.url, &abroad, "GET", &mine, Value::Null).await;
    assert_eq!(there["member_of_owner"], true);
    let may = there["permissions"].as_array().unwrap();
    assert!(may.contains(&json!("messages.read")));
    assert!(!may.contains(&json!("messages.send")));
    let (_, here) = call(&a.url, &at_home, "GET", &mine, Value::Null).await;
    assert!(here["member_of_owner"].is_null());
    let (s, m) = call(
        &a.url,
        &at_home,
        "POST",
        &messages,
        json!({ "content": "da casa" }),
    )
    .await;
    assert_eq!(s, 201, "{m}");
    // One person, once, under the name this hub knows.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let list = names(&a, &a.owner, &ch).await;
    let danas: Vec<_> = list.iter().filter(|m| m.0.starts_with("Dana")).collect();
    assert_eq!(danas, [&("Dana".to_string(), "alfa".to_string(), false)]);
}

#[tokio::test]
async fn what_a_member_of_both_hubs_reads_on_one_is_read_on_the_other() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (_, ch) = ally(&a, &[&b], "text").await;
    let dana = Identity::generate();
    let at_home = join_as(&a.url, &dana, "Dana").await;
    let abroad = join_as(&b.url, &dana, "Dana").await;
    eventually("bravo to present her", || async {
        wavvon_hub::allied::members::presented_by(&a.state, &dana.public_key_hex())
            .await
            .is_some()
    })
    .await;
    let mentions = || async {
        let (_, v) = get(&b.url, &abroad, "/channels/unread").await;
        let row = v
            .as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel_id"] == *ch);
        row.map(|c| c["mention_count"].as_i64().unwrap())
    };
    let read = format!("/channels/{ch}/read");
    for reader in [(&a.url, &at_home), (&b.url, &abroad)] {
        let text = json!({ "content": "ciao @Dana" });
        let (s, _) = call(
            &a.url,
            &a.owner,
            "POST",
            &format!("/channels/{ch}/messages"),
            text,
        )
        .await;
        assert_eq!(s, 201);
        eventually("the mention on her other hub", || async {
            mentions().await == Some(1)
        })
        .await;
        let (s, e) = call(reader.0, reader.1, "POST", &read, Value::Null).await;
        assert_eq!(s, 200, "{e}");
        let (_, inbox) = get(&b.url, &abroad, "/notifications?unread=true").await;
        assert_eq!(inbox, json!([]));
        assert_eq!(mentions().await, Some(0));
    }
}

#[tokio::test]
async fn an_owner_that_restarts_still_knows_the_people_of_a_hub_that_is_down() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let picture = json!({ "avatar": "data:image/png;base64,iVBORw0KGgo=" });
    assert!(call(&b.url, &bea, "PATCH", "/me", picture)
        .await
        .0
        .is_success());
    let _online = socket(&b.url, &bea).await;
    listed(&a, &ch, "Bea").await;

    // Bravo goes down, then alfa comes back up without it.
    sqlx::query(
        "UPDATE alliance_members SET hub_url = 'http://127.0.0.1:9' WHERE hub_public_key = $1",
    )
    .bind(b.state.hub_identity.public_key_hex())
    .execute(&a.state.db)
    .await
    .unwrap();
    let state = Arc::new(AppState {
        hub_name: "alfa".to_string(),
        ..common::base_state(a.state.db.clone())
    });
    wavvon_hub::allied::members::load(&state).await.unwrap();
    let app = wavvon_hub::server::create_router(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let service = app.into_make_service_with_connect_info::<std::net::SocketAddr>();
    tokio::spawn(async move { axum::serve(listener, service).await.unwrap() });

    let (_, list) = get(&url, &a.owner, &format!("/channels/{ch}/members")).await;
    let row = list
        .as_array()
        .unwrap()
        .iter()
        .find(|m| m["public_key"] == *bea_key)
        .unwrap_or_else(|| panic!("{list}"));
    assert_eq!(
        (&row["display_name"], &row["online"]),
        (&json!("Bea"), &json!(false))
    );
    let (s, card) = get(
        &url,
        &a.owner,
        &format!("/users/{bea_key}/profile?channel_id={ch}"),
    )
    .await;
    assert_eq!(s, 200, "{card}");
    assert_eq!(card["display_name"], "Bea");
    assert_eq!(card["former_member"], false);
    assert_eq!(card["unreachable_hub"], "bravo");
    assert!(card["avatar"].is_string());

    // Once bravo is out of the alliance there is nobody to keep.
    sqlx::query("DELETE FROM alliance_members WHERE alliance_id = $1 AND hub_name = 'bravo'")
        .bind(&alliance)
        .execute(&a.state.db)
        .await
        .unwrap();
    let state = Arc::new(common::base_state(a.state.db.clone()));
    wavvon_hub::allied::members::load(&state).await.unwrap();
    assert_eq!(
        wavvon_hub::allied::members::presented_by(&state, &bea_key).await,
        None
    );
}

#[tokio::test]
async fn a_channel_taken_back_says_its_list_changed() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let _ = join(&b.url, "Bea").await;
    listed(&a, &ch, "Bea").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut on_a = socket(&a.url, &a.owner).await;
    let path = format!("/alliances/{alliance}/channels/{ch}");
    let (s, _) = call(&a.url, &a.owner, "DELETE", &path, Value::Null).await;
    assert_eq!(s, 204);
    wait_for(&mut on_a, "channel_members_changed", |e| {
        e["channel_id"] == *ch
    })
    .await;
    let list = names(&a, &a.owner, &ch).await;
    assert!(list.iter().all(|m| m.0 != "Bea"), "{list:?}");

    // Shared again while it is open: the list is told too.
    let path = format!("/alliances/{alliance}/channels");
    let body = json!({ "channel_id": ch });
    let (s, _) = call(&a.url, &a.owner, "POST", &path, body).await;
    assert_eq!(s, 200);
    wait_for(&mut on_a, "channel_members_changed", |e| {
        e["channel_id"] == *ch
    })
    .await;
}

#[tokio::test]
async fn an_ally_reaches_only_what_is_shared_and_only_for_visitors() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let (_, own) = call(
        &a.url,
        &a.owner,
        "POST",
        "/channels",
        json!({ "name": "private" }),
    )
    .await;
    let private = own["id"].as_str().unwrap();
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let path = format!("/channels/{private}/messages");
    call(
        &a.url,
        &a.owner,
        "POST",
        &path,
        json!({ "content": "secret" }),
    )
    .await;
    let (_, seen) = get(&b.url, &bea, &path).await;
    assert!(!seen.to_string().contains("secret"), "not shared: {seen}");

    // The hubs' own sessions, saying what a dishonest one could say.
    let ask = |h: &Hub, path: String, who: String| {
        let (state, url) = (h.state.clone(), a.url.clone());
        let alliance = alliance.clone();
        async move {
            let token = wavvon_hub::federation::peer_token(&state, &url)
                .await
                .unwrap();
            reqwest::Client::new()
                .get(format!("{url}{path}"))
                .bearer_auth(token)
                .header("x-wavvon-alliance", alliance)
                .header("x-wavvon-alliance-member", who)
                .send()
                .await
                .unwrap()
                .status()
        }
    };
    let read = |id: &str| format!("/channels/{id}/messages");
    assert_eq!(ask(&b, read(&ch), bea_key.clone()).await, 200);
    assert_eq!(ask(&b, read(private), bea_key.clone()).await, 404);
    // The owner of hub alfa may read it; a word from bravo about them may not.
    assert_eq!(ask(&b, read(private), a.owner_key.clone()).await, 404);
    // A hub outside the alliance, naming it.
    assert!(ask(&c, read(&ch), bea_key.clone()).await.is_client_error());
    assert!(ask(&c, "/federation/link".into(), bea_key.clone())
        .await
        .is_client_error());
    // Member routes stay closed to a peer.
    assert_eq!(ask(&b, "/users".into(), bea_key.clone()).await, 403);

    // Banned at the owner: refused there, whatever their own hub says.
    let (s, r) = call(
        &a.url,
        &a.owner,
        "POST",
        &format!("/channels/{ch}/bans"),
        json!({ "pubkey": bea_key }),
    )
    .await;
    assert!(s.is_success(), "ban: {r}");
    let (s, _) = call(&b.url, &bea, "POST", &read(&ch), json!({ "content": "x" })).await;
    assert_eq!(s, 403);
}

#[tokio::test]
async fn a_file_goes_through_the_readers_own_hub_both_ways() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let (bea, _) = join(&b.url, "Bea").await;
    let part = reqwest::multipart::Part::bytes(b"note".to_vec())
        .file_name("note.txt")
        .mime_str("text/plain")
        .unwrap();
    let resp = reqwest::Client::new()
        .post(format!("{}/channels/{ch}/upload", b.url))
        .bearer_auth(&bea)
        .multipart(reqwest::multipart::Form::new().part("file", part))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let file: Value = resp.json().await.unwrap();
    assert!(status.is_success(), "{file}");
    let body = json!({ "content": "", "attachment_ids": [file["id"]] });
    let (s, m) = call(
        &b.url,
        &bea,
        "POST",
        &format!("/channels/{ch}/messages"),
        body,
    )
    .await;
    assert_eq!(s, 201, "{m}");
    let url = m["attachments"][0]["url"].as_str().unwrap();
    assert!(
        url.starts_with(&format!("/alliances/{alliance}/uploads/")),
        "{url}"
    );
    let got = reqwest::get(format!("{}{url}", b.url)).await.unwrap();
    assert_eq!(got.text().await.unwrap(), "note");
}

async fn say(ws: &mut Socket, msg: Value) {
    use futures_util::SinkExt;
    ws.send(tokio_tungstenite::tungstenite::Message::Text(
        msg.to_string().into(),
    ))
    .await
    .unwrap();
}

/// A socket at the owner for `who`, admitted to `channel` by their own hub.
async fn visit(from: &Hub, to: &Hub, alliance: &str, channel: &str, who: &Identity) -> Socket {
    socket(
        &to.url,
        &visit_token(from, to, alliance, channel, who).await,
    )
    .await
}

async fn visit_token(
    from: &Hub,
    to: &Hub,
    alliance: &str,
    channel: &str,
    who: &Identity,
) -> String {
    let home = session(&from.url, who).await;
    let path = format!("/alliances/{alliance}/voice-grant");
    let (s, minted) = call(
        &from.url,
        &home,
        "POST",
        &path,
        json!({ "channel_id": channel }),
    )
    .await;
    assert_eq!(s, 200, "{minted}");
    let c = reqwest::Client::new();
    let key = who.public_key_hex();
    let ch: Value = c
        .post(format!("{}/auth/challenge", to.url))
        .json(&json!({ "public_key": key }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let bytes = hex::decode(ch["challenge"].as_str().unwrap()).unwrap();
    let sig = who.sign(&wavvon_identity::auth_challenge_signing_bytes(&bytes).unwrap());
    let v: Value = c
        .post(format!("{}/auth/verify", to.url))
        .json(&json!({
            "public_key": key,
            "challenge": ch["challenge"],
            "signature": hex::encode(sig.to_bytes()),
            "alliance_voice_grant": minted["grant"],
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    v["token"].as_str().expect("admitted").to_string()
}

#[tokio::test]
async fn an_invisible_visitor_is_in_nobodys_list_of_a_room() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let bea = Identity::generate();
    let bea_key = bea.public_key_hex();
    let bea_home = join_as(&b.url, &bea, "Bea").await;
    let mut on_b = socket(&b.url, &bea_home).await;
    let mut on_a = socket(&a.url, &a.owner).await;
    listed(&a, &room, "Bea").await;
    let status = |s: &str| json!({ "type": "set_status", "status": s, "custom": null });
    let shown = |online: bool| {
        let (a, room) = (&a, &room);
        move || async move {
            names(a, &a.owner, room)
                .await
                .iter()
                .any(|m| m.0 == "Bea" && m.2 == online)
        }
    };
    eventually("Bea to be online", shown(true)).await;
    say(&mut on_b, status("invisible")).await;
    eventually("Bea to be hidden", shown(false)).await;

    let mut in_room = visit(&b, &a, &alliance, &room, &bea).await;
    say(
        &mut in_room,
        json!({ "type": "voice_join", "channel_id": room }),
    )
    .await;
    wait_for(&mut in_room, "voice_joined", |_| true).await;
    silent(&mut on_a, "voice_participant_joined").await;
    for h in [&a, &b] {
        let (_, rooms) = get(&h.url, &h.owner, "/voice/participants").await;
        assert!(!rooms.to_string().contains(&bea_key), "{rooms}");
    }

    // Shown again they enter the room, hidden again they leave it.
    say(&mut on_b, status("online")).await;
    wait_for(&mut on_a, "voice_participant_joined", |e| {
        e["participant"]["public_key"] == bea_key
    })
    .await;
    say(&mut on_b, status("invisible")).await;
    wait_for(&mut on_a, "voice_participant_left", |e| {
        e["public_key"] == bea_key
    })
    .await;
}

#[tokio::test]
async fn a_visitor_asks_for_the_floor_and_gives_it_when_their_role_may() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let base = format!("alleati-{alliance}");
    let other = share(&a, &alliance, "text").await;
    let (s, _) = call(
        &a.url,
        &a.owner,
        "PATCH",
        &format!("/channels/{room}"),
        json!({ "min_talk_power": 50 }),
    )
    .await;
    assert_eq!(s, 200);
    let (bea, ben) = (Identity::generate(), Identity::generate());
    join_as(&b.url, &bea, "Bea").await;
    join_as(&b.url, &ben, "Ben").await;
    let mut enter = Vec::new();
    for who in [&bea, &ben] {
        let token = visit_token(&b, &a, &alliance, &room, who).await;
        let mut ws = socket(&a.url, &token).await;
        say(&mut ws, json!({ "type": "voice_join", "channel_id": room })).await;
        let joined = wait_for(&mut ws, "voice_joined", |_| true).await;
        assert_eq!(joined["may_speak"], false);
        enter.push((token, ws));
    }
    let (ben_token, _ben_ws) = enter.pop().unwrap();
    let (bea_token, mut bea_ws) = enter.pop().unwrap();
    let bea_key = bea.public_key_hex();
    let ask = |token: String, method: &'static str, path: String| {
        let url = a.url.clone();
        async move {
            call(
                &url,
                &token,
                method,
                &format!("/channels/{path}"),
                Value::Null,
            )
            .await
            .0
        }
    };

    assert_eq!(
        ask(bea_token.clone(), "POST", format!("{room}/raise-hand")).await,
        201
    );
    wait_for(&mut bea_ws, "voice_hands", |e| {
        e["public_keys"] == json!([bea_key])
    })
    .await;
    // Only in the room they were let into.
    assert_eq!(
        ask(bea_token.clone(), "POST", format!("{other}/raise-hand")).await,
        403
    );
    let own = format!("{room}/raise-hand/{bea_key}");
    assert_eq!(ask(ben_token.clone(), "DELETE", own.clone()).await, 403);
    assert_eq!(ask(bea_token.clone(), "DELETE", own.clone()).await, 204);
    ask(bea_token.clone(), "POST", format!("{room}/raise-hand")).await;

    let floor = format!("{room}/talk-grants/{bea_key}");
    let pin = format!("{room}/voice-pins/{bea_key}");
    assert_eq!(ask(ben_token.clone(), "POST", floor.clone()).await, 403);
    assert_eq!(ask(ben_token.clone(), "POST", pin.clone()).await, 403);
    let may = [
        "messages.read",
        "voice.join",
        "moderation.mute",
        "voice.stage",
    ];
    grant(&a, &room, &base, &may).await;
    assert_eq!(ask(ben_token.clone(), "POST", pin.clone()).await, 204);
    wait_for(&mut bea_ws, "voice_pins", |e| {
        e["public_keys"] == json!([bea_key])
    })
    .await;
    assert_eq!(ask(ben_token.clone(), "DELETE", pin).await, 204);
    assert!(a.state.voice_talk_blocked.read().await.contains(&bea_key));
    assert_eq!(ask(ben_token.clone(), "POST", floor).await, 204);
    assert!(!a.state.voice_talk_blocked.read().await.contains(&bea_key));
    assert_eq!(
        ask(
            ben_token,
            "POST",
            format!("{room}/talk-grants/{}", a.owner_key)
        )
        .await,
        403
    );
}

#[tokio::test]
async fn a_voice_room_shows_who_is_in_it_and_a_visitor_shares_screen_and_camera() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, room) = ally(&a, &[&b, &c], "voice").await;
    let base = format!("alleati-{alliance}");
    let bea = Identity::generate();
    let bea_key = bea.public_key_hex();
    join_as(&b.url, &bea, "Bea").await;
    let (carl, _) = join(&c.url, "Carl").await;
    let mut on_c = socket(&c.url, &carl).await;

    let mut in_room = visit(&b, &a, &alliance, &room, &bea).await;
    say(
        &mut in_room,
        json!({ "type": "voice_join", "channel_id": room }),
    )
    .await;
    wait_for(&mut in_room, "voice_joined", |_| true).await;
    // A visit is not a membership.
    let (_, people) = get(&a.url, &a.owner, "/users").await;
    assert_eq!(people.as_array().unwrap().len(), 1, "{people}");

    // Carl never opened it, and knows who is inside.
    let e = wait_for(&mut on_c, "voice_participant_joined", |_| true).await;
    assert_eq!(e["participant"]["display_name"], "Bea");
    let (_, rooms) = get(&c.url, &carl, "/voice/participants").await;
    assert_eq!(rooms[&room][0]["public_key"], bea_key);

    // With the room open he sees who speaks; without, he is not told.
    let speak = |on: bool| json!({ "type": "voice_speaking", "channel_id": room, "speaking": on });
    say(&mut in_room, speak(true)).await;
    silent(&mut on_c, "voice_participant_speaking").await;
    say(
        &mut on_c,
        json!({ "type": "voice_watch", "channel_id": room }),
    )
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    say(&mut in_room, speak(false)).await;
    wait_for(&mut on_c, "voice_participant_speaking", |_| true).await;

    // Who has a camera on shows from outside, and to who looks later.
    let camera = |on: bool| json!({ "type": if on { "video_enable" } else { "video_disable" }, "channel_id": room });
    for on in [true, false] {
        say(&mut in_room, camera(on)).await;
        let e = wait_for(&mut on_c, "voice_participant_self_state", |_| true).await;
        assert_eq!(
            (e["public_key"].as_str(), &e["camera"]),
            (Some(&*bea_key), &json!(on))
        );
        let (_, rooms) = get(&c.url, &carl, "/voice/participants").await;
        assert_eq!(rooms[&room][0]["camera"], on);
    }

    // Sharing and the camera are the channel's to grant, and granted from the
    // start like a member's.
    grant(&a, &room, &base, &["messages.read", "voice.join"]).await;
    let share = json!({ "type": "screen_share_start", "channel_id": room, "stream_id": "s1",
        "kind": "screen", "mime": "video/webm", "has_audio": false });
    say(&mut in_room, share.clone()).await;
    wait_for(&mut in_room, "error", |e| {
        e["context"] == "screen_share_start"
    })
    .await;
    say(
        &mut in_room,
        json!({ "type": "video_enable", "channel_id": room }),
    )
    .await;
    wait_for(&mut in_room, "error", |e| e["context"] == "video_enable").await;
    let all = [
        "messages.read",
        "voice.join",
        "voice.screen_share",
        "voice.camera",
    ];
    grant(&a, &room, &base, &all).await;

    say(&mut in_room, share).await;
    let e = wait_for(&mut on_c, "screen_share_started", |_| true).await;
    assert_eq!(e["sharer_pubkey"], bea_key);
    // Someone who arrives later is told too.
    let mut late = socket(&c.url, &c.owner).await;
    say(&mut late, json!({ "type": "stream_list" })).await;
    let e = wait_for(&mut late, "hub_streams", |_| true).await;
    assert_eq!(e["streams"][0]["stream_id"], "s1");

    // Another person in the room opens the camera without having one on.
    let mut owner = socket(&a.url, &a.owner).await;
    say(
        &mut owner,
        json!({ "type": "voice_join", "channel_id": room }),
    )
    .await;
    wait_for(&mut owner, "voice_joined", |_| true).await;
    say(
        &mut in_room,
        json!({ "type": "video_enable", "channel_id": room }),
    )
    .await;
    wait_for(&mut owner, "video_participant_enabled", |e| {
        e["pubkey"] == bea_key
    })
    .await;
    let ask =
        json!({ "type": "video_request", "channel_id": room, "to_pubkey": bea_key, "watch": true });
    say(&mut owner, ask).await;
    let e = wait_for(&mut in_room, "video_request_in", |_| true).await;
    assert_eq!(e["from_pubkey"], a.owner_key);

    // The visit is to that room: the channel's chat comes through her own hub,
    // and nothing else of this one does.
    let post = json!({ "content": "x" });
    call(
        &a.url,
        &a.owner,
        "POST",
        &format!("/channels/{room}/messages"),
        post,
    )
    .await;
    silent(&mut in_room, "message").await;

    // Without the permission what she was already sending ends, and she stays.
    grant(&a, &room, &base, &["messages.read", "voice.join"]).await;
    wait_for(&mut on_c, "screen_share_stopped", |_| true).await;
    wait_for(&mut owner, "video_participant_disabled", |e| {
        e["pubkey"] == bea_key
    })
    .await;
    silent(&mut on_c, "voice_participant_left").await;

    // Taken away, she is out at once, and her own client is told.
    grant(&a, &room, &base, &["messages.read"]).await;
    wait_for(&mut on_c, "voice_participant_left", |e| {
        e["public_key"] == bea_key
    })
    .await;
    wait_for(&mut in_room, "voice_kicked", |e| e["channel_id"] == room).await;
}

#[tokio::test]
async fn a_banned_visitor_is_shut_out_live_and_let_back_in() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, ch) = ally(&a, &[&b], "text").await;
    let room = share(&a, &alliance, "voice").await;
    reachable(&b, &room).await;
    let id = Identity::generate();
    let key = id.public_key_hex();
    let bea = join_as(&b.url, &id, "Bea").await;
    let (s, _) = call(
        &b.url,
        &bea,
        "PATCH",
        "/me",
        json!({ "avatar": "data:image/png;base64,AAAA", "name_color": "#ff66aa" }),
    )
    .await;
    assert!(s.is_success());
    let me = || async {
        let (_, v) = get(&a.url, &a.owner, &format!("/channels/{ch}/members")).await;
        v.as_array()
            .unwrap()
            .iter()
            .find(|m| m["public_key"] == key)
            .cloned()
    };
    eventually("her picture and color to cross", || async {
        me().await.is_some_and(|m| {
            m["avatar"] == "data:image/png;base64,AAAA" && m["name_color"] == "#ff66aa"
        })
    })
    .await;

    // There is no membership to end: a kick is refused, not pretended.
    let kick = json!({ "target_public_key": key });
    let (s, e) = call(&a.url, &a.owner, "POST", "/moderation/kick", kick).await;
    assert_eq!(
        (s.as_u16(), e.as_str()),
        (409, Some("member_of_allied_hub"))
    );

    let mut home = socket(&b.url, &bea).await;
    let mut in_room = visit(&b, &a, &alliance, &room, &id).await;
    say(
        &mut in_room,
        json!({ "type": "voice_join", "channel_id": room }),
    )
    .await;
    wait_for(&mut in_room, "voice_joined", |_| true).await;

    let ban = json!({ "target_public_key": key, "reason": "x" });
    let (s, e) = call(&a.url, &a.owner, "POST", "/moderation/bans", ban).await;
    assert_eq!(s, 201, "{e}");
    wait_for(&mut in_room, "voice_kicked", |e| e["channel_id"] == room).await;
    wait_for(&mut home, "channels_updated", |_| true).await;
    let entry = || async {
        let (_, v) = get(&b.url, &bea, &format!("/alliances/{alliance}/channels")).await;
        v.as_array()
            .unwrap()
            .iter()
            .find(|c| c["channel_id"] == ch)
            .cloned()
            .unwrap()
    };
    eventually("the channel to close on her hub", || async {
        let c = entry().await;
        c["accessible"] == false && c["banned"] == true
    })
    .await;
    assert!(me().await.is_none());
    let path = format!("/channels/{ch}/messages");
    assert_eq!(get(&b.url, &bea, &path).await.0, 403);
    let post = || json!({ "content": "x" });
    call(&a.url, &a.owner, "POST", &path, post()).await;
    silent(&mut home, "message").await;
    // Only her: the others there read on.
    assert_eq!(get(&b.url, &b.owner, &path).await.0, 200);

    let (s, _) = call(
        &a.url,
        &a.owner,
        "DELETE",
        &format!("/moderation/bans/{key}"),
        Value::Null,
    )
    .await;
    assert_eq!(s, 204);
    eventually("the channel to open again", || async {
        entry().await["accessible"] == true
    })
    .await;
    let back = me().await.expect("listed again");
    assert_eq!(back["avatar"], "data:image/png;base64,AAAA");
    call(&a.url, &a.owner, "POST", &path, post()).await;
    wait_for(&mut home, "message", |_| true).await;

    // Out of one channel leaves the other.
    let (s, e) = call(
        &a.url,
        &a.owner,
        "POST",
        &format!("/channels/{ch}/bans"),
        json!({ "pubkey": key }),
    )
    .await;
    assert_eq!(s, 201, "{e}");
    eventually("that channel alone to close", || async {
        entry().await["banned"] == true && b.state.allied.knows(&room).await
    })
    .await;
    let grant = format!("/alliances/{alliance}/voice-grant");
    let ask = json!({ "channel_id": room });
    assert_eq!(call(&b.url, &bea, "POST", &grant, ask).await.0, 200);
}

#[tokio::test]
async fn a_lost_link_shows_the_channel_unreachable_and_heals_with_a_resync() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let (bea, _) = join(&b.url, "Bea").await;
    let mut in_room = socket(&a.url, &a.owner).await;
    say(
        &mut in_room,
        json!({ "type": "voice_join", "channel_id": room }),
    )
    .await;
    let mut on_b = socket(&b.url, &bea).await;
    let list = format!("/alliances/{alliance}/channels");
    eventually("the room to fill", || async {
        get(&b.url, &bea, "/voice/participants").await.1[&room].is_array()
    })
    .await;

    let set_url = |url: String| {
        let (db, key) = (b.state.db.clone(), a.state.hub_identity.public_key_hex());
        let state = b.state.clone();
        async move {
            sqlx::query("UPDATE alliance_members SET hub_url = $1 WHERE hub_public_key = $2")
                .bind(url)
                .bind(key)
                .execute(&db)
                .await
                .unwrap();
            state.allied.touch();
        }
    };
    set_url("http://127.0.0.1:9".into()).await;
    wait_for(&mut on_b, "voice_participant_left", |_| true).await;
    eventually("the channel to be unreachable", || async {
        get(&b.url, &bea, &list).await.1[0]["unreachable"] == true
    })
    .await;
    let path = format!("/channels/{room}/messages");
    let (s, e) = call(&b.url, &bea, "POST", &path, json!({ "content": "x" })).await;
    assert_eq!(
        (s, e),
        (
            StatusCode::SERVICE_UNAVAILABLE,
            json!("allied_hub_unreachable")
        )
    );
    call(
        &a.url,
        &a.owner,
        "POST",
        &path,
        json!({ "content": "meanwhile" }),
    )
    .await;

    set_url(a.url.clone()).await;
    wait_for(&mut on_b, "channel_resync", |e| e["channel_id"] == *room).await;
    wait_for(&mut on_b, "voice_participant_joined", |_| true).await;
    let (_, m) = get(&b.url, &bea, &path).await;
    assert_eq!(m[0]["content"], "meanwhile");
}

#[tokio::test]
async fn cards_search_events_and_the_sidebar_choice_cover_allied_channels() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, ch) = ally(&a, &[&b, &c], "text").await;
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let (carl, _) = join(&c.url, "Carl").await;
    let (s, _) = call(&b.url, &bea, "PATCH", "/me", json!({ "bio": "tank" })).await;
    assert!(s.is_success());
    listed(&a, &ch, "Bea").await;

    // Bea's card, from her own hub, through the channel's owner.
    let card = format!("/users/{bea_key}/profile");
    let (s, p) = get(&c.url, &carl, &format!("{card}?channel_id={ch}")).await;
    assert_eq!((s, &p["bio"]), (StatusCode::OK, &json!("tank")), "{p}");
    let (s, p) = get(&a.url, &a.owner, &card).await;
    assert_eq!((s, &p["bio"]), (StatusCode::OK, &json!("tank")), "{p}");
    let (s, _) = get(
        &c.url,
        &carl,
        &format!("/users/{}/profile?channel_id={ch}", "0".repeat(64)),
    )
    .await;
    assert_eq!(s, 404);

    let event = json!({ "channel_id": ch, "title": "Raid", "starts_at": 4_000_000_000i64 });
    let (s, e) = call(&b.url, &bea, "POST", "/events", event).await;
    assert_eq!(s, 201, "{e}");
    let (_, events) = get(&c.url, &carl, "/events?upcoming=true").await;
    assert_eq!(events[0]["title"], "Raid");
    let slots = format!(
        "/events/{}/slots?channel_id={ch}",
        e["id"].as_str().unwrap()
    );
    let (s, slot) = call(&b.url, &bea, "POST", &slots, json!({ "name": "Healer" })).await;
    assert_eq!(s, 201, "{slot}");

    let (s, found) = get(&c.url, &carl, "/search?q=zz").await;
    assert_eq!((s, found), (StatusCode::OK, json!([])));

    let visible = |v: Value| v[0]["shown"].clone();
    let list = format!("/alliances/{alliance}/channels");
    let choice = format!("/channels/{ch}/visibility");
    assert_eq!(visible(get(&c.url, &carl, &list).await.1), true);
    let (s, _) = call(&c.url, &carl, "PUT", &choice, json!({ "shown": false })).await;
    assert!(s.is_success(), "{s}");
    assert_eq!(visible(get(&c.url, &carl, &list).await.1), false);

    // How the channel looks follows its owner.
    let look = json!({ "description": "Raid nights", "icon": "🐉" });
    let (s, e) = call(&a.url, &a.owner, "PATCH", &format!("/channels/{ch}"), look).await;
    assert!(s.is_success(), "{e}");
    eventually("the new description to reach the ally", || async {
        let (_, v) = get(&c.url, &carl, &list).await;
        v[0]["description"] == "Raid nights" && v[0]["icon"] == "🐉"
    })
    .await;
}

#[tokio::test]
async fn a_visitors_soundboard_clip_is_announced_on_every_hub() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, room) = ally(&a, &[&b, &c], "voice").await;
    let base = format!("alleati-{alliance}");
    let (bea, bea_key) = join(&b.url, "Bea").await;
    let (carl, _) = join(&c.url, "Carl").await;
    listed(&a, &room, "Bea").await;
    let clip = crate::soundboard_flow::upload_clip(
        &b.url,
        &b.owner,
        "Tromba",
        Some("🎺"),
        crate::soundboard_flow::build_ogg_opus(1_000),
    )
    .await;
    let clip: Value = clip.json().await.unwrap();
    let path = format!("/soundboard/{}/played", clip["id"].as_str().unwrap());
    let body = json!({ "channel_id": room });
    // The channel's to grant, like everything else in it.
    let (status, _) = call(&b.url, &bea, "POST", &path, body.clone()).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let all = ["messages.read", "voice.join", "voice.soundboard.use"];
    grant(&a, &room, &base, &all).await;

    let mut on_a = socket(&a.url, &a.owner).await;
    let mut on_c = socket(&c.url, &carl).await;
    eventually("the grant to reach the other hub", || async {
        let (status, _) = call(&b.url, &bea, "POST", &path, body.clone()).await;
        status == StatusCode::NO_CONTENT
    })
    .await;
    for ws in [&mut on_a, &mut on_c] {
        let e = wait_for(ws, "soundboard_played", |_| true).await;
        assert_eq!(e["public_key"], bea_key);
        assert_eq!(e["clip_name"], "Tromba");
    }
}

#[tokio::test]
async fn a_lost_session_with_an_ally_is_replaced_once_and_nobody_notices() {
    let (a, b) = (hub("a").await, hub("b").await);
    let (_, ch) = ally(&a, &[&b], "text").await;
    let peer = b.state.hub_identity.public_key_hex();
    let sessions = || async {
        sqlx::query_scalar::<_, i64>("SELECT COUNT(*) FROM sessions WHERE public_key = $1")
            .bind(&peer)
            .fetch_one(&a.state.db)
            .await
            .unwrap()
    };
    sqlx::query("DELETE FROM sessions WHERE public_key = $1")
        .bind(&peer)
        .execute(&a.state.db)
        .await
        .unwrap();

    let path = format!("/channels/{ch}/messages");
    let asked = (0..12).map(|_| get(&b.url, &b.owner, &path));
    for (status, body) in futures_util::future::join_all(asked).await {
        assert_eq!(status, StatusCode::OK, "{body}");
    }
    assert_eq!(sessions().await, 1, "twelve at once log in once");
}

#[tokio::test]
async fn a_visitor_in_voice_is_what_their_hub_says_now() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let base = format!("alleati-{alliance}");
    let bea = Identity::generate();
    let bea_key = bea.public_key_hex();
    let bea_home = join_as(&b.url, &bea, "Bea").await;
    let (_, role) = call(
        &a.url,
        &a.owner,
        "POST",
        &format!("/alliances/{alliance}/roles"),
        json!({ "name": "Ufficiali" }),
    )
    .await;
    let role = role["id"].as_str().unwrap().to_string();
    let holder = format!("/alliances/{alliance}/roles/{role}/holders/{bea_key}");
    eventually("the role reaches the other hub", || async {
        call(&b.url, &b.owner, "PUT", &holder, Value::Null)
            .await
            .0
            .is_success()
    })
    .await;
    // Only officers may talk; everyone still reads.
    grant(&a, &room, &role, &["messages.read", "voice.join"]).await;
    grant(&a, &room, &base, &["messages.read"]).await;

    let path = format!("/alliances/{alliance}/voice-grant");
    let body = json!({ "channel_id": room });
    eventually("the role opens the room", || async {
        call(&b.url, &bea_home, "POST", &path, body.clone()).await.0 == 200
    })
    .await;
    let mut ws = visit(&b, &a, &alliance, &room, &bea).await;
    let enter = json!({ "type": "voice_join", "channel_id": room });
    say(&mut ws, enter.clone()).await;
    wait_for(&mut ws, "voice_joined", |_| true).await;

    // An old visit is renewed by being there.
    sqlx::query("UPDATE alliance_voice_visitors SET expires_at = expires_at - 7200")
        .execute(&a.state.db)
        .await
        .unwrap();
    wavvon_hub::routes::alliances::keep_visit(&a.state.db, &bea_key, &room).await;
    let left: i64 = sqlx::query_scalar("SELECT expires_at FROM alliance_voice_visitors")
        .fetch_one(&a.state.db)
        .await
        .unwrap();
    assert!(left > wavvon_hub::auth::handlers::unix_timestamp() + 7300);

    // The role goes: out of the room, still a reader.
    let (s, e) = call(&b.url, &b.owner, "DELETE", &holder, Value::Null).await;
    assert!(s.is_success(), "{e}");
    wait_for(&mut ws, "voice_kicked", |_| true).await;
    let inside = || async {
        let (_, rooms) = get(&a.url, &a.owner, "/voice/participants").await;
        rooms.to_string().contains(&bea_key)
    };
    assert!(!inside().await);

    // Back with the role, and expelled by their own hub.
    call(&b.url, &b.owner, "PUT", &holder, Value::Null).await;
    for _ in 0..40 {
        say(&mut ws, enter.clone()).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        if inside().await {
            break;
        }
    }
    assert!(inside().await);
    let kick = json!({ "target_public_key": bea_key });
    let (s, e) = call(&b.url, &b.owner, "POST", "/moderation/kick", kick).await;
    assert!(s.is_success(), "{e}");
    wait_for(&mut ws, "voice_kicked", |_| true).await;
    assert!(!inside().await);
    let visits: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM alliance_voice_visitors")
        .fetch_one(&a.state.db)
        .await
        .unwrap();
    assert_eq!(visits, 0);
}

#[tokio::test]
async fn a_visitor_whose_hub_leaves_the_alliance_is_told_they_left_the_room() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let bea = Identity::generate();
    join_as(&b.url, &bea, "Bea").await;
    let mut ws = visit(&b, &a, &alliance, &room, &bea).await;
    say(&mut ws, json!({ "type": "voice_join", "channel_id": room })).await;
    wait_for(&mut ws, "voice_joined", |_| true).await;
    let path = format!("/alliances/{alliance}/leave");
    let (s, e) = call(&b.url, &b.owner, "DELETE", &path, Value::Null).await;
    assert!(s.is_success(), "{e}");
    wait_for(&mut ws, "voice_kicked", |_| true).await;
}

#[tokio::test]
async fn people_who_leave_a_room_together_all_leave_the_list() {
    let (a, b) = tokio::join!(hub("alfa"), hub("bravo"));
    let (alliance, room) = ally(&a, &[&b], "voice").await;
    let base = format!("alleati-{alliance}");
    let mut on_a = socket(&a.url, &a.owner).await;
    // The list goes to who is in the room.
    let enter = json!({ "type": "voice_join", "channel_id": room });
    say(&mut on_a, enter).await;
    wait_for(&mut on_a, "voice_joined", |_| true).await;
    let mut inside = Vec::new();
    for i in 0..6 {
        let who = Identity::generate();
        join_as(&b.url, &who, &format!("Guest{i}")).await;
        let mut ws = visit(&b, &a, &alliance, &room, &who).await;
        say(&mut ws, json!({ "type": "voice_join", "channel_id": room })).await;
        wait_for(&mut ws, "voice_joined", |_| true).await;
        inside.push(ws);
    }
    let here = |e: &Value| e["participants"].as_array().unwrap().len();
    wait_for(&mut on_a, "voice_roster_update", |e| here(e) == 7).await;
    grant(&a, &room, &base, &["messages.read"]).await;
    for ws in &mut inside {
        wait_for(ws, "voice_kicked", |_| true).await;
    }
    let mut last = 7;
    while let Ok(Some(Ok(msg))) =
        tokio::time::timeout(Duration::from_millis(1500), on_a.next()).await
    {
        let e: Value = serde_json::from_str(msg.to_text().unwrap_or("")).unwrap_or(Value::Null);
        if e["type"] == "voice_roster_update" {
            last = here(&e);
        }
    }
    assert_eq!(last, 1, "the last list heard keeps someone who left");
}

#[tokio::test]
async fn an_ally_s_emojis_are_listed_and_shown_through_the_readers_hub() {
    let (a, b, c) = tokio::join!(hub("alfa"), hub("bravo"), hub("charlie"));
    let (alliance, _) = ally(&a, &[&b, &c], "text").await;
    // A 1x1 PNG.
    let png = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";
    let body = json!({ "name": "raid", "mime": "image/png", "data_b64": png });
    let (s, e) = call(&a.url, &a.owner, "POST", "/admin/emojis", body).await;
    assert!(s.is_success(), "{e}");
    let (cam, _) = join(&c.url, "Cam").await;
    let path = format!("/alliances/{alliance}/emojis");
    let (s, list) = get(&c.url, &cam, &path).await;
    assert_eq!(s, 200, "{list}");
    assert_eq!(list.as_array().unwrap().len(), 1, "{list}");
    assert_eq!(list[0]["name"], "raid");
    assert_eq!(
        list[0]["hub_public_key"],
        a.state.hub_identity.public_key_hex()
    );
    let image = format!("{}{}", c.url, list[0]["url"].as_str().unwrap());
    let resp = reqwest::get(image).await.unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(resp.headers()["content-type"], "image/png");
    assert_eq!(&resp.bytes().await.unwrap()[1..4], b"PNG");
    // Not for someone who is no member there.
    let (s, _) = get(&c.url, "nobody", &path).await;
    assert_eq!(s, 401);
}
