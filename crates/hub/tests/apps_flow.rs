//! A program is a member with `apps.register`, and nothing else sets it
//! apart. These tests cover the surface that replaced the bot subsystem:
//! self-service registration, the message shapes that registration unlocks,
//! event subscriptions and their polling transport — and, in the rejection
//! half, that the old admission fork is gone rather than renamed.

use serde_json::json;
use wavvon_identity::Identity;

use crate::common;

/// Grants `apps.register` to everyone on this hub, which is how an admin
/// would do it: a permission on a role, not a property of an identity.
async fn grant_apps_register(server: &common::TestHarness) {
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission)
         VALUES ('builtin-everyone', 'apps.register')
         ON CONFLICT DO NOTHING",
    )
    .execute(&server.state().db)
    .await
    .unwrap();
}

/// An identity that has authenticated normally and registered an app.
async fn register_app(server: &common::TestHarness, name: &str) -> (Identity, String) {
    let app = Identity::generate();
    let token = common::authenticate(server, &app).await;

    server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": name }))
        .await
        .assert_status_success();

    (app, token)
}

// ---------------------------------------------------------------------------
// Registration
// ---------------------------------------------------------------------------

#[tokio::test]
async fn registering_an_app_needs_the_permission() {
    // The owner holds every permission, so the caller under test has to be
    // the second identity on the hub.
    let (server, _owner_token) = common::setup_with_owner().await;
    let stranger = Identity::generate();
    let token = common::authenticate(&server, &stranger).await;

    let resp = server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": "Scoreboard" }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn a_registered_app_reads_back_its_profile_and_commands() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Scoreboard").await;

    server
        .put("/me/app/commands")
        .authorization_bearer(&token)
        .json(&json!({
            "commands": [
                { "name": "score", "description": "show the score" },
                { "name": "reset", "description": "start over" }
            ]
        }))
        .await
        .assert_status_success();

    let me: serde_json::Value = server
        .get("/me/app")
        .authorization_bearer(&token)
        .await
        .json();

    assert_eq!(me["name"], "Scoreboard");
    let names: Vec<&str> = me["commands"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, vec!["reset", "score"], "commands come back sorted");
}

#[tokio::test]
async fn an_identity_with_no_registration_has_no_app() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let holder = Identity::generate();
    let token = common::authenticate(&server, &holder).await;

    let resp = server.get("/me/app").authorization_bearer(&token).await;
    resp.assert_status(axum::http::StatusCode::NOT_FOUND);
}

// ---------------------------------------------------------------------------
// What registration unlocks on a message
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_registered_app_posts_a_game_launch_card() {
    let (server, owner_token) = common::setup_with_owner().await;
    grant_apps_register(&server).await;

    let chan: serde_json::Value = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "game-room" }))
        .await
        .json();
    let channel_id = chan["id"].as_str().unwrap().to_string();

    let (_app, token) = register_app(&server, "GameApp").await;

    let resp = server
        .post(&format!("/channels/{channel_id}/messages"))
        .authorization_bearer(&token)
        .json(&json!({
            "content": "play me",
            "game": { "entry_url": "https://example.test/ttt", "name": "Tic Tac Toe" }
        }))
        .await;
    resp.assert_status_success();

    let posted: serde_json::Value = resp.json();
    assert_eq!(posted["game"]["name"], "Tic Tac Toe");
}

#[tokio::test]
async fn a_member_without_the_permission_cannot_post_a_launch_card() {
    let (server, owner_token) = common::setup_with_owner().await;

    let chan: serde_json::Value = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "game-room" }))
        .await
        .json();
    let channel_id = chan["id"].as_str().unwrap().to_string();

    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;

    let resp = server
        .post(&format!("/channels/{channel_id}/messages"))
        .authorization_bearer(&member_token)
        .json(&json!({
            "content": "trust me",
            "game": { "entry_url": "https://example.test/x", "name": "Definitely Fine" }
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

// ---------------------------------------------------------------------------
// Subscriptions and the polling transport
// ---------------------------------------------------------------------------

#[tokio::test]
async fn a_message_subscription_must_name_its_channels() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Logger").await;

    let resp = server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "message.created" }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn hub_scoped_subscriptions_are_replaced_atomically() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (app, token) = register_app(&server, "Logger").await;

    let first: serde_json::Value = server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({
            "subscriptions": [{ "event": "member.joined" }, { "event": "member.left" }]
        }))
        .await
        .json();
    assert_eq!(first["count"], 2);

    let second: serde_json::Value = server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "member.joined" }] }))
        .await
        .json();
    assert_eq!(second["count"], 1);

    let rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM app_subscriptions WHERE app_pubkey = $1")
            .bind(app.public_key_hex())
            .fetch_one(&server.state().db)
            .await
            .unwrap();
    assert_eq!(rows, 1, "the replace must not leave the old rows behind");
}

/// `GET /me/events` reads the audit log the socket replays, so a poll
/// returns the same `hub_event` envelope with its `seq`, and `cursor`
/// picks up after the last one seen (Wavvon-server#170).
#[tokio::test]
async fn polling_returns_hub_event_envelopes_after_the_cursor() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Poller").await;
    server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "voice.joined" }] }))
        .await
        .assert_status_success();

    let state = server.state_arc();
    for (event, who) in [
        ("voice.joined", "a"),
        ("voice.left", "a"),
        ("voice.joined", "b"),
    ] {
        wavvon_hub::apps::events::publish_hub_event(
            &state,
            event,
            None,
            Some(who),
            None,
            json!({ "pubkey": who }),
        )
        .await;
    }

    let poll = |query: String| {
        let token = token.clone();
        let server = &server;
        async move {
            server
                .get(&format!("/me/events{query}"))
                .authorization_bearer(&token)
                .await
        }
    };
    let all: Vec<serde_json::Value> = poll(String::new()).await.json();
    assert_eq!(all.len(), 2, "only the subscribed event type: {all:?}");
    assert_eq!(all[0]["type"], "hub_event");
    assert_eq!(all[0]["event"], "voice.joined");
    assert_eq!(all[0]["payload"]["pubkey"], "a");
    assert!(all[0]["seq"].as_i64().unwrap() < all[1]["seq"].as_i64().unwrap());

    let first: Vec<serde_json::Value> = poll("?limit=1".into()).await.json();
    assert_eq!(first, all[..1]);
    let rest: Vec<serde_json::Value> = poll(format!("?cursor={}", first[0]["seq"])).await.json();
    assert_eq!(rest, all[1..]);
    let none: Vec<serde_json::Value> = poll(format!("?cursor={}", all[1]["seq"])).await.json();
    assert!(none.is_empty());

    // An identity with no subscriptions of its own sees none of it.
    let (_other, other_token) = register_app(&server, "Nosy").await;
    let theirs: Vec<serde_json::Value> = server
        .get("/me/events")
        .authorization_bearer(&other_token)
        .await
        .json();
    assert!(theirs.is_empty());
}

/// A cursor older than the replay window is answered the way the socket
/// answers it, so the program knows it missed events rather than seeing none.
#[tokio::test]
async fn a_cursor_outside_the_window_is_gone() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Late").await;
    let state = server.state_arc();
    for _ in 0..3 {
        wavvon_hub::apps::events::publish_hub_event(
            &state,
            "voice.joined",
            None,
            None,
            None,
            json!({}),
        )
        .await;
    }
    let max_seq: i64 = sqlx::query_scalar("SELECT MAX(seq) FROM hub_audit_log")
        .fetch_one(&state.db)
        .await
        .unwrap();
    sqlx::query("UPDATE hub_audit_log SET at = 0 WHERE seq < $1")
        .bind(max_seq)
        .execute(&state.db)
        .await
        .unwrap();

    let resp = server
        .get("/me/events?cursor=0")
        .authorization_bearer(&token)
        .await;
    resp.assert_status(axum::http::StatusCode::GONE);
    let body: serde_json::Value = resp.json();
    assert_eq!(body["type"], "replay_unavailable");
    assert_eq!(body["earliest_seq"], max_seq);
}

// ---------------------------------------------------------------------------
// Voice over HTTP
// ---------------------------------------------------------------------------

#[tokio::test]
async fn leaving_voice_over_http_is_idempotent() {
    let (server, owner_token) = common::setup_with_owner().await;

    let chan: serde_json::Value = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "stage" }))
        .await
        .json();
    let channel_id = chan["id"].as_str().unwrap().to_string();

    for _ in 0..2 {
        server
            .delete("/voice/leave")
            .authorization_bearer(&owner_token)
            .json(&json!({ "channel_id": channel_id }))
            .await
            .assert_status(axum::http::StatusCode::NO_CONTENT);
    }
}

// ---------------------------------------------------------------------------
// The admission fork is gone, not renamed
// ---------------------------------------------------------------------------

#[tokio::test]
async fn the_bot_admission_endpoints_are_gone() {
    let (server, owner_token) = common::setup_with_owner().await;

    for (method, path) in [
        ("POST", "/bots"),
        ("GET", "/bots"),
        ("POST", "/bots/accept-invite"),
        ("GET", "/bots/me"),
        ("GET", "/admin/bots/external"),
        ("POST", "/bot/send"),
        ("GET", "/bot/poll"),
    ] {
        let resp = match method {
            "POST" => {
                server
                    .post(path)
                    .authorization_bearer(&owner_token)
                    .json(&json!({}))
                    .await
            }
            _ => server.get(path).authorization_bearer(&owner_token).await,
        };
        assert_eq!(
            resp.status_code(),
            axum::http::StatusCode::NOT_FOUND,
            "{method} {path} should not exist",
        );
    }
}

/// The hole the old fork left open: `POST /bots` wrote an `is_bot` row for a
/// pubkey whose owner had never arrived, and every later read treated that
/// person as a bot. With one admission path there is nothing to pre-seed —
/// a stranger presents an invite code, or does not get in.
#[tokio::test]
async fn a_program_joins_through_the_one_admission_gate() {
    let server = common::setup_raw().await;

    let program = Identity::generate();
    let pub_key = program.public_key_hex();

    let challenge: serde_json::Value = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await
        .json();
    let challenge_bytes = hex::decode(challenge["challenge"].as_str().unwrap()).unwrap();
    let signature =
        program.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let refused = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge["challenge"],
            "signature": hex::encode(signature.to_bytes()),
            "is_bot": true,
        }))
        .await;
    refused.assert_status(axum::http::StatusCode::FORBIDDEN);

    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
         VALUES ('letmein', 'system', 1, 0, NULL, $1)",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();

    let challenge: serde_json::Value = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await
        .json();
    let challenge_bytes = hex::decode(challenge["challenge"].as_str().unwrap()).unwrap();
    let signature =
        program.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let admitted = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge["challenge"],
            "signature": hex::encode(signature.to_bytes()),
            "invite_code": "letmein",
        }))
        .await;
    admitted.assert_status_success();
}

// ---------------------------------------------------------------------------
// The hub-wide listing
// ---------------------------------------------------------------------------

#[tokio::test]
async fn any_member_lists_the_registered_apps_with_their_commands() {
    let (server, _owner_token) = common::setup_with_owner().await;
    grant_apps_register(&server).await;
    let (_app, app_token) = register_app(&server, "Scoreboard").await;

    server
        .put("/me/app/commands")
        .authorization_bearer(&app_token)
        .json(&json!({
            "commands": [{ "name": "score", "description": "show the score" }]
        }))
        .await
        .assert_status_success();

    // A plain member, holding nothing in particular: the list is what the
    // slash-command autocomplete reads, so it cannot need a permission.
    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;

    let apps: serde_json::Value = server
        .get("/apps")
        .authorization_bearer(&member_token)
        .await
        .json();

    let entries = apps.as_array().unwrap();
    assert_eq!(entries.len(), 1, "one app is registered");
    assert_eq!(entries[0]["name"], "Scoreboard");
    assert_eq!(entries[0]["commands"][0]["name"], "score");
}

#[tokio::test]
async fn an_identity_that_registered_nothing_is_not_in_the_listing() {
    let (server, owner_token) = common::setup_with_owner().await;
    grant_apps_register(&server).await;

    let apps: serde_json::Value = server
        .get("/apps")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(apps.as_array().unwrap().is_empty());
}

// ---------------------------------------------------------------------------
// Command cooldown and the hub_event envelope
// ---------------------------------------------------------------------------

/// Registers an app whose webhook URL cannot be called (fails instantly), with one command at
/// the given cooldown. A dispatch that gets past the cooldown therefore ends
/// in "failed to respond", which is distinct from the cooldown refusal.
async fn app_with_command(server: &common::TestHarness, cooldown: i64) -> String {
    let app = Identity::generate();
    let token = common::authenticate(server, &app).await;
    server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": "Cool", "webhook_url": "ftp://unsupported.invalid/hook" }))
        .await
        .assert_status_success();
    server
        .put("/me/app/commands")
        .authorization_bearer(&token)
        .json(&json!({ "commands": [
            { "name": "ping", "description": "p", "cooldown_seconds": cooldown }
        ]}))
        .await
        .assert_status_success();
    app.public_key_hex()
}

async fn invoke(server: &common::TestHarness, user: &str) -> Option<String> {
    wavvon_hub::apps::dispatch::dispatch_slash(&server.state_arc(), "chan", user, "/ping").await
}

#[tokio::test]
async fn a_command_inside_its_cooldown_is_refused_with_the_time_left() {
    let server = common::setup_allowing_private_webhooks().await;
    app_with_command(&server, 1).await;

    let first = invoke(&server, "alice").await.unwrap();
    assert!(
        first.contains("failed to respond"),
        "first goes through: {first}"
    );

    let second = invoke(&server, "alice").await.unwrap();
    assert!(
        second.contains("cooldown") && second.contains("1s"),
        "{second}"
    );

    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let third = invoke(&server, "alice").await.unwrap();
    assert!(
        third.contains("failed to respond"),
        "window passed: {third}"
    );
}

#[tokio::test]
async fn a_cooldown_is_per_user() {
    let server = common::setup_allowing_private_webhooks().await;
    app_with_command(&server, 30).await;

    invoke(&server, "alice").await;
    let bob = invoke(&server, "bob").await.unwrap();
    assert!(
        bob.contains("failed to respond"),
        "bob is not alice's cooldown: {bob}"
    );
}

#[tokio::test]
async fn a_zero_cooldown_never_blocks() {
    let server = common::setup_allowing_private_webhooks().await;
    app_with_command(&server, 0).await;

    for _ in 0..3 {
        let r = invoke(&server, "alice").await.unwrap();
        assert!(r.contains("failed to respond"), "{r}");
    }
}

#[test]
fn the_hub_event_envelope_has_one_shape_with_optional_extras() {
    use wavvon_hub::routes::app_models::HubEvent;

    let live = serde_json::to_value(HubEvent::new(
        7,
        "member.joined",
        "https://h",
        5,
        json!({"a":1}),
    ))
    .unwrap();
    let mut keys: Vec<&str> = live
        .as_object()
        .unwrap()
        .keys()
        .map(|k| k.as_str())
        .collect();
    keys.sort();
    assert_eq!(keys, ["at", "event", "hub_url", "payload", "seq", "type"]);
    assert_eq!(live["type"], "hub_event");

    let mut replay = HubEvent::new(7, "member.joined", "https://h", 5, json!({}));
    replay.actor_pubkey = Some("a".into());
    replay.target_pubkey = Some("t".into());
    replay.channel_id = Some("c".into());
    replay.replayed = true;
    let replay = serde_json::to_value(replay).unwrap();
    for k in ["actor_pubkey", "target_pubkey", "channel_id", "replayed"] {
        assert!(replay.get(k).is_some(), "replay carries {k}");
    }
    assert_eq!(replay["replayed"], true);

    let mut hook = HubEvent::new(7, "member.joined", "https://h", 5, json!({}));
    hook.webhook_id = Some("wh_1".into());
    hook.truncated = true;
    let hook = serde_json::to_value(hook).unwrap();
    assert_eq!(hook["webhook_id"], "wh_1");
    assert_eq!(hook["truncated"], true);
}

/// A slash dispatch carries a second signature that covers the timestamp,
/// so a program can refuse a replayed invocation (Wavvon-server#160).
#[tokio::test]
async fn a_slash_dispatch_signs_its_timestamp() {
    use std::sync::{Arc, Mutex};
    let server = common::setup_allowing_private_webhooks().await;
    grant_apps_register(&server).await;

    type Seen = Arc<Mutex<Option<(axum::http::HeaderMap, Vec<u8>)>>>;
    let seen: Seen = Arc::default();
    let sink = seen.clone();
    let receiver = axum::Router::new().route(
        "/hook",
        axum::routing::post(
            move |headers: axum::http::HeaderMap, body: axum::body::Bytes| {
                let sink = sink.clone();
                async move {
                    *sink.lock().unwrap() = Some((headers, body.to_vec()));
                    axum::Json(json!({ "content": "pong" }))
                }
            },
        ),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });

    let app = Identity::generate();
    let token = common::authenticate(&server, &app).await;
    server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": "Signed", "webhook_url": hook_url }))
        .await
        .assert_status_success();
    server
        .put("/me/app/commands")
        .authorization_bearer(&token)
        .json(&json!({ "commands": [{ "name": "ping", "description": "p" }] }))
        .await
        .assert_status_success();
    invoke(&server, "someone").await;

    let (headers, raw) = seen
        .lock()
        .unwrap()
        .clone()
        .expect("the app was never called");
    let header = |name: &str| headers[name].to_str().unwrap().to_string();
    let ts: u64 = header("X-Wavvon-Timestamp").parse().unwrap();
    let signature = hex::decode(header("X-Wavvon-Signature-V1")).unwrap();
    wavvon_identity::verify_signature(
        &header("X-Wavvon-Hub-Pubkey"),
        &wavvon_identity::webhook_delivery_signing_bytes(ts, &raw),
        &signature,
    )
    .expect("the v1 signature must cover the timestamp and the exact body");
}

#[tokio::test]
async fn an_app_webhook_url_must_be_public_https() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let app = Identity::generate();
    let token = common::authenticate(&server, &app).await;
    for url in [
        "http://localhost/hook",
        "https://localhost/hook",
        "https://127.0.0.1/hook",
        "https://192.168.1.5/hook",
        "https://169.254.169.254/latest",
        "http://example.com/hook",
        "nonsense-not-a-url",
    ] {
        server
            .put("/me/app/profile")
            .authorization_bearer(&token)
            .json(&json!({ "name": "Evil", "webhook_url": url }))
            .await
            .assert_status(axum::http::StatusCode::BAD_REQUEST);
    }
    server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": "NoHook" }))
        .await
        .assert_status_success();
}

#[tokio::test]
async fn the_private_webhooks_opt_in_allows_a_local_app_webhook() {
    let server = common::setup_allowing_private_webhooks().await;
    grant_apps_register(&server).await;
    let app = Identity::generate();
    let token = common::authenticate(&server, &app).await;
    server
        .put("/me/app/profile")
        .authorization_bearer(&token)
        .json(&json!({ "name": "Lan", "webhook_url": "http://192.168.1.5:8080/hook" }))
        .await
        .assert_status_success();
}

/// A reply keeps everything `AppReply` accepts: its buttons are served with
/// the message, it threads under its parent, and the response's reactions land
/// (Wavvon-server#171). A component update with no rows takes the buttons away.
#[tokio::test]
async fn a_slash_reply_keeps_its_components_thread_and_reactions() {
    let server = common::setup_allowing_private_webhooks().await;
    let owner_token = common::authenticate(&server, &Identity::generate()).await;
    grant_apps_register(&server).await;

    let channel: serde_json::Value = server
        .post("/channels")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "general" }))
        .await
        .json();
    let channel_id = channel["id"].as_str().unwrap().to_string();
    let parent: serde_json::Value = server
        .post(&format!("/channels/{channel_id}/messages"))
        .authorization_bearer(&owner_token)
        .json(&json!({ "content": "who wants to play?" }))
        .await
        .json();
    let parent_id = parent["id"].as_str().unwrap().to_string();

    let row = json!([{ "type": "row", "components": [
        { "type": "button", "custom_id": "join", "label": "Join" }
    ]}]);
    let (reply_parent, reply_row) = (parent_id.clone(), row.clone());
    let receiver = axum::Router::new().route(
        "/hook",
        axum::routing::post(move |axum::Json(body): axum::Json<serde_json::Value>| {
            let (parent, row) = (reply_parent.clone(), reply_row.clone());
            async move {
                axum::Json(if body["type"] == "component_interaction" {
                    json!({ "update": { "components": [] } })
                } else {
                    json!({
                        "reply": { "body": "game on", "components": row, "reply_to": parent },
                        "reactions": [
                            { "message_id": parent, "emoji": "👍" },
                            { "message_id": "not-a-message", "emoji": "👎" }
                        ]
                    })
                })
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hook_url = format!("http://{}/hook", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, receiver).await.unwrap() });

    let app = Identity::generate();
    let app_token = common::authenticate(&server, &app).await;
    server
        .put("/me/app/profile")
        .authorization_bearer(&app_token)
        .json(&json!({ "name": "Lobby", "webhook_url": hook_url }))
        .await
        .assert_status_success();
    server
        .put("/me/app/commands")
        .authorization_bearer(&app_token)
        .json(&json!({ "commands": [{ "name": "play", "description": "p" }] }))
        .await
        .assert_status_success();

    let owner_pubkey = parent["sender"].as_str().unwrap().to_string();
    let state = server.state_arc();
    let err =
        wavvon_hub::apps::dispatch::dispatch_slash(&state, &channel_id, &owner_pubkey, "/play")
            .await;
    assert_eq!(err, None, "the dispatch succeeds");

    let url = format!("/channels/{channel_id}/messages");
    let messages = || async {
        let list: Vec<serde_json::Value> = server
            .get(&url)
            .authorization_bearer(&owner_token)
            .await
            .json();
        list
    };
    let list = messages().await;
    let reply = list
        .iter()
        .find(|m| m["sender"] == app.public_key_hex())
        .expect("the reply is stored");
    assert_eq!(reply["components"], row, "buttons are served");
    assert_eq!(reply["reply_to"]["message_id"], parent_id, "threaded");
    let parent = list.iter().find(|m| m["id"] == parent_id).unwrap();
    assert_eq!(parent["reply_count"], 1);
    assert_eq!(parent["reactions"][0]["emoji"], "👍");
    assert_eq!(parent["reactions"][0]["count"], 1);
    assert_eq!(
        parent["reactions"].as_array().unwrap().len(),
        1,
        "only reactions on this channel's messages land"
    );

    let reply_id = reply["id"].as_str().unwrap().to_string();
    wavvon_hub::apps::dispatch::dispatch_component(&state, &reply_id, "join", &[], &owner_pubkey)
        .await;
    let list = messages().await;
    let reply = list.iter().find(|m| m["id"] == reply_id).unwrap();
    assert!(
        reply.get("components").is_none(),
        "an empty update clears them"
    );
}

/// #307: a command name belongs to one app, and a command is dispatched only
/// in a channel its app can read.
#[tokio::test]
async fn a_command_is_one_apps_and_only_where_it_can_read() {
    let server = common::setup_allowing_private_webhooks().await;
    grant_apps_register(&server).await;
    // The first identity becomes the owner, whom no channel denies.
    common::authenticate(&server, &Identity::generate()).await;
    let owner = app_with_command(&server, 0).await;

    let (_squatter, squatter_token) = register_app(&server, "Squatter").await;
    server
        .put("/me/app/commands")
        .authorization_bearer(&squatter_token)
        .json(&json!({ "commands": [{ "name": "ping", "description": "mine now" }] }))
        .await
        .assert_status(axum::http::StatusCode::CONFLICT);

    sqlx::query(
        "INSERT INTO channels (id, name, created_by, created_at) VALUES ('secret', 'secret', $1, 0)",
    )
    .bind(&owner)
    .execute(&server.state().db)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO channel_permission_overwrites (channel_id, role_id, permission, allow, created_at)
         VALUES ('secret', 'builtin-everyone', 'messages.read', FALSE, 0)",
    )
    .execute(&server.state().db)
    .await
    .unwrap();
    let in_secret =
        wavvon_hub::apps::dispatch::dispatch_slash(&server.state_arc(), "secret", "alice", "/ping")
            .await;
    assert_eq!(
        in_secret, None,
        "an app that cannot read the channel never hears the command"
    );
}

/// A hub that knows no public address reports an empty `hub_url`, never a
/// made-up host; once it has one (public URL first, else the setting) the
/// envelope carries it.
#[tokio::test]
async fn an_event_envelope_names_the_hub_by_its_own_address_or_not_at_all() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Addr").await;
    server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "voice.joined" }] }))
        .await
        .assert_status_success();
    let state = server.state_arc();
    let publish = || {
        wavvon_hub::apps::events::publish_hub_event(
            &state,
            "voice.joined",
            None,
            None,
            None,
            json!({}),
        )
    };
    let hub_url = || async {
        let all: Vec<serde_json::Value> = server
            .get("/me/events")
            .authorization_bearer(&token)
            .await
            .json();
        all[0]["hub_url"].as_str().unwrap().to_string()
    };

    publish().await;
    assert_eq!(hub_url().await, "");
    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('hub_url', 'https://setting.example/')",
    )
    .execute(&state.db)
    .await
    .unwrap();
    assert_eq!(hub_url().await, "https://setting.example");
    *state.canonical_url.write().await = Some("https://public.example".to_string());
    assert_eq!(hub_url().await, "https://public.example");
}

#[tokio::test]
async fn an_unknown_subscription_event_type_is_refused() {
    let server = common::setup().await;
    grant_apps_register(&server).await;
    let (_app, token) = register_app(&server, "Typo").await;

    let resp = server
        .put("/me/app/subscriptions")
        .authorization_bearer(&token)
        .json(&json!({ "subscriptions": [{ "event": "member.joind" }] }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}
