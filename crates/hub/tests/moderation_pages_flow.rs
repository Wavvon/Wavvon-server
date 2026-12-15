//! What the Moderation settings pages read (Wavvon-server#533): who wrote a
//! reported message, when the last lockdown was, and an activity log that
//! records what staff did and can be narrowed to it.

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_identity::Identity;

use crate::common;

struct Hub {
    server: common::TestHarness,
    owner: Identity,
    owner_token: String,
}

async fn hub() -> Hub {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    Hub {
        server,
        owner,
        owner_token,
    }
}

async fn channel(hub: &Hub) -> String {
    let created: Value = hub
        .server
        .post("/channels")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "name": "generale" }))
        .await
        .json();
    created["id"].as_str().unwrap().to_string()
}

async fn post(hub: &Hub, token: &str, channel: &str, content: &str) -> String {
    let sent = hub
        .server
        .post(&format!("/channels/{channel}/messages"))
        .authorization_bearer(token)
        .json(&json!({ "content": content }))
        .await;
    sent.assert_status_success();
    sent.json::<Value>()["id"].as_str().unwrap().to_string()
}

async fn audit(hub: &Hub, query: &str) -> Vec<Value> {
    let resp = hub
        .server
        .get(&format!("/admin/audit-log?limit=200&{query}"))
        .authorization_bearer(&hub.owner_token)
        .await;
    resp.assert_status_ok();
    resp.json()
}

async fn events_of(hub: &Hub, event_type: &str) -> Vec<Value> {
    audit(hub, &format!("event_type={event_type}")).await
}

/// Some events are published from a spawned task; wait until one lands.
async fn wait_for(hub: &Hub, event_type: &str) -> Vec<Value> {
    for _ in 0..100 {
        let found = events_of(hub, event_type).await;
        if !found.is_empty() {
            return found;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    panic!("no {event_type} in the audit log");
}

async fn role(hub: &Hub, name: &str, permissions: &[&str], priority: i64) -> String {
    let created = hub
        .server
        .post("/roles")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "name": name, "permissions": permissions, "priority": priority }))
        .await;
    created.assert_status(StatusCode::CREATED);
    created.json::<Value>()["id"].as_str().unwrap().to_string()
}

async fn give(hub: &Hub, pubkey: &str, role_id: &str) {
    hub.server
        .put(&format!("/users/{pubkey}/roles/{role_id}"))
        .authorization_bearer(&hub.owner_token)
        .await
        .assert_status_ok();
}

async fn report(hub: &Hub, message_id: &str) -> String {
    let reporter = common::authenticate(&hub.server, &Identity::generate()).await;
    hub.server
        .post(&format!("/messages/{message_id}/report"))
        .authorization_bearer(&reporter)
        .json(&json!({ "reason": "spam" }))
        .await
        .assert_status_ok();
    let reports: Vec<Value> = hub
        .server
        .get("/admin/reports")
        .authorization_bearer(&hub.owner_token)
        .await
        .json();
    reports
        .iter()
        .find(|r| r["message_id"] == message_id)
        .expect("the report is queued")["id"]
        .as_str()
        .unwrap()
        .to_string()
}

#[tokio::test]
async fn the_report_queue_names_the_author_and_a_deletion_is_recorded() {
    let hub = hub().await;
    let ch = channel(&hub).await;
    let author = Identity::generate();
    let author_token = common::authenticate(&hub.server, &author).await;
    let message = post(&hub, &author_token, &ch, "compra follower").await;
    let report_id = report(&hub, &message).await;

    let reports: Vec<Value> = hub
        .server
        .get("/admin/reports")
        .authorization_bearer(&hub.owner_token)
        .await
        .json();
    assert_eq!(reports[0]["message_author_pubkey"], author.public_key_hex());

    hub.server
        .post(&format!("/admin/reports/{report_id}/review"))
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "action": "delete_message" }))
        .await
        .assert_status_ok();

    let deleted = events_of(&hub, "message.deleted_by_moderator").await;
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert_eq!(deleted[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(deleted[0]["target_pubkey"], author.public_key_hex());
    assert_eq!(deleted[0]["channel_id"], ch);
    assert_eq!(deleted[0]["payload"]["message_id"], message);
    assert_eq!(deleted[0]["payload"]["report_id"], report_id);
}

#[tokio::test]
async fn a_ban_from_the_report_queue_is_an_ordinary_ban() {
    let hub = hub().await;
    let ch = channel(&hub).await;
    let author = Identity::generate();
    let author_token = common::authenticate(&hub.server, &author).await;
    let message = post(&hub, &author_token, &ch, "spam").await;
    let report_id = report(&hub, &message).await;

    // Reviewing reports is not the right to ban.
    let reviewer = Identity::generate();
    let reviewer_token = common::authenticate(&hub.server, &reviewer).await;
    let reviewers = role(
        &hub,
        "Revisori",
        &["moderation.reports.read", "moderation.reports.review"],
        50,
    )
    .await;
    give(&hub, &reviewer.public_key_hex(), &reviewers).await;
    hub.server
        .post(&format!("/admin/reports/{report_id}/review"))
        .authorization_bearer(&reviewer_token)
        .json(&json!({ "action": "ban_user" }))
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert!(events_of(&hub, "member.banned").await.is_empty());

    hub.server
        .post(&format!("/admin/reports/{report_id}/review"))
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "action": "ban_user" }))
        .await
        .assert_status_ok();

    let banned = events_of(&hub, "member.banned").await;
    assert_eq!(banned.len(), 1, "{banned:?}");
    assert_eq!(banned[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(banned[0]["target_pubkey"], author.public_key_hex());
    assert_eq!(banned[0]["payload"]["report_id"], report_id);

    let is_member: bool = sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = $1")
        .bind(author.public_key_hex())
        .fetch_one(&hub.server.state().db)
        .await
        .unwrap();
    assert!(!is_member, "a ban ends the membership");
}

#[tokio::test]
async fn lifting_a_ban_is_recorded_once_and_counts_as_staff() {
    let hub = hub().await;
    let target = Identity::generate();
    common::authenticate(&hub.server, &target).await;
    let target_key = target.public_key_hex();
    hub.server
        .post("/moderation/bans")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "target_public_key": target_key, "reason": "spam" }))
        .await
        .assert_status(StatusCode::CREATED);

    // Someone who may not unban changes nothing and records nothing.
    let bystander = common::authenticate(&hub.server, &Identity::generate()).await;
    hub.server
        .delete(&format!("/moderation/bans/{target_key}"))
        .authorization_bearer(&bystander)
        .await
        .assert_status(StatusCode::FORBIDDEN);
    assert!(events_of(&hub, "member.unbanned").await.is_empty());

    hub.server
        .delete(&format!("/moderation/bans/{target_key}"))
        .authorization_bearer(&hub.owner_token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    // A second unban finds no ban to lift.
    hub.server
        .delete(&format!("/moderation/bans/{target_key}"))
        .authorization_bearer(&hub.owner_token)
        .await
        .assert_status(StatusCode::NO_CONTENT);

    let lifted = events_of(&hub, "member.unbanned").await;
    assert_eq!(lifted.len(), 1, "{lifted:?}");
    assert_eq!(lifted[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(lifted[0]["target_pubkey"], target_key);

    let staff: Vec<String> = audit(&hub, "staff_only=true")
        .await
        .iter()
        .map(|e| e["event_type"].as_str().unwrap().to_string())
        .collect();
    assert!(staff.contains(&"member.unbanned".to_string()), "{staff:?}");
}

#[tokio::test]
async fn a_moderator_deleting_a_message_is_recorded_and_an_author_is_not() {
    let hub = hub().await;
    let ch = channel(&hub).await;
    let author = Identity::generate();
    let author_token = common::authenticate(&hub.server, &author).await;
    let own = post(&hub, &author_token, &ch, "typo").await;
    let theirs = post(&hub, &author_token, &ch, "insulto").await;

    hub.server
        .delete(&format!("/channels/{ch}/messages/{own}"))
        .authorization_bearer(&author_token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert!(events_of(&hub, "message.deleted_by_moderator")
        .await
        .is_empty());

    hub.server
        .delete(&format!("/channels/{ch}/messages/{theirs}"))
        .authorization_bearer(&hub.owner_token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let deleted = events_of(&hub, "message.deleted_by_moderator").await;
    assert_eq!(deleted.len(), 1, "{deleted:?}");
    assert_eq!(deleted[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(deleted[0]["target_pubkey"], author.public_key_hex());
    assert_eq!(deleted[0]["channel_id"], ch);
    assert_eq!(deleted[0]["payload"]["message_id"], theirs);
}

#[tokio::test]
async fn giving_and_taking_a_role_are_recorded_once() {
    let hub = hub().await;
    let member = Identity::generate();
    common::authenticate(&hub.server, &member).await;
    let pk = member.public_key_hex();
    let moderators = role(&hub, "Moderatore", &[], 10).await;

    give(&hub, &pk, &moderators).await;
    give(&hub, &pk, &moderators).await;
    let assigned = events_of(&hub, "role.assigned").await;
    assert_eq!(assigned.len(), 1, "a role already held is not given again");
    assert_eq!(assigned[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(assigned[0]["target_pubkey"], pk);
    assert_eq!(assigned[0]["payload"]["role_id"], moderators);
    assert_eq!(assigned[0]["payload"]["role_name"], "Moderatore");

    hub.server
        .delete(&format!("/users/{pk}/roles/{moderators}"))
        .authorization_bearer(&hub.owner_token)
        .await
        .assert_status_ok();
    let unassigned = events_of(&hub, "role.unassigned").await;
    assert_eq!(unassigned.len(), 1, "{unassigned:?}");
    assert_eq!(unassigned[0]["target_pubkey"], pk);
    assert_eq!(unassigned[0]["payload"]["role_name"], "Moderatore");
}

#[tokio::test]
async fn a_hub_settings_change_records_only_the_fields_that_changed() {
    let hub = hub().await;
    let patch = |body: Value| {
        let req = hub
            .server
            .patch("/hub")
            .authorization_bearer(&hub.owner_token)
            .json(&body);
        async move { req.await.assert_status_ok() }
    };

    patch(json!({ "name": "Tavola Rotonda", "description": "Cavalieri" })).await;
    let updated = events_of(&hub, "hub.updated").await;
    assert_eq!(updated.len(), 1);
    assert_eq!(updated[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(
        updated[0]["payload"]["fields"],
        json!(["description", "name"])
    );

    // Saving the same form again changes nothing, and says so by silence.
    patch(json!({ "name": "Tavola Rotonda", "description": "Cavalieri" })).await;
    assert_eq!(events_of(&hub, "hub.updated").await.len(), 1);

    patch(json!({
        "name": "Tavola Rotonda",
        "timezone": "Europe/Rome",
        "stream_limits": { "max_fps": 30 },
    }))
    .await;
    let updated = events_of(&hub, "hub.updated").await;
    assert_eq!(updated.len(), 2);
    assert_eq!(
        updated[0]["payload"]["fields"],
        json!(["stream_limits", "timezone"])
    );

    // A body that is not a PATCH /hub body is still refused.
    hub.server
        .patch("/hub")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "name": 7 }))
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

#[tokio::test]
async fn an_invite_is_recorded_with_its_code_and_reaches_only_programs_that_may_list_invites() {
    let hub = hub().await;
    sqlx::query(
        "INSERT INTO role_permissions (role_id, permission)
         VALUES ('builtin-everyone', 'apps.register') ON CONFLICT DO NOTHING",
    )
    .execute(&hub.server.state().db)
    .await
    .unwrap();
    let app = Identity::generate();
    let app_token = common::authenticate(&hub.server, &app).await;
    hub.server
        .put("/me/app/profile")
        .authorization_bearer(&app_token)
        .json(&json!({ "name": "Watcher" }))
        .await
        .assert_status_success();
    hub.server
        .put("/me/app/subscriptions")
        .authorization_bearer(&app_token)
        .json(&json!({ "subscriptions": [{ "event": "invite.created" }] }))
        .await
        .assert_status_success();

    hub.server
        .post("/invites")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({ "code": "giovedi-sera" }))
        .await
        .assert_status(StatusCode::CREATED);

    let created = events_of(&hub, "invite.created").await;
    assert_eq!(created.len(), 1);
    assert_eq!(created[0]["actor_pubkey"], hub.owner.public_key_hex());
    assert_eq!(created[0]["payload"]["code"], "giovedi-sera");

    let poll = || {
        let req = hub
            .server
            .get("/me/events")
            .authorization_bearer(&app_token);
        async move { req.await.json::<Vec<Value>>() }
    };
    assert!(
        poll().await.is_empty(),
        "a code admits whoever holds it: not for a program without invites.manage"
    );

    let inviters = role(&hub, "Inviti", &["invites.manage"], 10).await;
    give(&hub, &app.public_key_hex(), &inviters).await;
    let events = poll().await;
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0]["event"], "invite.created");
    assert_eq!(events[0]["payload"]["code"], "giovedi-sera");
}

#[tokio::test]
async fn the_activity_log_can_show_only_what_staff_did() {
    let hub = hub().await;
    let ch = channel(&hub).await;
    post(&hub, &hub.owner_token, &ch, "ciao").await;
    wait_for(&hub, "message.created").await;
    hub.server
        .post("/invites")
        .authorization_bearer(&hub.owner_token)
        .json(&json!({}))
        .await
        .assert_status(StatusCode::CREATED);

    let everything: Vec<String> = audit(&hub, "")
        .await
        .iter()
        .map(|e| e["event_type"].as_str().unwrap().to_string())
        .collect();
    assert!(everything.contains(&"message.created".to_string()));

    let staff: Vec<String> = audit(&hub, "staff_only=true")
        .await
        .iter()
        .map(|e| e["event_type"].as_str().unwrap().to_string())
        .collect();
    assert!(staff.contains(&"invite.created".to_string()), "{staff:?}");
    assert!(!staff.contains(&"message.created".to_string()), "{staff:?}");
    assert!(!staff.contains(&"member.joined".to_string()), "{staff:?}");
    assert!(staff
        .iter()
        .all(|t| wavvon_hub::apps::events::STAFF_EVENT_TYPES.contains(&t.as_str())));
}

#[tokio::test]
async fn the_lockdown_page_says_when_the_last_lockdown_was() {
    let hub = hub().await;
    let get = || {
        let req = hub
            .server
            .get("/admin/settings/lockdown")
            .authorization_bearer(&hub.owner_token);
        async move { req.await.json::<Value>() }
    };
    let put = |enabled: bool| {
        let req = hub
            .server
            .put("/admin/settings/lockdown")
            .authorization_bearer(&hub.owner_token)
            .json(&json!({
                "enabled": enabled, "freeze_minutes": 0,
                "raid_join_threshold": 0, "auto_lockdown": false,
            }));
        async move { req.await.assert_status_ok() }
    };

    let never = get().await;
    assert!(never["last_lockdown"].is_null(), "{never}");
    assert_eq!(never["enabled"], false);

    put(true).await;
    let holding = get().await;
    let started = holding["last_lockdown"]["started_at"].as_i64().unwrap();
    assert!(holding["last_lockdown"]["ended_at"].is_null(), "{holding}");

    put(false).await;
    let over = get().await;
    assert_eq!(over["last_lockdown"]["started_at"], started);
    assert!(over["last_lockdown"]["ended_at"].as_i64().unwrap() >= started);

    // The page's own permission is enough; the audit log's is not needed.
    let moderator = Identity::generate();
    let moderator_token = common::authenticate(&hub.server, &moderator).await;
    let settings = role(&hub, "Raid", &["moderation.settings"], 10).await;
    give(&hub, &moderator.public_key_hex(), &settings).await;
    let seen: Value = hub
        .server
        .get("/admin/settings/lockdown")
        .authorization_bearer(&moderator_token)
        .await
        .json();
    assert_eq!(seen["last_lockdown"]["started_at"], started);
    hub.server
        .get("/admin/audit-log")
        .authorization_bearer(&moderator_token)
        .await
        .assert_status(StatusCode::FORBIDDEN);
}
