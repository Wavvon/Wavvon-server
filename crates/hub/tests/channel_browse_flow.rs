//! Channel browse (channel-browse.md): what a hub shows a newcomer, what each
//! member chooses to show, the survey's part in both, and what a hidden
//! channel still notifies.

use std::time::Duration;

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::chat_models::ChannelResponse;
use wavvon_hub::routes::me::MeResponse;
use wavvon_hub::routes::role_models::RoleResponse;
use wavvon_identity::Identity;

use crate::common;

async fn create(server: &common::TestHarness, token: &str, body: Value) -> ChannelResponse {
    let resp = server
        .post("/channels")
        .authorization_bearer(token)
        .json(&body)
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    resp.json()
}

async fn channels(server: &common::TestHarness, token: &str) -> Vec<ChannelResponse> {
    server
        .get("/channels")
        .authorization_bearer(token)
        .await
        .json()
}

async fn shown(server: &common::TestHarness, token: &str, id: &str) -> Option<bool> {
    channels(server, token)
        .await
        .into_iter()
        .find(|c| c.id == id)
        .map(|c| c.shown)
}

async fn set_shown(server: &common::TestHarness, token: &str, id: &str, on: bool) -> StatusCode {
    server
        .put(&format!("/channels/{id}/visibility"))
        .authorization_bearer(token)
        .json(&json!({ "shown": on }))
        .await
        .status_code()
}

async fn role(server: &common::TestHarness, token: &str, name: &str) -> RoleResponse {
    server
        .post("/roles")
        .authorization_bearer(token)
        .json(&json!({ "name": name, "permissions": [], "priority": 10 }))
        .await
        .json()
}

async fn role_ids(server: &common::TestHarness, token: &str) -> Vec<String> {
    let me: MeResponse = server.get("/me").authorization_bearer(token).await.json();
    me.roles.into_iter().map(|r| r.id).collect()
}

#[tokio::test]
async fn a_channel_follows_its_category_until_the_member_chooses() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;

    let games = create(
        &server,
        &owner,
        json!({ "name": "games", "is_category": true, "default_shown": false }),
    )
    .await;
    let lfg = create(
        &server,
        &owner,
        json!({ "name": "lfg", "parent_id": games.id }),
    )
    .await;
    let general = create(&server, &owner, json!({ "name": "general" })).await;
    assert_eq!(
        lfg.default_shown, None,
        "a channel inherits unless it sets its own"
    );

    let list = channels(&server, &member).await;
    let get = |id: &str| list.iter().find(|c| c.id == id).unwrap();
    assert_eq!(get(&games.id).default_shown, Some(false));
    assert!(!get(&lfg.id).shown, "an opt-in category hides its channels");
    assert!(get(&general.id).shown, "everything is shown by default");

    assert_eq!(
        set_shown(&server, &member, &lfg.id, true).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(shown(&server, &member, &lfg.id).await, Some(true));
    assert_eq!(
        set_shown(&server, &member, &general.id, false).await,
        StatusCode::NO_CONTENT
    );
    assert_eq!(shown(&server, &member, &general.id).await, Some(false));

    // Back to the default, and a later default change follows through.
    server
        .delete(&format!("/channels/{}/visibility", lfg.id))
        .authorization_bearer(&member)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(shown(&server, &member, &lfg.id).await, Some(false));
    server
        .patch(&format!("/channels/{}", lfg.id))
        .authorization_bearer(&owner)
        .json(&json!({ "default_shown": true }))
        .await
        .assert_status_ok();
    assert_eq!(shown(&server, &member, &lfg.id).await, Some(true));
    server
        .patch(&format!("/channels/{}", lfg.id))
        .authorization_bearer(&owner)
        .json(&json!({ "default_shown": null }))
        .await
        .assert_status_ok();
    assert_eq!(shown(&server, &member, &lfg.id).await, Some(false));

    // Choosing for someone else's hub is not the member's to do.
    let refused = server
        .patch(&format!("/channels/{}", general.id))
        .authorization_bearer(&member)
        .json(&json!({ "default_shown": false }))
        .await;
    assert_eq!(refused.status_code(), StatusCode::FORBIDDEN);
    // A category has nothing to inherit from, and is shown through its channels.
    server
        .patch(&format!("/channels/{}", games.id))
        .authorization_bearer(&owner)
        .json(&json!({ "default_shown": null }))
        .await
        .assert_status(StatusCode::BAD_REQUEST);
    assert_eq!(
        set_shown(&server, &member, &games.id, true).await,
        StatusCode::BAD_REQUEST
    );
}

#[tokio::test]
async fn a_locked_channel_appears_nowhere_and_takes_no_choice() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;

    let staff = create(&server, &owner, json!({ "name": "staff" })).await;
    let quiet = create(
        &server,
        &owner,
        json!({ "name": "quiet", "default_shown": false }),
    )
    .await;
    server
        .put(&format!(
            "/channels/{}/permissions/builtin-everyone",
            staff.id
        ))
        .authorization_bearer(&owner)
        .json(&json!({ "allow": [], "deny": ["messages.read", "voice.join"] }))
        .await
        .assert_status_ok();
    for (id, text) in [
        (&staff.id, "staff only"),
        (&quiet.id, "hidden but readable"),
    ] {
        let sent = server
            .post(&format!("/channels/{id}/messages"))
            .authorization_bearer(&owner)
            .json(&json!({ "content": text }))
            .await;
        assert!(sent.status_code().is_success(), "{}", sent.text());
    }

    // Unreadable and nonexistent answer alike: the route does not confirm a name.
    assert_eq!(
        set_shown(&server, &member, &staff.id, true).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        set_shown(&server, &member, "no-such-channel", true).await,
        StatusCode::NOT_FOUND
    );

    let unread: Vec<Value> = server
        .get("/channels/unread")
        .authorization_bearer(&member)
        .await
        .json();
    assert!(
        !unread.iter().any(|u| u["channel_id"] == staff.id.as_str()),
        "a locked channel's activity is the hub's to keep"
    );
    let q = unread
        .iter()
        .find(|u| u["channel_id"] == quiet.id.as_str())
        .expect("a hidden channel is still reported");
    assert_eq!(q["shown"], false);
    assert_eq!(q["unread_count"], 1);
}

fn browse_survey(id: &str, a: &str, b: &str, ra: &str, rb: &str) -> Value {
    json!({
        "id": id,
        "enabled": true,
        "questions": [
            {
                "id": "q1",
                "prompt": "What do you play?",
                "kind": "choice",
                "required": true,
                "display_order": 1,
                "choices": [
                    { "id": "c-a", "label": "A", "display_order": 1, "role_ids": [ra], "channel_ids": [a] },
                    { "id": "c-b", "label": "B", "display_order": 2, "role_ids": [rb], "channel_ids": [b] },
                ]
            },
            {
                "id": "q2",
                "prompt": "Anything else?",
                "kind": "text",
                "required": false,
                "display_order": 2,
            }
        ]
    })
}

async fn submit(
    server: &common::TestHarness,
    token: &str,
    survey: &str,
    choice: &str,
    text: Option<&str>,
) -> Value {
    let mut answers = vec![json!({ "question_id": "q1", "choice_id": choice })];
    if let Some(t) = text {
        answers.push(json!({ "question_id": "q2", "text_answer": t }));
    }
    let resp = server
        .post("/survey/submit")
        .authorization_bearer(token)
        .json(&json!({ "survey_id": survey, "answers": answers }))
        .await;
    assert!(resp.status_code().is_success(), "{}", resp.text());
    resp.json()
}

#[tokio::test]
async fn the_survey_shows_channels_and_answering_again_reconciles() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member_id = Identity::generate();
    let member = common::authenticate(&server, &member_id).await;

    let a = create(
        &server,
        &owner,
        json!({ "name": "minecraft", "default_shown": false }),
    )
    .await;
    let b = create(
        &server,
        &owner,
        json!({ "name": "chess", "default_shown": false }),
    )
    .await;
    let ra = role(&server, &owner, "Miner").await;
    let rb = role(&server, &owner, "Chess player").await;
    server
        .put("/admin/survey")
        .authorization_bearer(&owner)
        .json(&browse_survey("s-browse", &a.id, &b.id, &ra.id, &rb.id))
        .await
        .assert_status_ok();
    let admin: Value = server
        .get("/admin/survey")
        .authorization_bearer(&owner)
        .await
        .json();
    assert_eq!(
        admin["questions"][0]["choices"][0]["channel_ids"],
        json!([a.id])
    );

    // Chess player is given by hand before any answer maps it.
    server
        .put(&format!(
            "/users/{}/roles/{}",
            member_id.public_key_hex(),
            rb.id
        ))
        .authorization_bearer(&owner)
        .await
        .assert_status_ok();
    // The member's own choice on chess outlives any survey answer.
    assert_eq!(
        set_shown(&server, &member, &b.id, false).await,
        StatusCode::NO_CONTENT
    );

    submit(&server, &member, "s-browse", "c-a", None).await;
    assert_eq!(shown(&server, &member, &a.id).await, Some(true));
    assert!(role_ids(&server, &member).await.contains(&ra.id));

    let again = submit(&server, &member, "s-browse", "c-b", None).await;
    assert_eq!(again["next_state"], "approved");
    assert_eq!(
        shown(&server, &member, &a.id).await,
        Some(false),
        "the old answer's channel goes"
    );
    assert_eq!(
        shown(&server, &member, &b.id).await,
        Some(false),
        "the member's own choice stays"
    );
    let held = role_ids(&server, &member).await;
    assert!(
        !held.contains(&ra.id),
        "a role the old answer granted is taken back"
    );
    assert!(held.contains(&rb.id));

    submit(&server, &member, "s-browse", "c-a", None).await;
    let held = role_ids(&server, &member).await;
    assert!(
        held.contains(&rb.id),
        "a role given by hand is never taken back by the survey"
    );
    assert!(held.contains(&ra.id));

    // Free text earns nothing and decides nothing: the choice still shows
    // its channels and gives its roles, and the member stays in.
    let text = submit(
        &server,
        &member,
        "s-browse",
        "c-b",
        Some("I also run tournaments"),
    )
    .await;
    assert_eq!(text["next_state"], "approved");
    assert_eq!(shown(&server, &member, &a.id).await, Some(false));
    let held = role_ids(&server, &member).await;
    assert!(
        !held.contains(&ra.id),
        "roles follow the choice even beside free text"
    );
    assert!(held.contains(&rb.id));
    server
        .get("/channels")
        .authorization_bearer(&member)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn an_application_and_a_category_take_no_channel_mapping() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let cat = create(
        &server,
        &owner,
        json!({ "name": "cat", "is_category": true }),
    )
    .await;
    let chan = create(&server, &owner, json!({ "name": "c" })).await;
    let r = role(&server, &owner, "R").await;

    let mut onto_category = browse_survey("s-cat", &cat.id, &chan.id, &r.id, &r.id);
    onto_category["id"] = json!("s-cat");
    server
        .put("/admin/survey")
        .authorization_bearer(&owner)
        .json(&onto_category)
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);

    let application = json!({
        "id": "app-1",
        "enabled": true,
        "questions": [{
            "id": "q1", "prompt": "Why?", "kind": "choice", "required": true, "display_order": 1,
            "choices": [{ "id": "c1", "label": "Fun", "display_order": 1, "channel_ids": [chan.id] }]
        }]
    });
    server
        .put("/admin/application")
        .authorization_bearer(&owner)
        .json(&application)
        .await
        .assert_status(StatusCode::UNPROCESSABLE_ENTITY);
}

async fn inbox(server: &common::TestHarness, token: &str, want: usize) -> Vec<Value> {
    for _ in 0..50 {
        let list: Vec<Value> = server
            .get("/notifications")
            .authorization_bearer(token)
            .await
            .json();
        if list.len() >= want {
            return list;
        }
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
    panic!("expected {want} notifications");
}

#[tokio::test]
async fn a_hidden_channel_pings_only_for_the_member_themselves() {
    let server = common::setup().await;
    let owner = common::authenticate(&server, &Identity::generate()).await;
    let member = common::authenticate(&server, &Identity::generate()).await;
    server
        .patch("/me")
        .authorization_bearer(&member)
        .json(&json!({ "display_name": "Bob" }))
        .await
        .assert_status_ok();
    let hidden = create(&server, &owner, json!({ "name": "offtopic" })).await;
    assert_eq!(
        set_shown(&server, &member, &hidden.id, false).await,
        StatusCode::NO_CONTENT
    );

    // The owner holds messages.mention_everyone. The direct mention comes
    // last, so once it arrives the @everyone fan-out has had its turn.
    for text in ["@everyone party", "@bob you in?"] {
        let sent = server
            .post(&format!("/channels/{}/messages", hidden.id))
            .authorization_bearer(&owner)
            .json(&json!({ "content": text }))
            .await;
        assert!(sent.status_code().is_success(), "{}", sent.text());
    }
    let list = inbox(&server, &member, 1).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let list = if list.len() == 1 {
        inbox(&server, &member, 1).await
    } else {
        list
    };
    let kinds: Vec<&str> = list.iter().filter_map(|n| n["kind"].as_str()).collect();
    assert_eq!(kinds, ["mention"], "{list:?}");
}
