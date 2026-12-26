//! The v3 DM envelope on the hub (docs/docs/multi-device-dms.md §5-§6): one
//! row per message, the sender's `message_id` as its id, a device-set check
//! that answers 409 `devices_changed`, and a copy of the message to the
//! sender's other home hubs.

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::dm_models::ConversationResponse;
use wavvon_identity::dm::generate_device_id;
use wavvon_identity::{dm_v3_signing_bytes, DmSlot};

use crate::common;
use crate::device_keys_flow::{device, join_and_link, put, Device, Owner};

fn slot(device_id: &str) -> DmSlot {
    DmSlot {
        device_id: device_id.to_string(),
        dh_pubkey_hex: "aa".repeat(32),
        message_index: 0,
        prev_count: 0,
        key_ct_hex: "bb".repeat(48),
    }
}

/// A v3 envelope from `sender`, signed by one of its devices with the cert
/// that chains the device key to the identity.
fn envelope(conv: &str, sender: &Owner, from: &Device, slots: &[&str]) -> Value {
    let message_id = uuid::Uuid::new_v4().to_string();
    let slots: Vec<DmSlot> = slots.iter().map(|d| slot(d)).collect();
    let nonce = "01".repeat(12);
    let ct = "cc".repeat(20);
    let sb = dm_v3_signing_bytes(conv, &message_id, &from.device_id, &nonce, &ct, &slots);
    json!({
        "v": 3,
        "conv_id": conv,
        "message_id": message_id,
        "sender_pubkey": sender.id,
        "sender_device_id": from.device_id,
        "signer_cert": from.cert,
        "body_nonce_hex": nonce,
        "body_ct_hex": ct,
        "slots": slots,
        "signature_hex": hex::encode(from.signer.sign(&sb).to_bytes()),
    })
}

struct Pair {
    server: common::TestHarness,
    alice: Owner,
    bob: Owner,
    alice_token: String,
    bob_token: String,
    alice_laptop: Device,
    alice_phone: Device,
    bob_phone: Device,
    conv: String,
}

/// Alice has two devices and Bob one, all published here, and a conversation.
async fn pair() -> Pair {
    let server = common::setup().await;
    let (alice, alice_token) = join_and_link(&server).await;
    let (bob, bob_token) = join_and_link(&server).await;
    let alice_laptop = device(&alice, "laptop");
    let alice_phone = device(&alice, "phone");
    let bob_phone = device(&bob, "phone");
    for (m, d) in [
        (&alice, &alice_laptop),
        (&alice, &alice_phone),
        (&bob, &bob_phone),
    ] {
        put(&server, m, &d.record(m, crate::device_keys_flow::T0), None)
            .await
            .assert_status_ok();
    }
    common::home_here(
        &server.state().db,
        "http://here.test",
        &[&alice.id, &bob.id],
    )
    .await;
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.id] }))
        .await;
    resp.assert_status(StatusCode::CREATED);
    let conv: ConversationResponse = resp.json();
    Pair {
        server,
        alice,
        bob,
        alice_token,
        bob_token,
        alice_laptop,
        alice_phone,
        bob_phone,
        conv: conv.id,
    }
}

impl Pair {
    async fn send(&self, env: &Value) -> wavvon_test_server::TestResponse {
        self.server
            .post(&format!("/conversations/{}/messages", self.conv))
            .authorization_bearer(&self.alice_token)
            .json(&json!({ "encrypted_envelope": env }))
            .await
    }

    async fn send_leaving_out(
        &self,
        env: &Value,
        left_out: &[&str],
    ) -> wavvon_test_server::TestResponse {
        self.server
            .post(&format!("/conversations/{}/messages", self.conv))
            .authorization_bearer(&self.alice_token)
            .json(&json!({ "encrypted_envelope": env, "left_out_devices": left_out }))
            .await
    }

    /// A second device of Bob's, published here.
    async fn bob_laptop(&self) -> Device {
        let laptop = device(&self.bob, "laptop");
        put(
            &self.server,
            &self.bob,
            &laptop.record(&self.bob, crate::device_keys_flow::T0),
            None,
        )
        .await
        .assert_status_ok();
        laptop
    }
}

#[tokio::test]
async fn a_message_covering_every_device_is_stored_once_under_the_senders_id() {
    let p = pair().await;
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id, &p.bob_phone.device_id],
    );
    let resp = p.send(&env).await;
    resp.assert_status(StatusCode::CREATED);
    let sent: Value = resp.json();
    assert_eq!(sent["id"], env["message_id"]);

    // Every device reads the same row and opens its own slot.
    let read = p
        .server
        .get(&format!("/conversations/{}/messages", p.conv))
        .authorization_bearer(&p.bob_token)
        .await;
    let rows: Value = read.json();
    assert_eq!(rows.as_array().unwrap().len(), 1);
    assert_eq!(
        rows[0]["encrypted_envelope"]["slots"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert_eq!(rows[0]["id"], env["message_id"]);

    // Sent again after a lost answer, it is the message already stored.
    let again = p.send(&env).await;
    again.assert_status(StatusCode::CREATED);
    let again: Value = again.json();
    assert_eq!(again["id"], sent["id"]);
    assert_eq!(again["encrypted_envelope"], sent["encrypted_envelope"]);
    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_messages")
        .fetch_one(&p.server.state().db)
        .await
        .unwrap();
    assert_eq!(count, 1);
}

#[tokio::test]
async fn a_slot_for_a_device_the_hub_has_not_met_is_accepted() {
    let p = pair().await;
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[
            &p.alice_phone.device_id,
            &p.bob_phone.device_id,
            &generate_device_id(),
        ],
    );
    p.send(&env).await.assert_status(StatusCode::CREATED);
}

#[tokio::test]
async fn a_missing_slot_is_a_409_carrying_the_current_lists() {
    let p = pair().await;

    // Bob's phone is missing.
    let no_bob = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id],
    );
    let resp = p.send(&no_bob).await;
    resp.assert_status(StatusCode::CONFLICT);
    let body: Value = serde_json::from_str(&resp.text()).unwrap();
    assert_eq!(body["error"], "devices_changed");
    let masters = body["masters"].as_object().unwrap();
    assert_eq!(masters.len(), 2, "the sender's and the recipient's lists");
    let device_ids: Vec<&str> = masters
        .values()
        .flat_map(|l| l["devices"].as_array().unwrap())
        .map(|d| d["record"]["device_id"].as_str().unwrap())
        .collect();
    assert!(device_ids.contains(&p.bob_phone.device_id.as_str()));
    assert!(device_ids.contains(&p.alice_phone.device_id.as_str()));

    // The sender's other device is missing.
    let no_sibling = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.bob_phone.device_id],
    );
    p.send(&no_sibling)
        .await
        .assert_status(StatusCode::CONFLICT);

    // Nothing was stored by either refusal.
    let rows: Value = p
        .server
        .get(&format!("/conversations/{}/messages", p.conv))
        .authorization_bearer(&p.bob_token)
        .await
        .json();
    assert!(rows.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_device_cut_off_by_the_recipients_chain_needs_no_slot() {
    let p = pair().await;
    // Bob's identity moves on without his phone, as after a recovery.
    let mut bob = p.bob.transfer();
    bob.anchor(vec![]);
    p.server
        .post(&format!("/identity/{}/control", bob.id))
        .json(&bob.records())
        .await
        .assert_status_ok();
    let tablet = device(&bob, "tablet");
    put(
        &p.server,
        &bob,
        &tablet.record(&bob, crate::device_keys_flow::T0),
        None,
    )
    .await
    .assert_status_ok();

    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id, &tablet.device_id],
    );
    p.send(&env).await.assert_status(StatusCode::CREATED);
}

/// The lists of two people with many devices are longer than the refusal
/// bodies read for a code: they must reach the client whole.
#[tokio::test]
async fn a_long_409_keeps_its_body() {
    let p = pair().await;
    for i in 0..30 {
        let d = device(&p.bob, &format!("device {i}"));
        put(
            &p.server,
            &p.bob,
            &d.record(&p.bob, crate::device_keys_flow::T0),
            None,
        )
        .await
        .assert_status_ok();
    }
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id],
    );
    let resp = p.send(&env).await;
    resp.assert_status(StatusCode::CONFLICT);
    let text = resp.text();
    assert!(
        text.len() > 16 * 1024,
        "the case under test: {}",
        text.len()
    );
    let body: Value = serde_json::from_str(&text).unwrap();
    assert_eq!(body["error"], "devices_changed");
}

#[tokio::test]
async fn a_blocked_device_left_out_does_not_stop_the_send_to_the_others() {
    // Wavvon-server#656: one of Bob's two devices is blocked, so Alice seals
    // for the other and names the blocked one as left out.
    let p = pair().await;
    let blocked = p.bob_laptop().await;
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id, &p.bob_phone.device_id],
    );
    p.send_leaving_out(&env, &[&blocked.device_id])
        .await
        .assert_status(StatusCode::CREATED);

    // The message reaches Bob with a slot for the device that is not blocked.
    let rows: Value = p
        .server
        .get(&format!("/conversations/{}/messages", p.conv))
        .authorization_bearer(&p.bob_token)
        .await
        .json();
    let rows = rows.as_array().unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0]["id"], env["message_id"]);
    let slots: Vec<&str> = rows[0]["encrypted_envelope"]["slots"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["device_id"].as_str().unwrap())
        .collect();
    assert!(slots.contains(&p.bob_phone.device_id.as_str()));
    assert!(!slots.contains(&blocked.device_id.as_str()));
}

#[tokio::test]
async fn a_live_device_neither_slotted_nor_left_out_is_still_a_409() {
    let p = pair().await;
    let blocked = p.bob_laptop().await;
    // Bob's phone has no slot and is not listed.
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop,
        &[&p.alice_phone.device_id],
    );
    let resp = p.send_leaving_out(&env, &[&blocked.device_id]).await;
    resp.assert_status(StatusCode::CONFLICT);
    let body: Value = serde_json::from_str(&resp.text()).unwrap();
    assert_eq!(body["error"], "devices_changed");
}

#[tokio::test]
async fn a_bad_left_out_list_is_a_400() {
    let p = pair().await;
    let blocked = p.bob_laptop().await;
    let env = || {
        envelope(
            &p.conv,
            &p.alice,
            &p.alice_laptop,
            &[&p.alice_phone.device_id, &p.bob_phone.device_id],
        )
    };
    let unknown = generate_device_id();
    let cases: Vec<Vec<&str>> = vec![
        // Not a live device of either member, and the hub knows both lists.
        vec![&blocked.device_id, &unknown],
        vec!["not-a-device-id"],
        vec![&blocked.device_id, &blocked.device_id],
        // A device cannot be both slotted and left out.
        vec![&p.bob_phone.device_id],
    ];
    for left_out in cases {
        p.send_leaving_out(&env(), &left_out)
            .await
            .assert_status(StatusCode::BAD_REQUEST);
    }
    let rows: Value = p
        .server
        .get(&format!("/conversations/{}/messages", p.conv))
        .authorization_bearer(&p.bob_token)
        .await
        .json();
    assert!(rows.as_array().unwrap().is_empty());
}

#[tokio::test]
async fn a_malformed_or_forged_envelope_is_refused() {
    let p = pair().await;
    let good = || {
        envelope(
            &p.conv,
            &p.alice,
            &p.alice_laptop,
            &[&p.alice_phone.device_id, &p.bob_phone.device_id],
        )
    };

    let mut v2 = good();
    v2["v"] = json!(2);
    p.send(&v2).await.assert_status(StatusCode::BAD_REQUEST);

    let mut elsewhere = good();
    elsewhere["conv_id"] = json!("another-conversation");
    p.send(&elsewhere)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let mut not_uuid = good();
    not_uuid["message_id"] = json!("not-a-uuid");
    p.send(&not_uuid)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let mut twice = good();
    let dup = twice["slots"][0].clone();
    twice["slots"].as_array_mut().unwrap().push(dup);
    p.send(&twice).await.assert_status(StatusCode::BAD_REQUEST);

    let mut empty = good();
    empty["slots"] = json!([]);
    p.send(&empty).await.assert_status(StatusCode::BAD_REQUEST);

    let mut tampered = good();
    tampered["body_ct_hex"] = json!("dd".repeat(20));
    p.send(&tampered)
        .await
        .assert_status(StatusCode::BAD_REQUEST);

    let stranger = Owner::new();
    let stranger_device = device(&stranger, "x");
    let mut as_alice = envelope(
        &p.conv,
        &stranger,
        &stranger_device,
        &[&p.alice_phone.device_id, &p.bob_phone.device_id],
    );
    as_alice["sender_pubkey"] = json!(p.alice.id);
    p.send(&as_alice)
        .await
        .assert_status(StatusCode::BAD_REQUEST);
}

#[tokio::test]
async fn the_hub_advertises_dms_devices() {
    let server = common::setup().await;
    let info: Value = server.get("/info").await.json();
    assert!(info["capabilities"]
        .as_array()
        .unwrap()
        .iter()
        .any(|c| c == "dms.devices"));
}

/// The sender's own other home hub gets the message too, so a device of theirs
/// reading from it sees what a sibling sent. One hop: the copy is not copied.
#[tokio::test]
async fn the_accepting_hub_mirrors_a_message_to_the_senders_other_home_hubs() {
    use crate::device_keys_flow::{
        http_device_token, http_token, join_and_designate, start_real_hub,
    };
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let alice = Owner::new();
    let bob = wavvon_identity::Identity::generate();
    let hubs = vec![hub_a.clone(), hub_b.clone()];
    for hub in [&hub_a, &hub_b] {
        join_and_designate(hub, &alice, &hubs).await;
    }
    let alice_laptop = device(&alice, "laptop");
    let alice_token = http_device_token(
        &hub_a,
        &alice_laptop.signer,
        &alice_laptop.cert,
        &alice.records(),
    )
    .await;
    http_token(&hub_a, &bob).await;
    common::home_here(&state_a.db, &hub_a, &[&bob.public_key_hex()]).await;
    let conv: ConversationResponse = client
        .post(format!("{hub_a}/conversations"))
        .bearer_auth(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();

    let env = envelope(&conv.id, &alice, &alice_laptop, &[&generate_device_id()]);
    let resp = client
        .post(format!("{hub_a}/conversations/{}/messages", conv.id))
        .bearer_auth(&alice_token)
        .json(&json!({ "encrypted_envelope": env }))
        .send()
        .await
        .unwrap();
    assert_eq!(resp.status(), reqwest::StatusCode::CREATED);

    let queued: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM dm_outbox WHERE message_id = $1 AND recipient_hub_url = $2 AND mirror",
    )
    .bind(env["message_id"].as_str().unwrap())
    .bind(&hub_b)
    .fetch_one(&state_a.db)
    .await
    .unwrap();
    assert_eq!(queued, 1, "a mirror row for the sender's other home hub");

    // B was down long enough for the backoff to push the next attempt hours
    // out. Once B answers again the row is due at once (#703).
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query("UPDATE dm_outbox SET next_attempt_at = $1, attempts = 5")
        .bind(now + 6 * 3600)
        .execute(&state_a.db)
        .await
        .unwrap();
    wavvon_hub::dm_worker::wake_waiting_hubs(&state_a, now)
        .await
        .unwrap();
    let due: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM dm_outbox WHERE recipient_hub_url = $1 AND next_attempt_at <= $2",
    )
    .bind(&hub_b)
    .bind(now)
    .fetch_one(&state_a.db)
    .await
    .unwrap();
    assert_eq!(due, 1, "a hub that is back is due now");

    let alice_token_b = http_device_token(
        &hub_b,
        &alice_laptop.signer,
        &alice_laptop.cert,
        &alice.records(),
    )
    .await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    let rows = loop {
        wavvon_hub::dm_worker::tick(&state_a).await.unwrap();
        let rows: Value = client
            .get(format!("{hub_b}/conversations/{}/messages", conv.id))
            .bearer_auth(&alice_token_b)
            .send()
            .await
            .unwrap()
            .json()
            .await
            .unwrap_or(Value::Null);
        if rows.as_array().is_some_and(|a| !a.is_empty()) {
            break rows;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the copy never arrived"
        );
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    };
    assert_eq!(rows[0]["id"], env["message_id"]);
    assert_eq!(
        rows[0]["encrypted_envelope"]["slots"]
            .as_array()
            .unwrap()
            .len(),
        1
    );

    let onward: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM dm_outbox")
        .fetch_one(&state_b.db)
        .await
        .unwrap();
    assert_eq!(onward, 0, "a copy is one hop");
}
