//! The v3 DM envelope on the hub (docs/docs/multi-device-dms.md §5-§6): one
//! row per message, the sender's `message_id` as its id, a device-set check
//! that answers 409 `devices_changed`, and a copy of the message to the
//! sender's other home hubs.

use axum::http::StatusCode;
use serde_json::{json, Value};
use wavvon_hub::routes::dm_models::ConversationResponse;
use wavvon_identity::dm::generate_device_id;
use wavvon_identity::{dm_v3_signing_bytes, DmSlot, Identity};

use crate::common;
use crate::device_keys_flow::{device, join_and_link, put, same_key, Device};

fn slot(device_id: &str) -> DmSlot {
    DmSlot {
        device_id: device_id.to_string(),
        dh_pubkey_hex: "aa".repeat(32),
        message_index: 0,
        prev_count: 0,
        key_ct_hex: "bb".repeat(48),
    }
}

/// A v3 envelope signed by `sender` (subkey 0, no cert) from `sender_device`.
fn envelope(conv: &str, sender: &Identity, sender_device: &str, slots: &[&str]) -> Value {
    let message_id = uuid::Uuid::new_v4().to_string();
    let slots: Vec<DmSlot> = slots.iter().map(|d| slot(d)).collect();
    let nonce = "01".repeat(12);
    let ct = "cc".repeat(20);
    let sb = dm_v3_signing_bytes(conv, &message_id, sender_device, &nonce, &ct, &slots);
    json!({
        "v": 3,
        "conv_id": conv,
        "message_id": message_id,
        "sender_pubkey": sender.public_key_hex(),
        "sender_device_id": sender_device,
        "body_nonce_hex": nonce,
        "body_ct_hex": ct,
        "slots": slots,
        "signature_hex": hex::encode(sender.sign(&sb).to_bytes()),
    })
}

struct Pair {
    server: common::TestHarness,
    alice: Identity,
    bob: Identity,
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
    let alice = Identity::generate();
    let bob = Identity::generate();
    let (alice_master, alice_token) = join_and_link(&server, &alice).await;
    let (bob_master, bob_token) = join_and_link(&server, &bob).await;
    let alice_laptop = device(&alice_master, same_key(&alice), "laptop");
    let alice_phone = device(&alice_master, same_key(&alice), "phone");
    let bob_phone = device(&bob_master, same_key(&bob), "phone");
    for (m, d) in [
        (&alice_master, &alice_laptop),
        (&alice_master, &alice_phone),
        (&bob_master, &bob_phone),
    ] {
        put(&server, m, &d.record(m, crate::device_keys_flow::T0), None)
            .await
            .assert_status_ok();
    }
    let resp = server
        .post("/conversations")
        .authorization_bearer(&alice_token)
        .json(&json!({ "members": [bob.public_key_hex()] }))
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
        let master = self.bob.master().unwrap();
        let laptop = device(&master, same_key(&self.bob), "laptop");
        put(
            &self.server,
            &master,
            &laptop.record(&master, crate::device_keys_flow::T0),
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
        &p.alice_laptop.device_id,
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

    // The same id twice is refused, not stored twice.
    p.send(&env).await.assert_status(StatusCode::CONFLICT);
}

#[tokio::test]
async fn a_slot_for_a_device_the_hub_has_not_met_is_accepted() {
    let p = pair().await;
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop.device_id,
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
        &p.alice_laptop.device_id,
        &[&p.alice_phone.device_id],
    );
    let resp = p.send(&no_bob).await;
    resp.assert_status(StatusCode::CONFLICT);
    let body: Value = serde_json::from_str(&resp.text()).unwrap();
    assert_eq!(body["error"], "devices_changed");
    let masters = body["masters"].as_object().unwrap();
    assert_eq!(masters.len(), 2, "the sender's and the recipient's lists");
    let bob_master = p
        .bob_phone
        .record(&p.alice.master().unwrap(), 0)
        .master_pubkey;
    let _ = bob_master;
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
        &p.alice_laptop.device_id,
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
async fn a_blocked_device_left_out_does_not_stop_the_send_to_the_others() {
    // Wavvon-server#656: one of Bob's two devices is blocked, so Alice seals
    // for the other and names the blocked one as left out.
    let p = pair().await;
    let blocked = p.bob_laptop().await;
    let env = envelope(
        &p.conv,
        &p.alice,
        &p.alice_laptop.device_id,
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
        &p.alice_laptop.device_id,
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
            &p.alice_laptop.device_id,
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
            &p.alice_laptop.device_id,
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

    let stranger = Identity::generate();
    let mut as_alice = envelope(
        &p.conv,
        &stranger,
        &p.alice_laptop.device_id,
        &[&p.alice_phone.device_id, &p.bob_phone.device_id],
    );
    as_alice["sender_pubkey"] = json!(p.alice.public_key_hex());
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
    use crate::device_keys_flow::{cert, http_token, start_real_hub, T0};
    let (hub_a, state_a, _ga) = start_real_hub("hub-a").await;
    let (hub_b, state_b, _gb) = start_real_hub("hub-b").await;
    let client = reqwest::Client::new();

    let alice = Identity::generate();
    let bob = Identity::generate();
    let master = alice.master().unwrap();
    let hubs = vec![hub_a.clone(), hub_b.clone()];
    for hub in [&hub_a, &hub_b] {
        let token = http_token(hub, &alice).await;
        client
            .post(format!(
                "{hub}/identity/{}/devices",
                master.public_key_hex()
            ))
            .bearer_auth(&token)
            .json(&cert(&master, &alice.public_key_hex(), "d"))
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
        let sb =
            wavvon_identity::HomeHubList::signing_bytes(&master.public_key_hex(), &hubs, T0, 1);
        client
            .post(format!(
                "{hub}/identity/{}/designation",
                master.public_key_hex()
            ))
            .json(&wavvon_identity::HomeHubList {
                master_pubkey: master.public_key_hex(),
                hubs: hubs.clone(),
                issued_at: T0,
                sequence: 1,
                signature: hex::encode(master.sign(&sb).to_bytes()),
            })
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }
    let alice_token = http_token(&hub_a, &alice).await;
    http_token(&hub_a, &bob).await;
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

    let device_id = generate_device_id();
    let env = envelope(&conv.id, &alice, &device_id, &[&generate_device_id()]);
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

    let alice_token_b = http_token(&hub_b, &alice).await;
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
