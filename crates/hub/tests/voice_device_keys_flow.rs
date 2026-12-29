//! Voice on device keys (docs/docs/multi-device-dms-plan.md section 3): the
//! joining device's record rides inside `voice_join`, the hub checks it and
//! hands it to the room's peers, and key bundles are addressed by device.

use crate::device_keys_flow::{device, http_device_token, start_real_hub, Device, Owner, T0};
use futures_util::{SinkExt, StreamExt};
use serde_json::{json, Value};
use tokio_tungstenite::tungstenite::Message as TsMessage;

type Ws = (
    futures_util::stream::SplitSink<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
        TsMessage,
    >,
    futures_util::stream::SplitStream<
        tokio_tungstenite::WebSocketStream<
            tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
        >,
    >,
);

async fn connect(hub: &str, token: &str) -> Ws {
    let url = format!("{}/ws?token={token}", hub.replace("http://", "ws://"));
    let (ws, _) = tokio_tungstenite::connect_async(&url).await.unwrap();
    ws.split()
}

async fn send(ws: &mut Ws, v: Value) {
    ws.0.send(TsMessage::Text(v.to_string().into()))
        .await
        .unwrap();
}

async fn wait_for(ws: &mut Ws, want: &str) -> Value {
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            match ws.1.next().await {
                Some(Ok(TsMessage::Text(raw))) => {
                    let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                    if v["type"] == want {
                        return v;
                    }
                }
                Some(Ok(_)) => continue,
                other => panic!("socket ended before `{want}`: {other:?}"),
            }
        }
    })
    .await
    .unwrap_or_else(|_| panic!("`{want}` not received within 5s"))
}

async fn silent(ws: &mut Ws, unwanted: &str) -> bool {
    tokio::time::timeout(std::time::Duration::from_millis(600), async {
        loop {
            if let Some(Ok(TsMessage::Text(raw))) = ws.1.next().await {
                let v: Value = serde_json::from_str(&raw).unwrap_or(Value::Null);
                if v["type"] == unwanted {
                    return;
                }
            }
        }
    })
    .await
    .is_err()
}

struct Member {
    owner: Owner,
    token: String,
    device: Device,
    record: Value,
}

async fn member(hub: &str, label: &str) -> Member {
    let owner = Owner::new();
    let device = device(&owner, label);
    let token = http_device_token(hub, &device.signer, &device.cert, &owner.records()).await;
    let record = serde_json::to_value(device.record(&owner, T0)).unwrap();
    Member {
        owner,
        token,
        device,
        record,
    }
}

async fn voice_channel(hub: &str, token: &str) -> String {
    let ch: Value = reqwest::Client::new()
        .post(format!("{hub}/channels"))
        .bearer_auth(token)
        .json(&json!({ "name": "room", "channel_type": "voice" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    ch["id"].as_str().unwrap().to_string()
}

fn join(channel: &str, record: Option<&Value>) -> Value {
    let mut v = json!({ "type": "voice_join", "channel_id": channel });
    if let Some(r) = record {
        v["device_record"] = r.clone();
    }
    v
}

#[tokio::test]
async fn records_reach_the_peers_and_keys_are_addressed_by_device() {
    let (hub, _state, _g) = start_real_hub("voice-keys").await;
    let alice = member(&hub, "laptop").await;
    let bob = member(&hub, "phone").await;
    let channel = voice_channel(&hub, &alice.token).await;

    let mut alice_ws = connect(&hub, &alice.token).await;
    send(&mut alice_ws, join(&channel, Some(&alice.record))).await;
    wait_for(&mut alice_ws, "voice_joined").await;

    let mut bob_ws = connect(&hub, &bob.token).await;
    send(&mut bob_ws, join(&channel, Some(&bob.record))).await;
    let joined = wait_for(&mut bob_ws, "voice_joined").await;

    // Bob's roster carries Alice's record, so he needs no lookup.
    let alice_entry = joined["participants"]
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p["public_key"] == alice.owner.id)
        .expect("alice is in the roster");
    assert_eq!(alice_entry["device_record"], alice.record);

    // Alice learns of Bob's device both ways: the record, and the key request.
    let announced = loop {
        let v = wait_for(&mut alice_ws, "voice_participant_joined").await;
        if v["participant"]["public_key"] == bob.owner.id {
            break v;
        }
    };
    assert_eq!(announced["participant"]["device_record"], bob.record);
    let request = wait_for(&mut alice_ws, "voice_key_request").await;
    assert_eq!(request["new_device_id"], bob.device.device_id);

    // Alice wraps to Bob's device; the hub fills in her device id itself.
    send(
        &mut alice_ws,
        json!({
            "type": "voice_key_offer",
            "channel_id": channel,
            "bundles": [{
                "recipient_pubkey": bob.owner.id,
                "recipient_device_id": bob.device.device_id,
                "ciphertext_hex": "aa",
                "nonce_hex": "bb",
            }],
        }),
    )
    .await;
    let got = wait_for(&mut bob_ws, "voice_key_received").await;
    assert_eq!(got["sender_device_id"], alice.device.device_id);
    assert_eq!(got["recipient_device_id"], bob.device.device_id);
    assert_eq!(got["from_pubkey"], alice.owner.id);

    // A wrap for some other device of Bob's is dropped, not delivered.
    send(
        &mut alice_ws,
        json!({
            "type": "voice_key_offer",
            "channel_id": channel,
            "bundles": [{
                "recipient_pubkey": bob.owner.id,
                "recipient_device_id": "ff".repeat(16),
                "ciphertext_hex": "aa",
                "nonce_hex": "bb",
            }],
        }),
    )
    .await;
    assert!(silent(&mut bob_ws, "voice_key_received").await);
}

#[tokio::test]
async fn the_record_is_on_every_roster_a_client_can_learn_a_participant_from() {
    let (hub, _state, _g) = start_real_hub("voice-roster-keys").await;
    let alice = member(&hub, "laptop").await;
    let bob = member(&hub, "phone").await;
    let channel = voice_channel(&hub, &alice.token).await;

    let mut alice_ws = connect(&hub, &alice.token).await;
    send(&mut alice_ws, join(&channel, Some(&alice.record))).await;
    wait_for(&mut alice_ws, "voice_joined").await;
    let mut bob_ws = connect(&hub, &bob.token).await;
    send(&mut bob_ws, join(&channel, Some(&bob.record))).await;
    wait_for(&mut bob_ws, "voice_joined").await;

    let entry_of = |v: &Value, owner: &Owner| -> Value {
        v["participants"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["public_key"] == owner.id)
            .cloned()
            .expect("participant is listed")
    };

    let update = loop {
        let v = wait_for(&mut alice_ws, "voice_roster_update").await;
        if v["participants"].as_array().unwrap().len() == 2 {
            break v;
        }
    };
    assert_eq!(entry_of(&update, &bob.owner)["device_record"], bob.record);
    assert_eq!(
        entry_of(&update, &alice.owner)["device_record"],
        alice.record
    );

    let listed: Value = reqwest::Client::new()
        .get(format!("{hub}/voice/participants"))
        .bearer_auth(&alice.token)
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let room = serde_json::json!({ "participants": listed[&channel] });
    assert_eq!(entry_of(&room, &bob.owner)["device_record"], bob.record);
    assert_eq!(entry_of(&room, &alice.owner)["device_record"], alice.record);
}

#[tokio::test]
async fn a_keyless_join_is_allowed_but_has_nothing_to_wrap_to() {
    let (hub, _state, _g) = start_real_hub("voice-keyless").await;
    let alice = member(&hub, "laptop").await;
    let bob = member(&hub, "phone").await;
    let channel = voice_channel(&hub, &alice.token).await;

    let mut alice_ws = connect(&hub, &alice.token).await;
    send(&mut alice_ws, join(&channel, Some(&alice.record))).await;
    wait_for(&mut alice_ws, "voice_joined").await;

    let mut bob_ws = connect(&hub, &bob.token).await;
    send(&mut bob_ws, join(&channel, None)).await;
    wait_for(&mut bob_ws, "voice_joined").await;
    let request = wait_for(&mut alice_ws, "voice_key_request").await;
    assert!(request["new_device_id"].is_null());

    // Bob has no device to wrap from: his offer goes nowhere.
    send(
        &mut bob_ws,
        json!({
            "type": "voice_key_offer",
            "channel_id": channel,
            "bundles": [{
                "recipient_pubkey": alice.owner.id,
                "recipient_device_id": alice.device.device_id,
                "ciphertext_hex": "aa",
                "nonce_hex": "bb",
            }],
        }),
    )
    .await;
    assert!(silent(&mut alice_ws, "voice_key_received").await);
}

#[tokio::test]
async fn a_record_that_is_forged_foreign_or_gone_is_refused() {
    let (hub, state, _g) = start_real_hub("voice-refuse").await;
    let alice = member(&hub, "laptop").await;
    let bob = member(&hub, "phone").await;
    let channel = voice_channel(&hub, &alice.token).await;

    let mut ws = connect(&hub, &alice.token).await;

    let mut forged = alice.record.clone();
    forged["dh_pubkey_hex"] = json!("dd".repeat(32));
    send(&mut ws, join(&channel, Some(&forged))).await;
    assert_eq!(wait_for(&mut ws, "error").await["context"], "voice_join");

    // Someone else's perfectly valid record is not this session's.
    send(&mut ws, join(&channel, Some(&bob.record))).await;
    let refused = wait_for(&mut ws, "error").await;
    assert!(refused["message"]
        .as_str()
        .unwrap()
        .contains("does not belong"));

    // A retired device cannot join, as far as this hub knows.
    sqlx::query(
        "INSERT INTO device_retirements (identity_id, device_id, retired_at, retirement_json, registered_at)
         VALUES ($1, $2, 0, '{}', 0)",
    )
    .bind(alice.record["identity_id"].as_str().unwrap())
    .bind(&alice.device.device_id)
    .execute(&state.db)
    .await
    .unwrap();
    send(&mut ws, join(&channel, Some(&alice.record))).await;
    let gone = wait_for(&mut ws, "error").await;
    assert!(gone["message"].as_str().unwrap().contains("retired"));

    // And none of the refusals seated anyone.
    assert!(state.voice_device_records.read().await.is_empty());
    assert!(state.voice_channels.read().await.is_empty());
}
