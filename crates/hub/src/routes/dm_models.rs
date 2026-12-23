use crate::routes::chat_models::Attachment;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use wavvon_identity::{DmEnvelopeV3, SubkeyCert};

#[derive(Deserialize)]
pub struct CreateConversationRequest {
    pub members: Vec<String>, // public keys of other participants (not including yourself)
    /// Optional: where each remote member is reachable. Missing entries = local member.
    #[serde(default)]
    pub member_hubs: HashMap<String, String>,
}

#[derive(Serialize, Deserialize)]
pub struct ConversationResponse {
    pub id: String,
    pub conv_type: String,
    pub members: Vec<String>,
    /// Name of each member this hub knows one for, by key: their name here,
    /// else the one their own hub delivered with a message.
    #[serde(default)]
    pub member_names: HashMap<String, String>,
    pub created_at: i64,
    /// Most recent message timestamp; falls back to created_at when the
    /// conversation has no messages yet. Used by the client to sort the
    /// conversation list by recent activity rather than creation order.
    #[serde(default)]
    pub last_activity_at: i64,
}

#[derive(Deserialize)]
pub struct SendDmRequest {
    /// Plaintext content — None when the message is encrypted.
    pub content: Option<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// Present instead of content when the message is 1:1 E2E encrypted: the
    /// v3 envelope (one body, one wrap of its key per device).
    pub encrypted_envelope: Option<DmEnvelopeV3>,
    /// With an encrypted envelope: the devices the sender deliberately leaves
    /// out of the slots, the ones it blocked because a known `device_id`
    /// came back with a new key (multi-device-dms.md §7). Outside the signed
    /// envelope, so the wire format does not change; the device-set check
    /// takes a listed device as covered.
    #[serde(default)]
    pub left_out_devices: Vec<String>,
    /// Ed25519 signature (hex) by the sender's identity key over the canonical
    /// plaintext-DM signing bytes (see `wavvon_identity::federated_plaintext_dm_signing_bytes`).
    /// Required for plaintext DMs that will be federated to a remote hub.
    /// Encrypted-envelope DMs authenticate via their own per-envelope signature
    /// and do not use this field.
    #[serde(default)]
    pub plaintext_signature: Option<String>,
    /// A paired device signs `plaintext_signature` with its subkey and
    /// presents the cert chaining it to the canonical identity, as the
    /// encrypted envelopes do (decisions.md, "Paired-device DMs attribute to
    /// canonical via cert-chained envelopes").
    #[serde(default)]
    pub plaintext_signer_cert: Option<SubkeyCert>,
    /// The id the sender's client chose and signed for a plaintext DM
    /// (`federated_plaintext_dm_v2_signing_bytes`); the hub adopts it.
    #[serde(default)]
    pub message_id: Option<String>,
    /// The time the sender's client signed, adopted like `message_id`.
    #[serde(default)]
    pub created_at: Option<i64>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct DmMessageResponse {
    pub id: String,
    pub conversation_id: String,
    pub sender: String,
    pub sender_name: Option<String>,
    /// None when is_encrypted is true
    pub content: Option<String>,
    pub created_at: i64,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    /// True when at least one outbox row for this message exhausted retries
    /// (`bounced_at` is set). Lets the client mark the bubble "delivery
    /// failed". Always false for received messages and for messages with no
    /// remote recipients.
    #[serde(default)]
    pub delivery_failed: bool,
    /// True when the message body is 1:1 E2E encrypted
    #[serde(default)]
    pub is_encrypted: bool,
    /// Present when is_encrypted is true
    pub encrypted_envelope: Option<DmEnvelopeV3>,
}

/// Hub-to-hub DM delivery envelope (POST /federation/dm).
#[derive(Serialize, Deserialize, Clone)]
pub struct FederatedDmRequest {
    pub message_id: String,
    pub conversation_id: String,
    pub conv_type: String,
    pub sender: String,
    /// The sender's name on the sending hub, shown where the sender has none
    /// of their own. A claim of that hub, not signed by the sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender_name: Option<String>,
    pub members: Vec<String>,
    pub content: Option<String>,
    #[serde(default)]
    pub attachments: Vec<Attachment>,
    #[serde(default)]
    pub signature: Option<String>,
    pub created_at: i64,
    pub encrypted_envelope: Option<DmEnvelopeV3>,
    /// Self-reported URL of the sending hub. Used by the receiving hub to
    /// auto-register the sender in its `peers` table on first contact.
    /// Optional for backward compatibility; missing entries are stored as an
    /// empty string until the peer is properly added via /federation/peers.
    #[serde(default)]
    pub sender_hub_url: Option<String>,
    /// Forwarded from `encrypted_envelope.signer_cert` (if any) so a
    /// receiving hub can resolve the master→canonical binding for a
    /// paired-device sender without a session — see
    /// docs/docs/decisions.md "Paired-device DMs attribute to canonical via
    /// cert-chained envelopes". `None` for plaintext DMs and for
    /// primary/legacy-device encrypted DMs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signer_cert: Option<SubkeyCert>,
    /// True when this delivery is an **inbox copy** being forwarded between a
    /// recipient's home hubs, rather than the original delivery from the
    /// sender's hub (home-hub.md "DM delivery", step 2).
    ///
    /// It exists to stop the copy being copied again. Dedupe by `message_id`
    /// already makes a second arrival a no-op, but without this every hub that
    /// accepted a message would fan out to every other one before the dedupe
    /// settled — n hubs, n² deliveries. A mirror is one hop by construction.
    #[serde(default)]
    pub mirror: bool,
}
