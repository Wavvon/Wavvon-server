//! What `GET /info` tells members about message content leaving the hub.
//!
//! Derived from the subscription rows on every read, never stored and never a
//! setting: an admin cannot hide a webhook by forgetting to flip a switch.
//! See decisions.md, "No message leaves a hub unannounced".

use std::collections::{BTreeMap, HashSet};

use serde::{Deserialize, Serialize};
use sqlx::PgPool;

use crate::permissions::{everyone_channel_permissions, MESSAGES_READ, VOICE_JOIN};

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DisclosedChannel {
    pub id: String,
    pub name: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct MessageDisclosure {
    /// Host of the webhook URL only: the path and query may carry a token.
    pub host: String,
    pub channels: Vec<DisclosedChannel>,
    /// Covered channels `@everyone` cannot view: counted, never named, because
    /// `GET /info` is unauthenticated.
    #[serde(default, skip_serializing_if = "is_zero")]
    pub private_channels: u32,
    /// A hub-scope subscription to a message event, which no channel list
    /// narrows.
    #[serde(default)]
    pub all_channels: bool,
}

fn is_zero(n: &u32) -> bool {
    *n == 0
}

pub fn host_of(raw: &str) -> Option<String> {
    url::Url::parse(raw)
        .ok()
        .and_then(|u| u.host_str().map(|h| h.to_string()))
}

pub async fn message_disclosures(db: &PgPool) -> Vec<MessageDisclosure> {
    #[derive(sqlx::FromRow)]
    struct Row {
        webhook_id: String,
        url: String,
        channel_id: String,
        channel_name: Option<String>,
    }

    let rows: Vec<Row> = sqlx::query_as(
        "SELECT w.id AS webhook_id, w.url, s.channel_id, c.name AS channel_name
         FROM outgoing_webhook_subscriptions s
         JOIN outgoing_webhooks w ON w.id = s.webhook_id
         LEFT JOIN channels c ON c.id = s.channel_id
         WHERE w.active AND s.event_type LIKE 'message.%'
         ORDER BY w.created_at, w.id, c.name",
    )
    .fetch_all(db)
    .await
    .unwrap_or_default();

    let mut by_webhook: BTreeMap<String, MessageDisclosure> = BTreeMap::new();
    let mut order: Vec<String> = Vec::new();
    let mut seen: HashSet<(String, String)> = HashSet::new();
    for row in rows {
        let entry = by_webhook.entry(row.webhook_id.clone()).or_insert_with(|| {
            order.push(row.webhook_id.clone());
            MessageDisclosure {
                host: host_of(&row.url).unwrap_or_default(),
                channels: Vec::new(),
                private_channels: 0,
                all_channels: false,
            }
        });
        if row.channel_id.is_empty() {
            entry.all_channels = true;
        } else if let Some(name) = row.channel_name {
            if seen.insert((row.webhook_id.clone(), row.channel_id.clone())) {
                let open = everyone_channel_permissions(db, &row.channel_id)
                    .await
                    .is_ok_and(|p| p.has(VOICE_JOIN) || p.has(MESSAGES_READ));
                if open {
                    entry.channels.push(DisclosedChannel {
                        id: row.channel_id,
                        name,
                    });
                } else {
                    entry.private_channels += 1;
                }
            }
        }
    }
    order
        .into_iter()
        .filter_map(|id| by_webhook.remove(&id))
        .collect()
}
