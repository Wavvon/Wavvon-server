//! Web Push (RFC 8030, RFC 8291 encryption, RFC 8292 VAPID) for a closed web
//! client: a mention, a reply or a DM reaches a member with no socket open.
//!
//! The payload travels through the browser vendor's push service, so it names
//! only the hub, the channel or conversation and the kind of event, never a
//! message's text. The subscription endpoint comes from the browser, so every
//! request to it goes through the same SSRF rule as an outgoing webhook, and
//! the connection is pinned to the addresses that rule checked.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use p256::ecdsa::signature::Signer;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use serde::{Deserialize, Serialize};

use crate::state::AppState;

/// Pushes one identity may receive per window, across all its devices.
const PUSH_LIMIT: u32 = 30;
const PUSH_WINDOW: Duration = Duration::from_secs(60);
/// How long a push service keeps an undelivered message.
const PUSH_TTL_SECS: u32 = 24 * 60 * 60;

/// A member's notify modes for this hub, as the client last sent them.
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct NotifyPrefs {
    #[serde(default)]
    pub hub: Option<NotifyMode>,
    #[serde(default)]
    pub channels: HashMap<String, NotifyMode>,
    /// A timed mute: the epoch-ms deadline after which the hub's mode no
    /// longer applies. The client sends a deadline rather than re-sending
    /// its modes when the mute ends, because a closed tab cannot.
    #[serde(default)]
    pub hub_until: Option<i64>,
    #[serde(default)]
    pub channels_until: HashMap<String, i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum NotifyMode {
    All,
    Mentions,
    Silent,
}

impl NotifyPrefs {
    /// Mentions, replies and DMs push under `all` and `mentions` alike; only
    /// `silent` stops them, channel over hub, as the client decides.
    /// A mode whose deadline has passed counts as unset, so an expired
    /// channel mute falls back to the hub's mode.
    fn silences(&self, channel_id: Option<&str>, now_ms: i64) -> bool {
        let live = |mode: Option<&NotifyMode>, until: Option<i64>| {
            mode.filter(|_| until.is_none_or(|u| u > now_ms)).copied()
        };
        let channel = channel_id
            .and_then(|c| live(self.channels.get(c), self.channels_until.get(c).copied()));
        channel.or(live(self.hub.as_ref(), self.hub_until)) == Some(NotifyMode::Silent)
    }
}

pub fn b64url_decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// The hub's VAPID key, generated on first use and kept in the database, so a
/// backup carries it and a restore leaves every subscription valid.
pub async fn vapid_key(db: &sqlx::PgPool) -> Result<p256::SecretKey, sqlx::Error> {
    let fresh = p256::SecretKey::random(&mut rand::rngs::OsRng);
    sqlx::query("INSERT INTO push_vapid (private_key) VALUES ($1) ON CONFLICT (id) DO NOTHING")
        .bind(URL_SAFE_NO_PAD.encode(fresh.to_bytes()))
        .execute(db)
        .await?;
    let stored: String = sqlx::query_scalar("SELECT private_key FROM push_vapid")
        .fetch_one(db)
        .await?;
    b64url_decode(&stored)
        .and_then(|b| p256::SecretKey::from_slice(&b).ok())
        .ok_or_else(|| sqlx::Error::Decode("push_vapid.private_key does not parse".into()))
}

/// The application server key a browser subscribes with.
pub fn vapid_public(key: &p256::SecretKey) -> String {
    URL_SAFE_NO_PAD.encode(key.public_key().to_encoded_point(false).as_bytes())
}

/// RFC 8292 token for one push service origin.
fn vapid_jwt(key: &p256::SecretKey, aud: &str, sub: &str) -> String {
    let exp = crate::auth::handlers::unix_timestamp() + 12 * 60 * 60;
    let header = URL_SAFE_NO_PAD.encode(br#"{"typ":"JWT","alg":"ES256"}"#);
    let claims = URL_SAFE_NO_PAD
        .encode(serde_json::json!({ "aud": aud, "exp": exp, "sub": sub }).to_string());
    let input = format!("{header}.{claims}");
    let sig: p256::ecdsa::Signature = p256::ecdsa::SigningKey::from(key).sign(input.as_bytes());
    format!("{input}.{}", URL_SAFE_NO_PAD.encode(sig.to_bytes()))
}

/// What a push says, and all it says.
#[derive(Debug, Clone, Serialize)]
pub struct PushPayload {
    pub hub: String,
    pub kind: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub channel_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub conversation_id: Option<String>,
}

/// What `notify_channel_message` needs of a stored message.
pub struct StoredMessage {
    pub channel_id: String,
    pub message_id: String,
    pub created_at: i64,
    pub sender: String,
    pub content: String,
    pub reply_to_sender: Option<String>,
}

/// After a channel message is stored: for members it mentions (`@name`, the
/// whole display name, or their public key), the author of the message it replies to, holders of a
/// role it mentions and, from a sender allowed to, everyone, record a
/// notification in their inbox and push to them.
pub fn notify_channel_message(state: Arc<AppState>, msg: StoredMessage) {
    let StoredMessage {
        channel_id,
        message_id,
        created_at,
        sender,
        content,
        reply_to_sender,
    } = msg;
    tokio::spawn(async move {
        let targets = notification_targets(
            &state,
            &channel_id,
            &sender,
            &content,
            reply_to_sender.as_deref(),
        )
        .await;
        for (pk, kind) in targets {
            if pk == sender {
                continue;
            }
            if let Some(hub) = crate::allied::members::visiting_from(&state, &pk, &channel_id).await
            {
                crate::allied::members::notify_visitor(
                    &state,
                    hub,
                    crate::allied::OwnerFrame::Notify {
                        channel_id: channel_id.clone(),
                        member: pk,
                        message_id: message_id.clone(),
                        sender: sender.clone(),
                        created_at,
                        kind: kind.to_string(),
                    },
                );
                continue;
            }
            let readable = crate::permissions::channel_permissions(&state.db, &pk, &channel_id)
                .await
                .map(|p| p.has(crate::permissions::MESSAGES_READ))
                .unwrap_or(false);
            if !readable {
                continue;
            }
            // A role or @everyone mention in a channel the member hid does not
            // reach them: they said they do not follow it. A mention by name
            // or a reply still does (channel-browse.md).
            let broad = kind == "role" || kind == "everyone";
            if broad
                && !crate::routes::channel_visibility::is_shown(&state.db, &pk, &channel_id).await
            {
                continue;
            }
            crate::routes::notifications::record(
                &state.db,
                &pk,
                kind,
                &channel_id,
                &message_id,
                &sender,
                created_at,
            )
            .await;
            push_channel(&state, &pk, &channel_id, kind).await;
        }
    });
}

/// Who a channel message notifies, one kind per member: the most personal
/// reason wins (a mention by name, then a reply, then a role, then
/// `@everyone`), since the inbox keeps one row per member and message.
async fn notification_targets(
    state: &AppState,
    channel_id: &str,
    sender: &str,
    content: &str,
    reply_to_sender: Option<&str>,
) -> Vec<(String, &'static str)> {
    fn add(targets: &mut Vec<(String, &'static str)>, pks: Vec<String>, kind: &'static str) {
        for pk in pks {
            if !targets.iter().any(|(t, _)| *t == pk) {
                targets.push((pk, kind));
            }
        }
    }
    let mut targets: Vec<(String, &'static str)> = Vec::new();

    // A display name may hold spaces, so a name is matched whole, the way a
    // role is: the query only narrows the candidates to names that follow an
    // `@` somewhere, and `mentioned_names` decides.
    if content.contains('@') {
        let named: Vec<(String, String)> = sqlx::query_as(
            "SELECT public_key, display_name FROM users
             WHERE display_name <> ''
               AND strpos(LOWER($1), '@' || LOWER(display_name)) > 0",
        )
        .bind(content)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        add(&mut targets, mentioned_names(content, &named), "mention");
    }
    let keys = mentioned_keys(content);
    if !keys.is_empty() {
        let mentioned: Vec<String> =
            sqlx::query_scalar("SELECT public_key FROM users WHERE public_key = ANY($1)")
                .bind(&keys)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
        add(&mut targets, mentioned, "mention");
    }
    if let Some(r) = reply_to_sender {
        add(&mut targets, vec![r.to_string()], "reply");
    }
    if !content.contains('@') {
        return targets;
    }

    let may_mention_all = crate::permissions::channel_permissions(&state.db, sender, channel_id)
        .await
        .map(|p| p.has(crate::permissions::MESSAGES_MENTION_EVERYONE))
        .unwrap_or(false);

    let roles: Vec<(String, String)> = sqlx::query_as(
        "SELECT id, name FROM roles
         WHERE id <> 'builtin-everyone' AND (mentionable OR $1)",
    )
    .bind(may_mention_all)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let role_ids = mentioned_names(content, &roles);
    if !role_ids.is_empty() {
        let holders: Vec<String> = sqlx::query_scalar(
            "SELECT DISTINCT user_public_key FROM member_roles WHERE role_id = ANY($1)",
        )
        .bind(&role_ids)
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        add(&mut targets, holders, "role");
    }

    let everyone = [("everyone".to_string(), "everyone".to_string())];
    if may_mention_all && !mentioned_names(content, &everyone).is_empty() {
        let members: Vec<String> = sqlx::query_scalar(
            "SELECT u.public_key FROM users u
             WHERE u.is_member
               AND NOT EXISTS (SELECT 1 FROM bans b WHERE b.target_public_key = u.public_key)",
        )
        .fetch_all(&state.db)
        .await
        .unwrap_or_default();
        add(&mut targets, members, "everyone");
    }
    targets
}

/// The ids of the `(id, name)` pairs (roles, or members by display name)
/// written right after an `@`, matched on the whole name (spaces included) and
/// case-insensitively, so `@Tournament Staff` reads as written. Where two
/// names fit, the longer wins, and a name must end where a word does:
/// `@Staffing` is not `@Staff`. Every id carrying the winning name is
/// mentioned, since two members may share one.
pub(crate) fn mentioned_names(content: &str, named: &[(String, String)]) -> Vec<String> {
    // `.` and `-` continue a word only before another word character, so
    // `@Staff.` ends a sentence while `@Staff-room` names something else.
    let continues = |after: &str| {
        let mut chars = after.chars();
        let letter = |c: char| c.is_alphanumeric() || c == '_';
        match chars.next() {
            Some(c) if letter(c) => true,
            Some('.' | '-') => chars.next().is_some_and(letter),
            _ => false,
        }
    };
    let mut by_length: Vec<(String, &str)> = named
        .iter()
        .filter(|(_, name)| !name.trim().is_empty())
        .map(|(id, name)| (name.to_lowercase(), id.as_str()))
        .collect();
    by_length.sort_by_key(|(name, _)| std::cmp::Reverse(name.len()));

    let lower = content.to_lowercase();
    let mut found: Vec<String> = Vec::new();
    for (at, _) in lower.match_indices('@') {
        let rest = &lower[at + 1..];
        let hit = by_length
            .iter()
            .find(|(name, _)| rest.starts_with(name.as_str()) && !continues(&rest[name.len()..]));
        let Some((hit, _)) = hit else { continue };
        for (_, id) in by_length.iter().filter(|(name, _)| name == hit) {
            if !found.iter().any(|f| f == id) {
                found.push(id.to_string());
            }
        }
    }
    found
}

/// A push about a message in `channel_id`, to one member.
pub(crate) async fn push_channel(
    state: &AppState,
    member: &str,
    channel_id: &str,
    kind: &'static str,
) {
    let payload = PushPayload {
        hub: state.hub_identity.public_key_hex(),
        kind,
        channel_id: Some(channel_id.to_string()),
        conversation_id: None,
    };
    push_to(state, member, Some(channel_id), &payload).await;
}

/// After a DM is stored here: push to its other members who subscribed here.
pub fn notify_dm(
    state: Arc<AppState>,
    conversation_id: String,
    sender: String,
    members: Vec<String>,
) {
    tokio::spawn(async move {
        for pk in members {
            if pk == sender {
                continue;
            }
            let payload = PushPayload {
                hub: state.hub_identity.public_key_hex(),
                kind: "dm",
                channel_id: None,
                conversation_id: Some(conversation_id.clone()),
            };
            push_to(&state, &pk, None, &payload).await;
        }
    });
}

/// A push about the identity itself (a recovery request), to every device
/// that subscribed here.
pub fn notify_identity(state: Arc<AppState>, identity_id: String, kind: &'static str) {
    tokio::spawn(async move {
        let payload = PushPayload {
            hub: state.hub_identity.public_key_hex(),
            kind,
            channel_id: None,
            conversation_id: None,
        };
        push_to(&state, &identity_id, None, &payload).await;
    });
}

/// A push to each member who decides admin recovery approvals here.
pub fn notify_members(state: Arc<AppState>, members: Vec<String>, kind: &'static str) {
    tokio::spawn(async move {
        let payload = PushPayload {
            hub: state.hub_identity.public_key_hex(),
            kind,
            channel_id: None,
            conversation_id: None,
        };
        for pk in members {
            push_to(&state, &pk, None, &payload).await;
        }
    });
}

/// Public keys written out in full.
fn mentioned_keys(content: &str) -> Vec<String> {
    let keys: HashSet<String> = content
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|t| t.len() == 64)
        .map(str::to_lowercase)
        .collect();
    keys.into_iter().collect()
}

/// Is this identity over its push budget? Counts the attempt.
fn over_budget(state: &AppState, pubkey: &str) -> bool {
    let mut map = state
        .rate_limiters
        .push
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = Instant::now();
    if map.len() >= 2_000 {
        map.retain(|_, (_, ts)| now.duration_since(*ts) <= PUSH_WINDOW);
    }
    let entry = map.entry(pubkey.to_string()).or_insert((0, now));
    if now.duration_since(entry.1) > PUSH_WINDOW {
        *entry = (0, now);
    }
    entry.0 += 1;
    entry.0 > PUSH_LIMIT
}

async fn push_to(state: &AppState, pubkey: &str, channel_id: Option<&str>, payload: &PushPayload) {
    // A member with a socket open already hears it there.
    if state
        .ws_key_senders
        .read()
        .await
        .get(pubkey)
        .is_some_and(|s| !s.is_empty())
    {
        return;
    }
    let dnd: Option<String> =
        sqlx::query_scalar("SELECT presence_status FROM users WHERE public_key = $1")
            .bind(pubkey)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten()
            .flatten();
    if dnd.as_deref() == Some("dnd") {
        return;
    }
    let subs: Vec<(String, String, String, String)> = sqlx::query_as(
        "SELECT endpoint, p256dh, auth, notify FROM push_subscriptions WHERE user_pubkey = $1",
    )
    .bind(pubkey)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0);
    let subs: Vec<_> = subs
        .into_iter()
        .filter(|(_, _, _, notify)| {
            !serde_json::from_str::<NotifyPrefs>(notify)
                .unwrap_or_default()
                .silences(channel_id, now_ms)
        })
        .collect();
    if subs.is_empty() || over_budget(state, pubkey) {
        return;
    }
    let key = match vapid_key(&state.db).await {
        Ok(k) => k,
        Err(e) => {
            tracing::warn!("web push: no VAPID key: {e}");
            return;
        }
    };
    let body = serde_json::to_vec(payload).unwrap_or_default();
    for (endpoint, p256dh, auth, _) in subs {
        match send(state, &key, &endpoint, &p256dh, &auth, &body).await {
            Ok(404 | 410) => {
                let _ = sqlx::query(
                    "DELETE FROM push_subscriptions WHERE endpoint = $1 AND user_pubkey = $2",
                )
                .bind(&endpoint)
                .bind(pubkey)
                .execute(&state.db)
                .await;
            }
            Ok(s) if !(200..300).contains(&s) => {
                tracing::debug!("web push: push service answered {s}");
            }
            Ok(_) => {}
            Err(e) => tracing::debug!("web push: {e}"),
        }
    }
}

/// Encrypt and POST one push. Answers the push service's status code.
async fn send(
    state: &AppState,
    key: &p256::SecretKey,
    endpoint: &str,
    p256dh: &str,
    auth: &str,
    body: &[u8],
) -> Result<u16, String> {
    let ua_public = b64url_decode(p256dh)
        .and_then(|b| p256::PublicKey::from_sec1_bytes(&b).ok())
        .ok_or("bad p256dh")?;
    let auth = b64url_decode(auth)
        .filter(|a| a.len() == 16)
        .ok_or("bad auth")?;
    let encrypted = web_push_native::encrypt(
        body.to_vec(),
        &ua_public,
        web_push_native::Auth::from_slice(&auth),
    )
    .map_err(|e| e.to_string())?;

    let url = reqwest::Url::parse(endpoint).map_err(|e| e.to_string())?;
    let allow_private = state.allow_private_webhooks;
    if !allow_private && url.scheme() != "https" {
        return Err("endpoint is not https".into());
    }
    let host = url.host_str().ok_or("endpoint has no host")?.to_string();
    if !allow_private && host.eq_ignore_ascii_case("localhost") {
        return Err("ssrf_blocked".into());
    }
    let port = url.port_or_known_default().unwrap_or(443);
    let addr_ok = |a: SocketAddr| allow_private || !crate::routes::preview::is_private_ip(a.ip());
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let addrs = crate::routes::preview::resolve_and_check(bare, port, &addr_ok)
        .await
        .map_err(str::to_string)?;

    let aud = url.origin().ascii_serialization();
    let sub = state
        .canonical_url
        .read()
        .await
        .clone()
        .filter(|u| u.starts_with("https://"))
        .unwrap_or_else(|| "https://github.com/Wavvon".to_string());
    let jwt = vapid_jwt(key, &aud, &sub);

    // Pinned to the checked addresses, no proxy, no redirects: the same
    // policy as a link-preview fetch.
    let client = reqwest::Client::builder()
        .resolve_to_addrs(&host, &addrs)
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(url)
        .header("TTL", PUSH_TTL_SECS)
        .header("Urgency", "high")
        .header("Content-Encoding", "aes128gcm")
        .header("Content-Type", "application/octet-stream")
        .header(
            "Authorization",
            format!("vapid t={jwt}, k={}", vapid_public(key)),
        )
        .body(encrypted)
        .send()
        .await
        .map_err(|e| e.to_string())?;
    Ok(resp.status().as_u16())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mentioned_keys_are_full_public_keys() {
        let pk = "ab".repeat(32);
        assert_eq!(mentioned_keys(&format!("hi @Alice, see {pk}!")), vec![pk]);
        assert!(mentioned_keys("mail me at x@ y, deadbeef").is_empty());
    }

    #[test]
    fn member_names_match_whole_with_spaces_and_shared_names() {
        let users = vec![
            ("owner".to_string(), "Owner".to_string()),
            ("oe2e".to_string(), "Owner E2E".to_string()),
            ("bob1".to_string(), "bob.s".to_string()),
            ("bob2".to_string(), "Bob.S".to_string()),
        ];
        let ids = |s: &str| mentioned_names(s, &users);
        assert_eq!(ids("@Owner E2E hello"), vec!["oe2e"]);
        assert_eq!(ids("@owner, hello"), vec!["owner"]);
        assert_eq!(ids("hi @bob.s."), vec!["bob1", "bob2"]);
        assert_eq!(ids("@Owners"), Vec::<String>::new());
    }

    #[test]
    fn mentioned_roles_match_whole_names_longest_first() {
        let roles = vec![
            ("staff".to_string(), "Staff".to_string()),
            ("ts".to_string(), "Tournament Staff".to_string()),
            ("t".to_string(), "Tournament".to_string()),
            ("blank".to_string(), "  ".to_string()),
        ];
        let ids = |s: &str| mentioned_names(s, &roles);
        assert_eq!(ids("@Tournament Staff, help"), vec!["ts"]);
        assert_eq!(ids("@tournament tonight"), vec!["t"]);
        assert_eq!(ids("@Staffing and @staff."), vec!["staff"]);
        assert_eq!(ids("@staff @Staff @STAFF"), vec!["staff"]);
        assert_eq!(ids("@Staff-room"), Vec::<String>::new());
        assert_eq!(ids("no at sign, Staff"), Vec::<String>::new());
        assert_eq!(ids("trailing @"), Vec::<String>::new());
        assert_eq!(ids("@Èquipe"), Vec::<String>::new());
    }

    #[test]
    fn silent_channel_overrides_hub_and_hub_applies_to_dms() {
        let mut p = NotifyPrefs::default();
        assert!(!p.silences(Some("c"), 0));
        p.hub = Some(NotifyMode::Silent);
        assert!(p.silences(Some("c"), 0) && p.silences(None, 0));
        p.channels.insert("c".into(), NotifyMode::Mentions);
        assert!(!p.silences(Some("c"), 0));
    }

    #[test]
    fn a_timed_mute_stops_silencing_at_its_deadline() {
        let mut p = NotifyPrefs {
            hub: Some(NotifyMode::Silent),
            hub_until: Some(1_000),
            ..Default::default()
        };
        assert!(p.silences(None, 999));
        assert!(!p.silences(None, 1_000));
        p.hub_until = None;
        p.channels.insert("c".into(), NotifyMode::Mentions);
        p.channels_until.insert("c".into(), 500);
        // An expired channel mode falls back to the (silent) hub mode.
        assert!(!p.silences(Some("c"), 400));
        assert!(p.silences(Some("c"), 600));
    }

    #[test]
    fn vapid_jwt_verifies_with_the_advertised_key() {
        use p256::ecdsa::signature::Verifier;
        let key = p256::SecretKey::random(&mut rand::rngs::OsRng);
        let jwt = vapid_jwt(&key, "https://push.example", "https://hub.example");
        let (input, sig) = jwt.rsplit_once('.').unwrap();
        let sig = p256::ecdsa::Signature::from_slice(&b64url_decode(sig).unwrap()).unwrap();
        let public =
            p256::PublicKey::from_sec1_bytes(&b64url_decode(&vapid_public(&key)).unwrap()).unwrap();
        p256::ecdsa::VerifyingKey::from(&public)
            .verify(input.as_bytes(), &sig)
            .unwrap();
        let claims: serde_json::Value =
            serde_json::from_slice(&b64url_decode(input.split('.').nth(1).unwrap()).unwrap())
                .unwrap();
        assert_eq!(claims["aud"], "https://push.example");
    }
}
