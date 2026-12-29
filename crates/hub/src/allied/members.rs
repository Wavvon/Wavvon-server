//! Who can read a channel: this hub's members, and those of the allied hubs it
//! is shared with. One list for everyone in the channel, wherever they are from.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Path, Query, State};
use axum::http::StatusCode;
use axum::Json;
use serde::{Deserialize, Serialize};

use super::{ApiErr, GuestFrame, LinkedPerson, OwnerFrame};
use crate::auth::channel_caller::ChannelCaller;
use crate::permissions;
use crate::routes::chat_models::{ChatEvent, WsServerMessage};
use crate::state::AppState;

/// People one allied hub may present.
const MAX_PEOPLE: usize = 50_000;
/// Someone opened a card and is looking at it.
const PROFILE_WAIT: Duration = Duration::from_secs(3);
/// A crowd coming online is one change to the list, not hundreds.
const ANNOUNCE_AFTER: Duration = Duration::from_millis(700);

fn db_err(e: sqlx::Error) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChannelMember {
    pub public_key: String,
    pub display_name: Option<String>,
    pub avatar: Option<String>,
    pub online: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub status_custom: Option<String>,
    /// The color of their name: their alliance role's in a shared channel,
    /// else the one their own hub shows.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub name_color: Option<String>,
    /// The crest they wear on the hub they are a member of (hub-crest.md).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub crest: Option<crate::routes::crest::WornCrest>,
    /// The role they are listed under: an alliance role in a shared channel,
    /// the hub's own separately displayed role in any other.
    pub group_role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub group_role_priority: Option<i64>,
    /// The hub they are a member of, for their card.
    pub hub_public_key: String,
    pub hub_name: String,
    /// Where that hub is, to write to them or befriend them from another one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub hub_url: Option<String>,
}

#[derive(Deserialize)]
pub struct ListQuery {
    pub limit: Option<i64>,
    /// The `public_key` of the last member of the previous page.
    pub cursor: Option<String>,
}

type LocalRow = (
    String,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<String>,
    Option<i64>,
    Option<String>,
    Option<String>,
);

/// GET /channels/{channel_id}/members — by name, a page at a time.
pub async fn list_channel_members(
    State(state): State<Arc<AppState>>,
    user: ChannelCaller,
    Path(channel_id): Path<String>,
    Query(q): Query<ListQuery>,
) -> Result<Json<Vec<ChannelMember>>, ApiErr> {
    let exists: bool = sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM channels WHERE id = $1)")
        .bind(&channel_id)
        .fetch_one(&state.db)
        .await
        .map_err(db_err)?;
    if !exists {
        return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
    }
    user.channel_permissions(&state.db, &channel_id)
        .await?
        .require(permissions::MESSAGES_READ)?;

    let mut all = everyone(&state, &channel_id).await?;
    all.sort_by(|a, b| sort_key(a).cmp(&sort_key(b)));
    let from = match q.cursor.as_deref() {
        None | Some("") => 0,
        Some(c) => {
            all.iter()
                .position(|m| m.public_key == c)
                .ok_or((StatusCode::BAD_REQUEST, "invalid_cursor".to_string()))?
                + 1
        }
    };
    let limit = q.limit.unwrap_or(200).clamp(1, 500) as usize;
    let page: Vec<_> = all.drain(from..).take(limit).collect();
    Ok(Json(page))
}

fn sort_key(m: &ChannelMember) -> (String, &str) {
    (
        m.display_name.as_deref().unwrap_or("").to_lowercase(),
        &m.public_key,
    )
}

/// The alliances `channel_id` is shared into.
async fn alliances_of(db: &sqlx::PgPool, channel_id: &str) -> Result<Vec<String>, ApiErr> {
    let chain = permissions::ancestor_chain(db, channel_id).await?;
    sqlx::query_scalar(
        "SELECT DISTINCT alliance_id FROM alliance_shared_channels
         WHERE channel_id = ANY($1) AND (channel_id = $2 OR include_descendants)",
    )
    .bind(&chain)
    .bind(channel_id)
    .fetch_all(db)
    .await
    .map_err(db_err)
}

async fn everyone(state: &AppState, channel_id: &str) -> Result<Vec<ChannelMember>, ApiErr> {
    let own_key = state.hub_identity.public_key_hex();
    let own_name = crate::routes::hub::current_hub_name(state).await;
    let own_url = Some(state.public_url().await).filter(|u| !u.is_empty());
    let alliances = alliances_of(&state.db, channel_id).await?;

    // Alliance roles, first by age: the order the alliance page lists them in.
    let roles: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT id, name, colour FROM alliance_roles WHERE alliance_id = ANY($1) AND NOT deleted
         ORDER BY name, id",
    )
    .bind(&alliances)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let rank = |held: &HashSet<&str>| {
        roles
            .iter()
            .position(|(id, ..)| held.contains(id.as_str()))
            .map(|i| (roles[i].1.clone(), (roles.len() - i) as i64))
    };
    let mode = crate::routes::users::name_color_mode(&state.db).await;
    let color = |held: &HashSet<&str>, own: Option<String>| {
        let role = roles
            .iter()
            .filter(|(id, ..)| held.contains(id.as_str()))
            .find_map(|(_, _, colour)| colour.as_deref());
        crate::routes::users::resolve_name_color(&mode, role, own.as_deref())
    };
    let holders: Vec<(String, String)> = sqlx::query_as(
        "SELECT user_public_key, role_id FROM alliance_role_holders WHERE role_id = ANY($1)",
    )
    .bind(roles.iter().map(|r| r.0.clone()).collect::<Vec<_>>())
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut held: HashMap<&str, HashSet<&str>> = HashMap::new();
    for (member, role) in &holders {
        held.entry(member).or_default().insert(role);
    }

    let readers = permissions::readers_of(&state.db, channel_id).await?;
    let locals: Vec<LocalRow> = sqlx::query_as(
        "SELECT u.public_key, u.display_name, u.avatar, u.presence_status, u.presence_custom,
                r.name, r.priority, u.name_color,
                (SELECT c.color FROM roles c
                 JOIN member_roles mr ON mr.role_id = c.id
                 WHERE mr.user_public_key = u.public_key AND c.color IS NOT NULL
                 ORDER BY c.priority DESC LIMIT 1)
         FROM users u
         LEFT JOIN LATERAL (
             SELECT r.name, r.priority FROM roles r
             JOIN member_roles mr ON mr.role_id = r.id
             WHERE mr.user_public_key = u.public_key AND r.display_separately
             ORDER BY r.priority DESC LIMIT 1
         ) r ON TRUE
         WHERE u.public_key = ANY($1)",
    )
    .bind(&readers)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut crests = crate::routes::crest::worn_crests(state, &readers).await;
    let online = state.online_users.read().await;
    let mut out: Vec<ChannelMember> = locals
        .into_iter()
        .map(
            |(
                public_key,
                display_name,
                avatar,
                status,
                custom,
                role,
                priority,
                own_color,
                role_color,
            )| {
                let is_online = crate::routes::users::reported_online(
                    online.contains_key(&public_key),
                    status.as_deref(),
                );
                let here = held.get(public_key.as_str());
                let at_home = crate::routes::users::resolve_name_color(
                    &mode,
                    role_color.as_deref(),
                    own_color.as_deref(),
                );
                let (group_role, group_role_priority) = if alliances.is_empty() {
                    (role, priority)
                } else {
                    here.and_then(rank).unzip()
                };
                ChannelMember {
                    name_color: match here {
                        Some(roles) => color(roles, at_home),
                        None => at_home,
                    },
                    online: is_online,
                    status: status.filter(|_| is_online),
                    status_custom: custom.filter(|_| is_online),
                    crest: crests.remove(&public_key),
                    public_key,
                    display_name,
                    avatar,
                    group_role,
                    group_role_priority,
                    hub_public_key: own_key.clone(),
                    hub_name: own_name.clone(),
                    hub_url: own_url.clone(),
                }
            },
        )
        .collect();
    drop(online);

    let mut seen: HashSet<String> = out.iter().map(|m| m.public_key.clone()).collect();
    let mut visitors = visitors_of(state, channel_id, &alliances).await?;
    let keys: Vec<String> = visitors.iter().map(|(_, p)| p.public_key.clone()).collect();
    let mut avatars: HashMap<String, Option<String>> =
        sqlx::query_as("SELECT public_key, avatar FROM users WHERE public_key = ANY($1)")
            .bind(&keys)
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?
            .into_iter()
            .collect();
    let hubs: Vec<(String, String, String)> =
        sqlx::query_as("SELECT DISTINCT hub_public_key, hub_name, hub_url FROM alliance_members")
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?;
    let hubs: HashMap<String, (String, String)> =
        hubs.into_iter().map(|(k, n, u)| (k, (n, u))).collect();
    // Someone who came through two allied hubs is one person: shown online if
    // either says so.
    visitors.sort_by_key(|(_, p)| !p.online);
    let shown = crate::routes::crest::Shown::load(state).await;
    for (hub, p) in visitors {
        if !seen.insert(p.public_key.clone()) {
            continue;
        }
        let roles: HashSet<&str> = p.alliances.values().flatten().map(String::as_str).collect();
        let (group_role, group_role_priority) = rank(&roles).unzip();
        out.push(ChannelMember {
            name_color: color(&roles, p.name_color),
            avatar: avatars.remove(&p.public_key).flatten(),
            crest: p
                .crest
                .and_then(|c| crate::routes::crest::from_ally(c, &shown)),
            public_key: p.public_key,
            display_name: p.display_name,
            online: p.online,
            status: p.status,
            status_custom: p.status_custom,
            group_role,
            group_role_priority,
            hub_name: hubs.get(&hub).map(|h| h.0.clone()).unwrap_or_default(),
            hub_url: hubs.get(&hub).map(|h| h.1.clone()),
            hub_public_key: hub,
        });
    }
    Ok(out)
}

/// The crest someone wears on the allied hub they come from.
pub async fn visitor_crest(
    state: &AppState,
    pubkey: &str,
) -> Option<crate::routes::crest::WornCrest> {
    let worn = state
        .allied
        .guests
        .read()
        .await
        .values()
        .find_map(|people| people.get(pubkey)?.crest.clone())?;
    let shown = crate::routes::crest::Shown::load(state).await;
    crate::routes::crest::from_ally(worn, &shown)
}

/// The members of one allied hub this one has banned: from everything, and by
/// channel.
#[derive(Default)]
pub(super) struct Banned {
    pub hub: Vec<String>,
    pub channels: HashMap<String, Vec<String>>,
}

pub(super) async fn banned_from(state: &AppState, peer: &str) -> anyhow::Result<Banned> {
    let keys: Vec<String> = match state.allied.guests.read().await.get(peer) {
        Some(people) => people.keys().cloned().collect(),
        None => return Ok(Banned::default()),
    };
    let mut out = Banned {
        hub: sqlx::query_scalar(
            "SELECT target_public_key FROM bans
             WHERE target_public_key = ANY($1) AND (expires_at IS NULL OR expires_at > $2)",
        )
        .bind(&keys)
        .bind(crate::auth::handlers::unix_timestamp())
        .fetch_all(&state.db)
        .await?,
        ..Banned::default()
    };
    for key in crate::routes::moderation::federally_banned(state).await? {
        if keys.contains(&key) {
            out.hub.push(key);
        }
    }
    let rows: Vec<(String, String)> = sqlx::query_as(
        "SELECT channel_id, target_public_key FROM channel_bans WHERE target_public_key = ANY($1)",
    )
    .bind(&keys)
    .fetch_all(&state.db)
    .await?;
    for (channel_id, key) in rows {
        out.channels.entry(channel_id).or_default().push(key);
    }
    Ok(out)
}

/// Whether `public_key` is known here only as an allied hub's member. There is
/// no membership to end: their name and picture are what their hub says.
pub async fn is_visitor(state: &AppState, public_key: &str) -> Result<bool, ApiErr> {
    let known = state
        .allied
        .guests
        .read()
        .await
        .values()
        .any(|people| people.contains_key(public_key));
    if !known {
        return Ok(false);
    }
    let seated: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM users
                       WHERE public_key = $1 AND (is_member OR approval_status <> 'left'))",
    )
    .bind(public_key)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    Ok(!seated)
}

/// Members of allied hubs who may read `channel_id`, with their hub.
async fn visitors_of(
    state: &AppState,
    channel_id: &str,
    alliances: &[String],
) -> Result<Vec<(String, LinkedPerson)>, ApiErr> {
    let mut answers: HashMap<(String, Vec<String>), bool> = HashMap::new();
    let candidates: Vec<(String, LinkedPerson)> = state
        .allied
        .guests
        .read()
        .await
        .iter()
        .flat_map(|(hub, people)| people.values().map(|p| (hub.clone(), p.clone())))
        .filter(|(_, p)| p.alliances.keys().any(|a| alliances.contains(a)))
        .collect();
    let banned: HashSet<String> = sqlx::query_scalar(
        "SELECT target_public_key FROM channel_bans WHERE channel_id = $1
         UNION SELECT target_public_key FROM bans WHERE expires_at IS NULL OR expires_at > $2",
    )
    .bind(channel_id)
    .bind(crate::auth::handlers::unix_timestamp())
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?
    .into_iter()
    .collect();
    let mut out = Vec::new();
    for (hub, person) in candidates {
        if banned.contains(&person.public_key) {
            continue;
        }
        for (alliance_id, roles) in &person.alliances {
            if !alliances.contains(alliance_id) {
                continue;
            }
            let key = (alliance_id.clone(), roles.clone());
            let reads = match answers.get(&key) {
                Some(r) => *r,
                None => {
                    let r = permissions::visitor_channel_permissions(
                        &state.db,
                        alliance_id,
                        roles,
                        channel_id,
                    )
                    .await?
                    .has(permissions::MESSAGES_READ);
                    answers.insert(key, r);
                    r
                }
            };
            if reads {
                out.push((hub, person));
                break;
            }
        }
    }
    Ok(out)
}

/// The hub whose member `public_key` is, if they may read `channel_id` from it.
pub async fn visiting_from(state: &AppState, public_key: &str, channel_id: &str) -> Option<String> {
    let known = state
        .allied
        .guests
        .read()
        .await
        .values()
        .any(|people| people.contains_key(public_key));
    if !known {
        return None;
    }
    let alliances = alliances_of(&state.db, channel_id).await.ok()?;
    visitors_of(state, channel_id, &alliances)
        .await
        .ok()?
        .into_iter()
        .find(|(_, p)| p.public_key == public_key)
        .map(|(hub, _)| hub)
}

/// The allied hub that presents `public_key` as its member, if one does.
pub async fn presented_by(state: &AppState, public_key: &str) -> Option<String> {
    state
        .allied
        .guests
        .read()
        .await
        .iter()
        .find(|(_, people)| people.contains_key(public_key))
        .map(|(hub, _)| hub.clone())
}

/// The card of a member of an allied hub, asked of that hub. While it does not
/// answer, what is known of them here, with the hub's name.
pub async fn profile_from(
    state: &AppState,
    hub: &str,
    public_key: &str,
) -> Result<serde_json::Value, ApiErr> {
    let asked = tokio::time::timeout(PROFILE_WAIT, ask_profile(state, hub, public_key)).await;
    match asked {
        Ok(Err((StatusCode::SERVICE_UNAVAILABLE, _))) | Err(_) => {}
        Ok(answer) => return answer,
    }
    let person = state
        .allied
        .guests
        .read()
        .await
        .get(hub)
        .and_then(|people| people.get(public_key).cloned())
        .ok_or((StatusCode::NOT_FOUND, "User not found".to_string()))?;
    let (avatar, hub_name): (Option<String>, Option<String>) = sqlx::query_as(
        "SELECT (SELECT avatar FROM users WHERE public_key = $1),
                (SELECT hub_name FROM alliance_members WHERE hub_public_key = $2 LIMIT 1)",
    )
    .bind(public_key)
    .bind(hub)
    .fetch_one(&state.db)
    .await
    .map_err(db_err)?;
    let card = crate::routes::users::UserProfileResponse {
        avatar,
        name_color: person.name_color,
        crest: visitor_crest(state, public_key).await,
        former_member: false,
        unreachable_hub: Some(hub_name.unwrap_or_default()),
        ..crate::routes::users::UserProfileResponse::only_named(
            public_key.to_string(),
            person.display_name,
        )
    };
    serde_json::to_value(card).map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, e.to_string()))
}

async fn ask_profile(
    state: &AppState,
    hub: &str,
    public_key: &str,
) -> Result<serde_json::Value, ApiErr> {
    let down = || {
        (
            StatusCode::SERVICE_UNAVAILABLE,
            "allied_hub_unreachable".to_string(),
        )
    };
    let url: String = sqlx::query_scalar(
        "SELECT hub_url FROM alliance_members WHERE hub_public_key = $1 LIMIT 1",
    )
    .bind(hub)
    .fetch_optional(&state.db)
    .await
    .map_err(db_err)?
    .ok_or_else(down)?;
    let url = url.trim_end_matches('/');
    let token = crate::federation::peer_token(state, url)
        .await
        .ok_or_else(down)?;
    let resp = state
        .http_client
        .get(format!("{url}/federation/members/{public_key}/profile"))
        .bearer_auth(&token)
        .send()
        .await
        .map_err(|_| down())?;
    match resp.status().as_u16() {
        200 => resp.json().await.map_err(|_| down()),
        401 => {
            crate::federation::forget_peer_token(state, url, &token).await;
            Err(down())
        }
        404 => Err((StatusCode::NOT_FOUND, "User not found".to_string())),
        _ => Err(down()),
    }
}

/// What an allied hub says about its members.
pub(super) async fn receive(state: &Arc<AppState>, peer: &str, frame: GuestFrame) {
    match frame {
        GuestFrame::People {
            reset,
            people,
            last,
        } => {
            if let Err((_, e)) = take_people(state, peer, reset, people).await {
                tracing::warn!("could not keep an ally's people: {e}");
            } else if last {
                follow_visits(state, peer).await;
            }
        }
        GuestFrame::PersonGone { public_key } => {
            if let Some(people) = state.allied.guests.write().await.get_mut(peer) {
                people.remove(&public_key);
            }
            forget(state, peer, Some(&public_key)).await;
            follow_visits(state, peer).await;
        }
        // Kept by the link itself.
        GuestFrame::Watching { .. } => return,
        GuestFrame::Typing {
            alliance_id,
            channel_id,
            member,
            roles,
            typing,
        } => {
            show_typing(
                state,
                peer,
                &alliance_id,
                channel_id,
                member,
                &roles,
                typing,
            )
            .await;
            return;
        }
        GuestFrame::Soundboard {
            alliance_id,
            channel_id,
            member,
            roles,
            clip_id,
            clip_name,
            emoji,
        } => {
            let caller = ChannelCaller::visitor(member.clone(), peer, &alliance_id, roles);
            let may = caller
                .channel_permissions(&state.db, &channel_id)
                .await
                .is_ok_and(|p| p.has(permissions::VOICE_SOUNDBOARD_USE));
            if may {
                let short = |s: String| s.chars().take(64).collect::<String>();
                crate::routes::soundboard::announce_played(
                    state,
                    channel_id,
                    short(clip_id),
                    short(clip_name),
                    emoji.map(short),
                    member,
                );
            }
            return;
        }
    }
    announce(state);
}

/// Drops what is kept of `peer`'s people, or of one of them.
async fn forget(state: &AppState, peer: &str, public_key: Option<&str>) {
    let gone = sqlx::query(
        "DELETE FROM allied_people
         WHERE hub_public_key = $1 AND ($2::TEXT IS NULL OR public_key = $2)",
    )
    .bind(peer)
    .bind(public_key)
    .execute(&state.db)
    .await;
    if let Err(e) = gone {
        tracing::warn!("could not forget an ally's people: {e}");
    }
}

/// The people the allied hubs last presented, offline until their hub links.
pub async fn load(state: &AppState) -> anyhow::Result<()> {
    let common: Vec<(String, String)> =
        sqlx::query_as("SELECT hub_public_key, alliance_id FROM alliance_members")
            .fetch_all(&state.db)
            .await?;
    let common: HashSet<(String, String)> = common.into_iter().collect();
    let rows: Vec<(String, String)> =
        sqlx::query_as("SELECT hub_public_key, person FROM allied_people")
            .fetch_all(&state.db)
            .await?;
    let mut guests = state.allied.guests.write().await;
    for (hub, person) in rows {
        let mut p: LinkedPerson = match serde_json::from_str(&person) {
            Ok(p) => p,
            Err(e) => {
                tracing::warn!("unreadable person of an allied hub: {e}");
                continue;
            }
        };
        p.alliances
            .retain(|a, _| common.contains(&(hub.clone(), a.clone())));
        if !p.alliances.is_empty() {
            guests
                .entry(hub)
                .or_default()
                .entry(p.public_key.clone())
                .or_insert(p);
        }
    }
    Ok(())
}

async fn take_people(
    state: &AppState,
    peer: &str,
    reset: bool,
    people: Vec<LinkedPerson>,
) -> Result<(), ApiErr> {
    let common: HashSet<String> =
        sqlx::query_scalar("SELECT alliance_id FROM alliance_members WHERE hub_public_key = $1")
            .bind(peer)
            .fetch_all(&state.db)
            .await
            .map_err(db_err)?
            .into_iter()
            .collect();
    let now = crate::auth::handlers::unix_timestamp();
    let mut kept = Vec::new();
    for mut p in people {
        let key_ok =
            p.public_key.len() == 64 && p.public_key.bytes().all(|b| b.is_ascii_hexdigit());
        p.alliances.retain(|a, _| common.contains(a));
        if !key_ok || p.alliances.is_empty() {
            continue;
        }
        p.public_key = p.public_key.to_ascii_lowercase();
        p.display_name = p
            .display_name
            .map(|n| {
                n.chars()
                    .filter(|c| !c.is_control())
                    .take(64)
                    .collect::<String>()
            })
            .filter(|n| !n.trim().is_empty());
        p.name_color = p
            .name_color
            .filter(|c| crate::routes::role_models::is_valid_color(c));
        // Names what a visitor writes. A member of this hub is described by
        // this hub, whatever another one says of them.
        sqlx::query(
            "INSERT INTO users (public_key, display_name, avatar, first_seen_at, last_seen_at,
                                approval_status, is_member)
             VALUES ($1, $2, $3, $4, $4, 'left', FALSE)
             ON CONFLICT (public_key) DO UPDATE
                SET display_name = excluded.display_name, avatar = excluded.avatar
              WHERE NOT users.is_member",
        )
        .bind(&p.public_key)
        .bind(&p.display_name)
        .bind(&p.avatar)
        .bind(now)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
        // Kept in the row above; thousands of pictures do not belong in memory.
        p.avatar = None;
        kept.push(p);
    }
    let (keys, rows): (Vec<String>, Vec<String>) = kept
        .iter()
        .take(MAX_PEOPLE)
        .map(|p| {
            let away = LinkedPerson {
                online: false,
                status: None,
                status_custom: None,
                ..p.clone()
            };
            let person = serde_json::to_string(&away).unwrap_or_default();
            (p.public_key.clone(), person)
        })
        .unzip();
    if reset {
        sqlx::query(
            "DELETE FROM allied_people WHERE hub_public_key = $1 AND public_key <> ALL($2)",
        )
        .bind(peer)
        .bind(&keys)
        .execute(&state.db)
        .await
        .map_err(db_err)?;
    }
    sqlx::query(
        "INSERT INTO allied_people (hub_public_key, public_key, person)
         SELECT DISTINCT ON (k) $1, k, p FROM UNNEST($2::TEXT[], $3::TEXT[]) AS t(k, p)
         ON CONFLICT (hub_public_key, public_key) DO UPDATE SET person = excluded.person
          WHERE allied_people.person <> excluded.person",
    )
    .bind(peer)
    .bind(&keys)
    .bind(&rows)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    let mut turned = Vec::new();
    {
        let mut guests = state.allied.guests.write().await;
        let list = guests.entry(peer.to_string()).or_default();
        for p in &kept {
            let was = list.get(&p.public_key).is_some_and(|old| old.invisible);
            if was != p.invisible {
                turned.push((p.public_key.clone(), p.invisible));
            }
        }
        if reset {
            list.clear();
        }
        for p in kept {
            if list.len() < MAX_PEOPLE || list.contains_key(&p.public_key) {
                list.insert(p.public_key.clone(), p);
            }
        }
    }
    for (public_key, hidden) in turned {
        // A member of this hub too is shown as they are here.
        if crate::routes::users::is_invisible(state, &public_key).await == hidden {
            crate::routes::ws::hide_from_room(state, &public_key, hidden).await;
        }
    }
    Ok(())
}

/// Visitors their own hub shows offline by their choice.
pub(crate) async fn invisible(state: &AppState) -> HashSet<String> {
    let guests = state.allied.guests.read().await;
    guests
        .values()
        .flat_map(HashMap::values)
        .filter(|p| p.invisible)
        .map(|p| p.public_key.clone())
        .collect()
}

/// `peer` is out of one alliance, though perhaps still an ally through another.
pub(crate) async fn left_alliance(state: &AppState, peer: &str, alliance_id: &str) {
    if let Some(people) = state.allied.guests.write().await.get_mut(peer) {
        for person in people.values_mut() {
            person.alliances.remove(alliance_id);
        }
    }
    follow_visits(state, peer).await;
}

/// Who is in a voice room here stays in it as what their hub says of them now,
/// not as what it said when they came in.
async fn follow_visits(state: &AppState, peer: &str) {
    let visits: Vec<(String, String, String)> = match sqlx::query_as(
        "SELECT DISTINCT subject_pubkey, alliance_id, alliance_role_ids
         FROM alliance_voice_visitors WHERE origin_hub_pubkey = $1",
    )
    .bind(peer)
    .fetch_all(&state.db)
    .await
    {
        Ok(v) => v,
        Err(e) => return tracing::warn!("could not read the voice visits of an ally: {e}"),
    };
    let mut changed = false;
    for (person, alliance_id, was) in visits {
        let now = {
            let guests = state.allied.guests.read().await;
            let people = guests.get(peer);
            // Past the cap nobody is told apart from someone who left.
            if people.is_some_and(|l| l.len() >= MAX_PEOPLE && !l.contains_key(&person)) {
                continue;
            }
            people
                .and_then(|l| l.get(&person))
                .and_then(|p| p.alliances.get(&alliance_id))
                .map(|roles| roles.join(","))
        };
        if now.as_deref() == Some(was.as_str()) {
            continue;
        }
        let done = sqlx::query(match now {
            Some(_) => {
                "UPDATE alliance_voice_visitors SET alliance_role_ids = $4
                 WHERE origin_hub_pubkey = $1 AND subject_pubkey = $2 AND alliance_id = $3"
            }
            None => {
                "DELETE FROM alliance_voice_visitors
                 WHERE origin_hub_pubkey = $1 AND subject_pubkey = $2 AND alliance_id = $3
                   AND $4::TEXT IS NULL"
            }
        })
        .bind(peer)
        .bind(&person)
        .bind(&alliance_id)
        .bind(now)
        .execute(&state.db)
        .await;
        match done {
            Ok(_) => changed = true,
            Err(e) => tracing::warn!("could not follow a voice visit: {e}"),
        }
    }
    if changed {
        state.allied.touch();
    }
}

/// The link to `peer` ended: its members can still read once it is back, so
/// they stay listed, as offline.
pub(super) async fn guest_gone(state: &Arc<AppState>, peer: &str) {
    let allied: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM alliance_members WHERE hub_public_key = $1)",
    )
    .bind(peer)
    .fetch_one(&state.db)
    .await
    .unwrap_or(true);
    if !allied {
        forget(state, peer, None).await;
    }
    {
        let mut guests = state.allied.guests.write().await;
        if allied {
            for p in guests
                .get_mut(peer)
                .into_iter()
                .flat_map(HashMap::values_mut)
            {
                (p.online, p.status, p.status_custom) = (false, None, None);
            }
        } else {
            guests.remove(peer);
        }
    }
    if !allied {
        follow_visits(state, peer).await;
    }
    announce(state);
}

async fn show_typing(
    state: &AppState,
    peer: &str,
    alliance_id: &str,
    channel_id: String,
    member: String,
    roles: &[String],
    typing: bool,
) {
    let name = match state
        .allied
        .guests
        .read()
        .await
        .get(peer)
        .and_then(|people| people.get(&member))
    {
        Some(p) if p.alliances.contains_key(alliance_id) => p.display_name.clone(),
        _ => return,
    };
    let caller = ChannelCaller::visitor(member.clone(), peer, alliance_id, roles.to_vec());
    let may = caller
        .channel_permissions(&state.db, &channel_id)
        .await
        .is_ok_and(|p| p.has(permissions::MESSAGES_READ));
    if !may {
        return;
    }
    let msg = WsServerMessage::Typing {
        channel_id: channel_id.clone(),
        public_key: member.clone(),
        display_name: name.clone(),
        typing,
    };
    if let Ok(json) = serde_json::to_string(&msg) {
        let event = ChatEvent::Typing {
            channel_id,
            public_key: member,
            display_name: name,
            typing,
        };
        let _ = state.chat_tx.send((event, Arc::from(json)));
    }
}

/// Says that who can read the shared channels, or how they look, changed.
pub fn announce(state: &Arc<AppState>) {
    if state.allied.announcing.swap(true, Ordering::AcqRel) {
        return;
    }
    let state = state.clone();
    tokio::spawn(async move {
        tokio::time::sleep(ANNOUNCE_AFTER).await;
        state.allied.announcing.store(false, Ordering::Release);
        let alliances: Vec<String> =
            sqlx::query_scalar("SELECT DISTINCT alliance_id FROM alliance_shared_channels")
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
        let mut channels = HashSet::new();
        for a in alliances {
            let shared = crate::routes::alliances::effective_shared_channels(&state.db, &a)
                .await
                .unwrap_or_default();
            channels.extend(shared.into_iter().filter(|c| !c.is_category).map(|c| c.id));
        }
        members_changed(&state, channels);
    });
}

pub(crate) fn members_changed(state: &AppState, channels: impl IntoIterator<Item = String>) {
    for channel_id in channels {
        let msg = WsServerMessage::ChannelMembersChanged {
            channel_id: channel_id.clone(),
        };
        if let Ok(json) = serde_json::to_string(&msg) {
            let event = ChatEvent::ChannelMembers { channel_id };
            let _ = state.chat_tx.send((event, Arc::from(json)));
        }
    }
}

/// Announces the list when one of this hub's own members changes.
pub fn spawn_watch(state: Arc<AppState>) {
    tokio::spawn(async move {
        let mut chat = state.chat_tx.subscribe();
        loop {
            match chat.recv().await {
                Ok((
                    ChatEvent::MemberOnline { .. }
                    | ChatEvent::MemberOffline { .. }
                    | ChatEvent::MemberUpdated { .. }
                    | ChatEvent::MemberStatus { .. }
                    | ChatEvent::RolesUpdated
                    | ChatEvent::HubUpdated
                    | ChatEvent::ChannelsUpdated,
                    _,
                ))
                | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => announce(&state),
                Ok(_) => {}
                Err(tokio::sync::broadcast::error::RecvError::Closed) => return,
            }
        }
    });
}

/// Tells the hub of a visitor that a message here is for them.
pub fn notify_visitor(state: &AppState, hub: String, frame: OwnerFrame) {
    let _ = state.allied.notify.send((hub, frame));
}

/// An ally says one of our members was mentioned or answered in its channel.
#[allow(clippy::too_many_arguments)]
pub(super) async fn notified(
    state: &Arc<AppState>,
    hub: &str,
    channel_id: &str,
    member: &str,
    message_id: &str,
    sender: &str,
    created_at: i64,
    kind: &str,
) {
    let kind = match kind {
        "mention" => "mention",
        "reply" => "reply",
        "everyone" => "everyone",
        _ => return,
    };
    if super::guest::owned(state, hub, channel_id).await.is_none()
        || !permissions::is_member(&state.db, member)
            .await
            .unwrap_or(false)
        || !super::readable(state, member).await.contains(channel_id)
    {
        return;
    }
    let new = sqlx::query(
        "INSERT INTO allied_notifications
             (recipient, kind, hub_public_key, channel_id, message_id, sender, created_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7)
         ON CONFLICT (recipient, message_id) DO NOTHING",
    )
    .bind(member)
    .bind(kind)
    .bind(hub)
    .bind(channel_id)
    .bind(message_id)
    .bind(sender)
    .bind(created_at)
    .execute(&state.db)
    .await;
    match new {
        Ok(r) if r.rows_affected() == 1 => {
            crate::push::push_channel(state, member, channel_id, kind).await;
        }
        Ok(_) => {}
        Err(e) => tracing::warn!("could not record a notification from an ally: {e}"),
    }
}
