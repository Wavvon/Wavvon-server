//! Who is calling a channel route: a member of this hub, or a member of an
//! allied hub whose own hub forwards the call (alliance-channels.md).
//!
//! A type of its own rather than a flag on [`AuthUser`]: a handler that takes
//! `AuthUser` cannot be reached by a forwarded call at all, so a route is open
//! to visitors only where its handler was written for them.

use std::collections::HashSet;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use axum::http::StatusCode;
use sqlx::PgPool;

use crate::auth::middleware::{authenticate, AuthUser};
use crate::permissions::{self, UserPermissions};
use crate::routes::alliances::{self, effective_shared_channels};
use crate::state::AppState;

type ApiErr = (StatusCode, String);

/// A visitor, as their own hub describes them.
#[derive(Clone, Debug)]
pub struct Visitor {
    /// The hub that forwarded the call, proven by its session here.
    pub hub: String,
    pub alliance_id: String,
    /// The alliance roles that hub says the person holds.
    pub roles: Vec<String>,
}

#[derive(Clone, Debug)]
pub struct ChannelCaller {
    /// The person, never the hub that forwards for them.
    pub public_key: String,
    pub visitor: Option<Visitor>,
}

impl From<AuthUser> for ChannelCaller {
    fn from(user: AuthUser) -> Self {
        Self {
            public_key: user.public_key,
            visitor: None,
        }
    }
}

impl ChannelCaller {
    /// A member of this hub, for code that acts for one without a request.
    pub fn member(public_key: impl Into<String>) -> Self {
        Self {
            public_key: public_key.into(),
            visitor: None,
        }
    }

    /// Someone an allied hub speaks for, for code that has no request.
    pub fn visitor(public_key: String, hub: &str, alliance_id: &str, roles: Vec<String>) -> Self {
        Self {
            public_key,
            visitor: Some(Visitor {
                hub: hub.to_string(),
                alliance_id: alliance_id.to_string(),
                roles,
            }),
        }
    }

    /// The hub that vouches for a visitor; stored with what they write.
    pub fn origin_hub(&self) -> Option<&str> {
        self.visitor.as_ref().map(|v| v.hub.as_str())
    }

    /// Whether this caller wrote something. Through an allied hub it has to be
    /// the hub it was written through: another one must not edit or delete what
    /// a person wrote elsewhere. A member proved their own key here.
    pub fn wrote(&self, author: &str, author_hub: Option<&str>) -> bool {
        self.public_key == author && (self.visitor.is_none() || self.origin_hub() == author_hub)
    }

    /// What the caller may do in `channel_id`. For a visitor that is what the
    /// channel grants their alliance roles, and nothing at all when the channel
    /// is not shared with their alliance. It never includes the permissions the
    /// same person may hold here as a member: that would hand them out on
    /// another hub's word.
    pub async fn channel_permissions(
        &self,
        db: &PgPool,
        channel_id: &str,
    ) -> Result<UserPermissions, ApiErr> {
        let Some(v) = &self.visitor else {
            return permissions::channel_permissions(db, &self.public_key, channel_id).await;
        };
        let shared = effective_shared_channels(db, &v.alliance_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        if !shared.iter().any(|c| c.id == channel_id && !c.is_category) {
            return Err((StatusCode::NOT_FOUND, "Channel not found".to_string()));
        }
        if crate::routes::moderation::is_channel_banned(db, channel_id, &self.public_key).await? {
            return Ok(UserPermissions::none());
        }
        permissions::visitor_channel_permissions(db, &v.alliance_id, &v.roles, channel_id).await
    }

    /// Every channel the caller may read here.
    pub async fn readable_channels(&self, db: &PgPool) -> Result<HashSet<String>, ApiErr> {
        let Some(v) = &self.visitor else {
            return permissions::channels_with_permission(
                db,
                &self.public_key,
                permissions::MESSAGES_READ,
            )
            .await;
        };
        let shared = effective_shared_channels(db, &v.alliance_id)
            .await
            .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
        let mut out = HashSet::new();
        for c in shared.into_iter().filter(|c| !c.is_category) {
            if self
                .channel_permissions(db, &c.id)
                .await?
                .has(permissions::MESSAGES_READ)
            {
                out.insert(c.id);
            }
        }
        Ok(out)
    }

    /// The caller's hub-wide permissions. A visitor has none.
    pub async fn hub_permissions(&self, db: &PgPool) -> Result<UserPermissions, ApiErr> {
        if self.visitor.is_some() {
            return Ok(UserPermissions::none());
        }
        permissions::user_permissions(db, &self.public_key).await
    }
}

impl FromRequestParts<Arc<AppState>> for ChannelCaller {
    type Rejection = ApiErr;

    async fn from_request_parts(
        parts: &mut Parts,
        state: &Arc<AppState>,
    ) -> Result<Self, Self::Rejection> {
        let user = authenticate(parts, state).await?;
        if user.scope != "peer" {
            return Ok(user.into());
        }

        let (Some(alliance_id), Some(member)) = (
            alliances::vouched_alliance(&parts.headers),
            alliances::vouched_member(&parts.headers),
        ) else {
            return Err((StatusCode::FORBIDDEN, "peer_scope_confined".to_string()));
        };
        alliances::require_alliance_visibility(state, &user.public_key, &alliance_id).await?;
        if crate::routes::moderation::is_banned(&state.db, &member).await?
            || crate::routes::moderation::is_federated_banned(&state.db, &member).await?
        {
            return Err((StatusCode::FORBIDDEN, "User is banned".to_string()));
        }
        // A peer speaks for its own members. What it filed here under one of ours
        // would read as theirs, with nothing to tell it apart.
        if parts.method != axum::http::Method::GET {
            // Up to where they read is theirs, and the same through either hub.
            let marks = parts.uri.path().ends_with("/read");
            if !marks && permissions::is_member(&state.db, &member).await? {
                return Err((StatusCode::FORBIDDEN, "member_of_owning_hub".to_string()));
            }
            limit_writes(state, &user.public_key)?;
        }
        seat_visitor(
            &state.db,
            &member,
            alliances::vouched_name(&parts.headers).as_deref(),
        )
        .await?;
        Ok(Self {
            public_key: member,
            visitor: Some(Visitor {
                hub: user.public_key,
                alliance_id,
                roles: alliances::vouched_roles(&parts.headers),
            }),
        })
    }
}

/// Writes one allied hub may relay in a minute, for all its members together.
pub const ALLIED_WRITES_PER_MINUTE: u32 = 600;

fn limit_writes(state: &AppState, hub: &str) -> Result<(), ApiErr> {
    const WINDOW: std::time::Duration = std::time::Duration::from_secs(60);
    let mut map = state
        .rate_limiters
        .allied_write
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let now = std::time::Instant::now();
    map.retain(|_, (_, since)| now.duration_since(*since) <= WINDOW);
    let (count, _) = map.entry(hub.to_string()).or_insert((0, now));
    if *count >= ALLIED_WRITES_PER_MINUTE {
        return Err((StatusCode::TOO_MANY_REQUESTS, "rate_limited".to_string()));
    }
    *count += 1;
    Ok(())
}

/// Gives a visitor the `users` row that messages, reactions and votes refer to.
/// Not a member: `is_member` stays false, so no roster, role or permission here
/// comes with it, and `left` is the status of someone the hub knows but does not
/// hold as a member. The name comes with each call: the list of people their hub
/// sends may be a moment behind it. A member of this hub is left alone.
pub async fn seat_visitor(db: &PgPool, member: &str, name: Option<&str>) -> Result<(), ApiErr> {
    let now = crate::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO users (public_key, display_name, first_seen_at, last_seen_at,
                            approval_status, is_member)
         VALUES ($1, $2, $3, $3, 'left', FALSE)
         ON CONFLICT (public_key) DO UPDATE SET display_name = excluded.display_name
          WHERE NOT users.is_member AND excluded.display_name IS NOT NULL
            AND users.display_name IS DISTINCT FROM excluded.display_name",
    )
    .bind(member)
    .bind(name)
    .bind(now)
    .execute(db)
    .await
    .map_err(|e| (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}")))?;
    Ok(())
}
