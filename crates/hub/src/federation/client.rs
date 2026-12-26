use anyhow::{Context, Result};

use crate::auth::models::{ChallengeResponse, VerifyResponse};
use crate::routes::alliance_models::{AllianceDetailResponse, SharedChannelResponse};
use crate::routes::chat_models::MessageResponse;
use crate::routes::dm_models::FederatedDmRequest;
use crate::routes::health::InfoResponse;
use crate::routes::post_models::{PostDetail, PostSummary, ReplyView};
use wavvon_identity::Identity;

/// A peer answered a relayed write with a refusal. Kept as a type so the
/// caller can pass a 4xx on to the person who asked, instead of reporting a
/// permission the owning hub withheld as a gateway failure.
#[derive(Debug)]
pub struct PeerRefused {
    pub status: u16,
    pub body: String,
}

impl std::fmt::Display for PeerRefused {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Peer returned HTTP {}: {}", self.status, self.body)
    }
}

impl std::error::Error for PeerRefused {}

/// A relayed read's answer, with a refusal turned into [`PeerRefused`] before
/// anything parses the body: a 403 read as JSON is an "invalid response",
/// which reports a permission the owning hub withheld as a broken peer.
async fn accepted(resp: reqwest::Response) -> Result<reqwest::Response> {
    if resp.status().is_success() {
        return Ok(resp);
    }
    let status = resp.status().as_u16();
    let body = resp.text().await.unwrap_or_default();
    Err(PeerRefused { status, body }.into())
}

pub struct FederationClient {
    http: reqwest::Client,
}

/// What a hub says about the member it speaks for when it relays a call into an
/// allied hub: the alliance, and the alliance roles the member holds here. The
/// owning hub computes the visitor's permissions from it and from nothing the
/// member sent. `member` is who the call is for: the owning hub answers `me`
/// on reactions for them, not for the relaying hub.
pub struct Vouch<'a> {
    pub alliance_id: &'a str,
    pub roles: &'a [String],
    pub member: &'a str,
}

impl Vouch<'_> {
    fn apply(&self, rb: reqwest::RequestBuilder) -> reqwest::RequestBuilder {
        rb.header(
            crate::routes::alliances::VOUCH_ALLIANCE_HEADER,
            self.alliance_id,
        )
        .header(
            crate::routes::alliances::VOUCH_ROLES_HEADER,
            self.roles.join(","),
        )
        .header(crate::routes::alliances::VOUCH_MEMBER_HEADER, self.member)
    }
}

impl Default for FederationClient {
    fn default() -> Self {
        Self::new()
    }
}

impl FederationClient {
    pub fn new() -> Self {
        Self {
            http: reqwest::Client::new(),
        }
    }

    pub async fn get_info(&self, base_url: &str) -> Result<InfoResponse> {
        self.http
            .get(format!("{base_url}/info"))
            .send()
            .await
            .context("Failed to connect to peer")?
            .json()
            .await
            .context("Invalid info response")
    }

    pub async fn authenticate(&self, base_url: &str, identity: &Identity) -> Result<String> {
        let pub_key = identity.public_key_hex();

        let challenge: ChallengeResponse = self
            .http
            .post(format!("{base_url}/auth/challenge"))
            .json(&serde_json::json!({ "public_key": pub_key }))
            .send()
            .await
            .context("Failed to request challenge from peer")?
            .json()
            .await
            .context("Invalid challenge response")?;

        let challenge_bytes =
            hex::decode(&challenge.challenge).context("Invalid challenge hex from peer")?;
        // The hub key also signs alliance invite tokens, voice grants,
        // badges, certs and the ban list, none of them domain-separated, so
        // signing whatever bytes a remote server hands over made this a
        // signing oracle: a server we could be made to authenticate against
        // could pick the bytes of an invite token and get it signed. A
        // Wavvon hub issues exactly AUTH_CHALLENGE_LEN random bytes, and
        // every structured object the hub signs is longer (each carries at
        // least a hex key or a UUID), so that length is all we sign;
        // `auth_challenge_signing_bytes` refuses any other.
        // A current peer wants the answer bound to its key, which we take
        // from its own /info, never from the challenge: a hub relaying another
        // hub's challenge then gets an answer naming itself, useless there.
        // An older peer only knows the unbound form.
        let signing_bytes = match challenge.scheme.as_deref() {
            Some(s) if s == wavvon_identity::BOUND_AUTH_CHALLENGE_SCHEME => {
                let peer_key = self
                    .get_info(base_url)
                    .await
                    .context("Could not read the peer's /info to bind the answer")?
                    .public_key;
                wavvon_identity::bound_auth_challenge_signing_bytes(&peer_key, &challenge_bytes)?
            }
            Some(s) if s == wavvon_identity::AUTH_CHALLENGE_SCHEME => {
                wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes)?
            }
            other => anyhow::bail!("Peer named auth challenge scheme {other:?}; refusing to sign"),
        };
        let signature = identity.sign(&signing_bytes);

        let verify: VerifyResponse = self
            .http
            .post(format!("{base_url}/auth/verify"))
            .json(&serde_json::json!({
                "public_key": pub_key,
                "challenge": challenge.challenge,
                "signature": hex::encode(signature.to_bytes()),
                "is_hub": true,
            }))
            .send()
            .await
            .context("Failed to verify with peer")?
            .json()
            .await
            .context("Invalid verify response")?;

        Ok(verify.token)
    }

    /// Posts into a channel the peer shares into `alliance_id`. Goes through the
    /// alliance route, never `/channels/{id}/messages`: this hub is not a member
    /// of the peer, so the peer authorises the call by the alliance share.
    #[allow(clippy::too_many_arguments)]
    pub async fn send_message(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        id: Option<&str>,
        content: &str,
        attachment_ids: &[String],
        sticker_id: Option<&str>,
    ) -> Result<MessageResponse> {
        let alliance_id = vouch.alliance_id;
        let mut body =
            serde_json::json!({ "id": id, "content": content, "attachment_ids": attachment_ids });
        if let Some(id) = sticker_id {
            body["sticker_id"] = serde_json::json!(id);
        }
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/messages"
            )))
            .bearer_auth(token)
            .json(&body)
            .send()
            .await
            .context("Failed to send message to peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        resp.json().await.context("Invalid message response")
    }

    /// Hands a member's file to the hub that owns the channel, which keeps it
    /// as an upload of this hub's, waiting for the message that carries it.
    #[allow(clippy::too_many_arguments)]
    pub async fn upload_attachment(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        name: &str,
        bytes: Vec<u8>,
        as_file: bool,
    ) -> Result<crate::attachments::AttachmentRef> {
        let alliance_id = vouch.alliance_id;
        let form = reqwest::multipart::Form::new()
            .part(
                "file",
                reqwest::multipart::Part::bytes(bytes).file_name(name.to_string()),
            )
            .text("as_file", if as_file { "true" } else { "false" });
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/attachments"
            )))
            .bearer_auth(token)
            .multipart(form)
            .send()
            .await
            .context("Failed to send the file to peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid upload response")
    }

    /// Asks the hub that owns the channel to hold a sticker, so a message there
    /// can carry it. It fetches the bytes from the origin itself.
    pub async fn ensure_sticker(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        req: &crate::routes::stickers::EnsureRequest,
    ) -> Result<crate::routes::stickers::StickerRef> {
        let alliance_id = vouch.alliance_id;
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/stickers"
            )))
            .bearer_auth(token)
            .json(req)
            .send()
            .await
            .context("Failed to ask peer for the sticker")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid sticker response")
    }

    pub async fn get_messages(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        limit: i64,
        cursor: Option<&str>,
    ) -> Result<Vec<MessageResponse>> {
        let alliance_id = vouch.alliance_id;
        let mut query = vec![("limit", limit.to_string())];
        if let Some(cursor) = cursor {
            query.push(("cursor", cursor.to_string()));
        }
        let resp = vouch
            .apply(self.http.get(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/messages"
            )))
            .query(&query)
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to fetch messages from peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid messages response")
    }

    /// Read-through fetch of a forum channel's post list from the peer that
    /// owns it. Siblings of `get_messages`/`send_message` -- same
    /// bearer-auth'd hop, just against the local (non-alliance-prefixed)
    /// forum route, since the peer serves its own channel locally.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_forum_posts(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        cursor: Option<&str>,
        limit: Option<i64>,
        tag: Option<&str>,
    ) -> Result<Vec<PostSummary>> {
        let alliance_id = vouch.alliance_id;
        let mut query: Vec<(&str, String)> = Vec::new();
        if let Some(c) = cursor {
            query.push(("cursor", c.to_string()));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        if let Some(t) = tag {
            query.push(("tag", t.to_string()));
        }
        let resp = vouch
            .apply(self.http.get(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/posts"
            )))
            .bearer_auth(token)
            .query(&query)
            .send()
            .await
            .context("Failed to fetch forum posts from peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid forum posts response")
    }

    /// Read-through fetch of a single forum post (with its reply page) from
    /// the peer that owns it.
    #[allow(clippy::too_many_arguments)]
    pub async fn get_forum_post(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        post_id: &str,
        after: Option<&str>,
        limit: Option<i64>,
    ) -> Result<PostDetail> {
        let alliance_id = vouch.alliance_id;
        let mut query: Vec<(&str, String)> = Vec::new();
        if let Some(a) = after {
            query.push(("after", a.to_string()));
        }
        if let Some(l) = limit {
            query.push(("limit", l.to_string()));
        }
        let resp = vouch
            .apply(self.http.get(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/posts/{post_id}"
            )))
            .bearer_auth(token)
            .query(&query)
            .send()
            .await
            .context("Failed to fetch forum post from peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid forum post response")
    }

    /// Proxied create-post over the alliance forum write path (forum.md §9
    /// "Proxied writes"). Hits the owning hub's dedicated
    /// `/federation/forum/...` endpoint (NOT the plain
    /// `/channels/:cid/posts` route the read-through siblings above use for
    /// reads) -- the owning hub gates this write by what the channel grants the
    /// alliance roles named in `vouch`, not by the caller's own (non-existent,
    /// on that hub) channel permissions.
    #[allow(clippy::too_many_arguments)]
    pub async fn create_forum_post(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        id: Option<&str>,
        author_pubkey: &str,
        title: &str,
        body: &str,
    ) -> Result<PostDetail> {
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/federation/forum/channels/{channel_id}/posts"
            )))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "id": id,
                "author_pubkey": author_pubkey,
                "title": title,
                "body": body,
            }))
            .send()
            .await
            .context("Failed to create forum post on peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        resp.json()
            .await
            .context("Invalid forum post create response")
    }

    /// The events of an allied hub's shared channel, as the vouched member sees them.
    pub async fn list_events(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        query: &crate::routes::alliances::AllianceEventsQuery,
    ) -> Result<Vec<crate::routes::events::EventWithRsvps>> {
        let alliance_id = vouch.alliance_id;
        let resp = vouch
            .apply(self.http.get(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/events"
            )))
            .bearer_auth(token)
            .query(query)
            .send()
            .await
            .context("Failed to fetch events from peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid event list response")
    }

    /// Proxied event create, with the member as its author.
    pub async fn create_event(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        body: &crate::routes::alliances::FederatedCreateEvent,
    ) -> Result<crate::routes::events::EventResponse> {
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/federation/events/channels/{channel_id}"
            )))
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .context("Failed to create event on peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid event create response")
    }

    /// Proxied RSVP, with the member as the one answering.
    pub async fn rsvp_event(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        event_id: &str,
        body: &crate::routes::alliances::FederatedRsvp,
    ) -> Result<()> {
        let resp = vouch
            .apply(
                self.http
                    .post(format!("{base_url}/federation/events/{event_id}/rsvp")),
            )
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .context("Failed to relay RSVP to peer")?;
        accepted(resp).await.map(|_| ())
    }

    /// The polls of an allied hub's shared channel, as the vouched member sees them.
    pub async fn list_polls(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        page: &crate::routes::paging::PageQuery,
    ) -> Result<Vec<crate::routes::polls::PollListItem>> {
        let alliance_id = vouch.alliance_id;
        let mut query: Vec<(&str, String)> = vec![("limit", page.limit().to_string())];
        if let Some(c) = page.cursor() {
            query.push(("cursor", c.to_string()));
        }
        let resp = vouch
            .apply(self.http.get(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/polls"
            )))
            .bearer_auth(token)
            .query(&query)
            .send()
            .await
            .context("Failed to fetch polls from peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid poll list response")
    }

    /// Proxied poll create, with the member as its author.
    pub async fn create_poll(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        body: &crate::routes::alliances::FederatedCreatePoll,
    ) -> Result<crate::routes::polls::PollResponse> {
        let resp = vouch
            .apply(
                self.http
                    .post(format!("{base_url}/federation/polls/channels/{channel_id}")),
            )
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .context("Failed to create poll on peer")?;
        accepted(resp)
            .await?
            .json()
            .await
            .context("Invalid poll create response")
    }

    /// Proxied vote, with the member as the voter.
    pub async fn vote_poll(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        poll_id: &str,
        body: &crate::routes::alliances::FederatedVote,
    ) -> Result<()> {
        let resp = vouch
            .apply(
                self.http
                    .post(format!("{base_url}/federation/polls/{poll_id}/vote")),
            )
            .bearer_auth(token)
            .json(body)
            .send()
            .await
            .context("Failed to relay vote to peer")?;
        accepted(resp).await.map(|_| ())
    }

    /// Proxied create-reply, sibling of [`Self::create_forum_post`].
    #[allow(clippy::too_many_arguments)]
    pub async fn create_forum_reply(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        post_id: &str,
        id: Option<&str>,
        author_pubkey: &str,
        body: &str,
        reply_to_id: Option<&str>,
    ) -> Result<ReplyView> {
        let resp = vouch
            .apply(self.http.post(format!(
                "{base_url}/federation/forum/channels/{channel_id}/posts/{post_id}/replies"
            )))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "id": id,
                "author_pubkey": author_pubkey,
                "body": body,
                "reply_to_id": reply_to_id,
            }))
            .send()
            .await
            .context("Failed to create forum reply on peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        resp.json()
            .await
            .context("Invalid forum reply create response")
    }

    /// Adds (`add`) or removes a reaction on a post, or on one of its
    /// replies, on the hub that owns the forum.
    #[allow(clippy::too_many_arguments)]
    pub async fn forum_reaction(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        post_id: &str,
        reply_id: Option<&str>,
        author_pubkey: &str,
        emoji: &str,
        add: bool,
    ) -> Result<reqwest::Response> {
        let mut url = reqwest::Url::parse(base_url).context("Invalid peer hub URL")?;
        {
            let mut path = url
                .path_segments_mut()
                .map_err(|_| anyhow::anyhow!("Peer hub URL cannot carry a path"))?;
            path.pop_if_empty().extend([
                "federation",
                "forum",
                "channels",
                channel_id,
                "posts",
                post_id,
            ]);
            if let Some(reply_id) = reply_id {
                path.extend(["replies", reply_id]);
            }
            path.push("reactions");
            if !add {
                path.push(emoji);
            }
        }
        let request = if add {
            self.http.post(url).json(&serde_json::json!({
                "author_pubkey": author_pubkey,
                "emoji": emoji,
            }))
        } else {
            self.http
                .delete(url)
                .json(&serde_json::json!({ "author_pubkey": author_pubkey }))
        };
        vouch
            .apply(request)
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to relay forum reaction to peer")
    }

    /// Proxied post retraction (forum.md §9 "Origin-hub retraction"). Hits
    /// the owning hub's `/federation/forum/...` endpoint with the asserted
    /// author; the owning hub only honors this when the target post's
    /// `author_hub` is this hub AND its `author_pubkey` matches.
    pub async fn delete_forum_post(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        post_id: &str,
        author_pubkey: &str,
    ) -> Result<()> {
        let resp = vouch
            .apply(self.http.delete(format!(
                "{base_url}/federation/forum/channels/{channel_id}/posts/{post_id}"
            )))
            .bearer_auth(token)
            .json(&serde_json::json!({ "author_pubkey": author_pubkey }))
            .send()
            .await
            .context("Failed to delete forum post on peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        Ok(())
    }

    /// Proxied reply retraction, sibling of [`Self::delete_forum_post`].
    #[allow(clippy::too_many_arguments)]
    pub async fn delete_forum_reply(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        post_id: &str,
        reply_id: &str,
        author_pubkey: &str,
    ) -> Result<()> {
        let resp = vouch
            .apply(self.http.delete(format!(
                "{base_url}/federation/forum/channels/{channel_id}/posts/{post_id}/replies/{reply_id}"
            )))
            .bearer_auth(token)
            .json(&serde_json::json!({ "author_pubkey": author_pubkey }))
            .send()
            .await
            .context("Failed to delete forum reply on peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        Ok(())
    }

    /// Deletes a message in a channel the peer shares into the alliance, on
    /// the strength of a moderation grant its owner gave the member's roles.
    pub async fn delete_message(
        &self,
        base_url: &str,
        token: &str,
        vouch: &Vouch<'_>,
        channel_id: &str,
        message_id: &str,
    ) -> Result<()> {
        let alliance_id = vouch.alliance_id;
        let resp = vouch
            .apply(self.http.delete(format!(
                "{base_url}/alliances/{alliance_id}/channels/{channel_id}/messages/{message_id}"
            )))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to delete message on peer")?;
        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            return Err(PeerRefused {
                status: status.as_u16(),
                body,
            }
            .into());
        }
        Ok(())
    }

    pub async fn post_alliance_join(
        &self,
        base_url: &str,
        token: &str,
        alliance_id: &str,
        invite_token: &str,
        own_hub_url: &str,
    ) -> Result<reqwest::Response> {
        self.http
            .post(format!("{base_url}/alliances/{alliance_id}/join"))
            .bearer_auth(token)
            .json(&serde_json::json!({
                "invite_token": invite_token,
                "hub_url": own_hub_url,
            }))
            .send()
            .await
            .context("Failed to call alliance join endpoint")
    }

    pub async fn get_alliance_detail(
        &self,
        base_url: &str,
        token: &str,
        alliance_id: &str,
    ) -> Result<AllianceDetailResponse> {
        self.http
            .get(format!("{base_url}/alliances/{alliance_id}"))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to fetch alliance detail")?
            .json()
            .await
            .context("Invalid alliance detail response")
    }

    pub async fn get_alliance_shared_channels(
        &self,
        base_url: &str,
        token: &str,
        alliance_id: &str,
    ) -> Result<Vec<SharedChannelResponse>> {
        // `local_only=true` tells the peer to answer with just its own
        // shared channels, not a merge of every member it knows about.
        // Membership lists are already replicated to every hub at join
        // time, so this hub's own top-level loop will query every other
        // member directly -- without this flag two (or more) mutually
        // aware hubs would each try to resolve the other's merged view,
        // calling back and forth without ever terminating.
        self.http
            .get(format!(
                "{base_url}/alliances/{alliance_id}/channels?local_only=true"
            ))
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to fetch alliance channels from peer")?
            .json()
            .await
            .context("Invalid alliance channels response")
    }

    /// `Ok(None)` is the owning hub's 404: it does not serve the route, or does
    /// not share its members with this alliance -- the caller reports both the
    /// same way.
    pub async fn get_alliance_people(
        &self,
        base_url: &str,
        token: &str,
        alliance_id: &str,
        hub: &str,
        query: &[(&str, &str)],
    ) -> Result<Option<Vec<crate::routes::alliance_models::AlliancePerson>>> {
        let resp = self
            .http
            .get(format!("{base_url}/alliances/{alliance_id}/people"))
            .query(&[("hub", hub)])
            .query(query)
            .bearer_auth(token)
            .send()
            .await
            .context("Failed to fetch alliance people from peer")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        resp.error_for_status()
            .context("Peer refused the alliance people request")?
            .json()
            .await
            .map(Some)
            .context("Invalid alliance people response")
    }

    /// `None` when the hub answers that it holds no list.
    pub async fn get_designation(
        &self,
        base_url: &str,
        master: &str,
    ) -> Result<Option<wavvon_identity::HomeHubList>> {
        let resp = self
            .http
            .get(format!("{base_url}/identity/{master}/designation"))
            .send()
            .await
            .context("Failed to fetch designation")?;
        if resp.status() == reqwest::StatusCode::NOT_FOUND {
            return Ok(None);
        }
        resp.error_for_status()
            .context("Designation refused")?
            .json()
            .await
            .map(Some)
            .context("Invalid designation response")
    }

    pub async fn get_control(
        &self,
        base_url: &str,
        identity_id: &str,
    ) -> Result<Vec<wavvon_identity::ControlRecord>> {
        self.http
            .get(format!(
                "{}/identity/{identity_id}/control",
                base_url.trim_end_matches('/')
            ))
            .timeout(std::time::Duration::from_secs(5))
            .send()
            .await
            .context("Failed to fetch a control chain")?
            .error_for_status()
            .context("No control chain there")?
            .json()
            .await
            .context("Invalid control chain response")
    }

    pub async fn post_identity_control(
        &self,
        base_url: &str,
        identity_id: &str,
        records: &[wavvon_identity::ControlRecord],
    ) -> Result<()> {
        self.http
            .post(format!(
                "{}/federation/identity-control/{identity_id}",
                base_url.trim_end_matches('/')
            ))
            .json(records)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .context("Failed to forward a control chain")?
            .error_for_status()
            .context("Peer refused the control chain")?;
        Ok(())
    }

    /// Hands a hub dropped from an identity's home hubs the list that drops
    /// it: the signature is the master's, so any hub may carry it.
    pub async fn post_designation(
        &self,
        base_url: &str,
        identity_id: &str,
        list: &wavvon_identity::HomeHubList,
    ) -> Result<()> {
        let base = base_url.trim_end_matches('/');
        let resp = self
            .http
            .post(format!("{base}/identity/{identity_id}/designation"))
            .json(list)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .context("Failed to reach a home hub")?;
        // 409: it holds this list or a newer one already, which is delivered.
        if resp.status() == reqwest::StatusCode::CONFLICT {
            return Ok(());
        }
        resp.error_for_status()
            .context("Home hub refused the home hub list")?;
        Ok(())
    }

    async fn post_recovery_json<T: serde::Serialize>(&self, url: String, body: &T) -> Result<()> {
        self.http
            .post(url)
            .json(body)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
            .context("Failed to reach a home hub")?
            .error_for_status()
            .context("Home hub refused the recovery message")?;
        Ok(())
    }

    pub async fn post_recovery_request(
        &self,
        base_url: &str,
        identity_id: &str,
        request: &wavvon_identity::RecoveryRequest,
    ) -> Result<()> {
        let base = base_url.trim_end_matches('/');
        self.post_recovery_json(
            format!("{base}/federation/recovery/{identity_id}/request"),
            request,
        )
        .await
    }

    pub async fn post_recovery_proof(
        &self,
        base_url: &str,
        identity_id: &str,
        request_id: &str,
        proof: &wavvon_identity::FactorProof,
    ) -> Result<()> {
        let base = base_url.trim_end_matches('/');
        self.post_recovery_json(
            format!("{base}/federation/recovery/{identity_id}/request/{request_id}/proof"),
            proof,
        )
        .await
    }

    pub async fn post_recovery_cancel(
        &self,
        base_url: &str,
        identity_id: &str,
        cancel: &wavvon_identity::RecoveryCancel,
    ) -> Result<()> {
        let base = base_url.trim_end_matches('/');
        self.post_recovery_json(
            format!("{base}/federation/recovery/{identity_id}/cancel"),
            cancel,
        )
        .await
    }

    pub async fn post_friend_op(
        &self,
        base_url: &str,
        token: &str,
        op: &crate::routes::friends::FederatedFriendOp,
    ) -> Result<reqwest::Response> {
        self.http
            .post(format!("{base_url}/federation/friends"))
            .bearer_auth(token)
            .json(op)
            .send()
            .await
            .context("Failed to deliver a friend operation to peer")
    }

    pub async fn post_federated_dm(
        &self,
        base_url: &str,
        token: &str,
        envelope: &FederatedDmRequest,
    ) -> Result<reqwest::Response> {
        self.http
            .post(format!("{base_url}/federation/dm"))
            .bearer_auth(token)
            .json(envelope)
            .send()
            .await
            .context("Failed to deliver DM to peer")
    }

    /// POST a badge offer to a remote hub's unauthenticated
    /// `/federation/badge-offer` endpoint.
    #[allow(clippy::too_many_arguments)]
    pub async fn post_badge_offer(
        &self,
        base_url: &str,
        from_hub_pubkey: &str,
        from_hub_url: &str,
        from_hub_name: &str,
        label: &str,
        note: Option<&str>,
        payload: &str,
        signature: &str,
    ) -> Result<()> {
        let resp = self
            .http
            .post(format!("{base_url}/federation/badge-offer"))
            .json(&serde_json::json!({
                "from_hub_pubkey": from_hub_pubkey,
                "from_hub_url": from_hub_url,
                "from_hub_name": from_hub_name,
                "label": label,
                "note": note,
                "payload": payload,
                "signature": signature,
            }))
            .send()
            .await
            .context("Failed to reach recipient hub")?;

        if !resp.status().is_success() {
            let status = resp.status();
            let body = resp.text().await.unwrap_or_default();
            anyhow::bail!("Recipient returned HTTP {status}: {body}");
        }

        Ok(())
    }
}
