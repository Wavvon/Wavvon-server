//! What this hub can do, as a list of strings clients test membership in.
//!
//! Advertised on `GET /info` as `capabilities`. Clients decide what to render
//! by asking "is this string in the list", **never** by comparing `version` —
//! see decisions.md ("Hub capabilities are advertised, not inferred from a
//! version number"). `version` stays in `/info` for display.
//!
//! Why this matters here more than in most federated products: each hub bakes
//! a web client into its own image and serves it, and that client is
//! multi-hub. The copy served by hub A talks to hubs B and C, so there is no
//! "client and server update together" — the client's version is decided by
//! whichever hub the user happened to open and bears no relation to the hubs
//! it then talks to.
//!
//! **Adding a feature? Add its string here, in the same commit.** A forgotten
//! capability fails visibly (the feature never appears on this hub) rather
//! than silently. The list only ever grows — a removed string means every
//! older client stops offering the feature, which is a breaking change and
//! waits for a major (decisions.md, "Wire changes are additive").
//! The one exception was the pre-1.0 prune (Wavvon-server#198): strings
//! every hub a 1.0 client can meet advertises, and no client tested, went.
//! The second was `screenshare.onrequest` (Wavvon-server#591): the chunk
//! relay it described was removed outright, and a client meeting a hub
//! without `streams.webrtc` cannot show its streams either way.
//!
//! Keep it sorted; the test below enforces that so two features added in
//! parallel conflict in the merge instead of landing twice.

/// Capability strings this build advertises.
///
/// Seeded with the cases where a newer client would otherwise call an
/// endpoint an older hub does not have, or silently get a worse answer.
pub const CAPABILITIES: &[&str] = &[
    // The join application (join-forms.md): `GET /application` serves the
    // form to anyone, a pending joiner submits it and follows its decision,
    // and moderators read it and reject with a reason. Gated so a client
    // offers the form only where the hub will take it.
    "admission.application",
    // A new identity arriving from the address a banned one last used is
    // seated pending, and `GET /hub/pending` names the banned identity in
    // `ban_evasion_match`. Gated so a client shows the hint only where the
    // field can be present; on an older hub its absence means nothing.
    "admission.banevasion",
    // Certified admission (certified-admission.md): trusted hubs and
    // hub-and-type pairs earn a fast lane, `cert_others` picks lobby or
    // refuse for the rest, a certificate can stand in for an invite, and
    // the hub keeps a catalogue of certificate types at `GET /certs/types`.
    // Replaces `cert_mode`; a client shows the new admission tab only here.
    "admission.certfastlane",
    // `POST /hub/pending/{pubkey}/reject` also refuses a pending joiner who
    // filed no application: the reason is read at `GET /application/status`.
    // Older hubs answer 404, so a client offers the button only here.
    "admission.rejectany",
    // A file in a shared channel: `POST /alliances/{id}/channels/{ch}/attachments`
    // stores it, or hands it on to the owning hub for a member of an allied
    // one, and a relayed message carries its `attachment_ids`
    // (Wavvon-server#719). Both the member's hub and the owning hub need it.
    "alliance.attachments",
    // Events in a shared channel: `GET/POST /alliances/{id}/channels/{ch}/events`
    // and `POST .../events/{event}/rsvp`, relayed to the owning hub for a
    // member of an allied one (Wavvon-server#711).
    "alliance.events",
    // In a forum an alliance shares, a member of an allied hub can take a
    // post reaction back and add or remove one on a reply, not only add one
    // to a post. Gated so a client does not offer controls an older hub
    // answers 404/405 to.
    "alliance.forumreactions",
    // `GET /alliances/{id}/people` lists the members of one allied hub who
    // opted in (`PATCH /me` `findable_by_allies`) under an alliance whose
    // manager allowed it (`PUT /alliances/{id}/people-visibility`). Gated so a
    // client does not offer a People tab, or the member switch, on a hub that
    // would answer 404, which reads as "nobody is there".
    "alliance.people",
    // Alliance management is delegable: `alliances.manage` carries the
    // hub-scoped acts, and `alliance_managers` — a per-alliance grant list over
    // local roles — carries the ones that belong to one relationship (inviting
    // another hub, sharing a channel, the per-share policies). Gated so a
    // client does not offer a delegation an older hub, where all ten endpoints
    // want the hub-wide permission, would answer 403 to.
    "alliance.permissions",
    // Polls in a shared channel: `GET/POST /alliances/{id}/channels/{ch}/polls`
    // and `POST .../polls/{poll}/vote`, relayed to the owning hub for a member
    // of an allied one (Wavvon-server#711).
    "alliance.polls",
    // Alliance roles: `GET/POST /alliances/{id}/roles` is one shared list, a
    // visitor's powers on a shared channel come from the base role "Alleati"
    // plus the roles its home hub vouches for, and a channel's permissions
    // accept those roles next to the hub's own. Replaces the per-share
    // `forum_remote_write` and `voice_remote_join` policies, which a client
    // must not offer here.
    "alliance.roles",
    // Stickers in a shared channel: `POST /alliances/{id}/channels/{ch}/stickers`
    // makes the owning hub hold one, a relayed message carries its `sticker_id`,
    // and `GET /alliances/{id}/stickers/{sha256}` serves the bytes through the
    // reader's own hub (Wavvon-server#719). Both hubs need it.
    "alliance.stickers",
    // A member seated through an invite bound to its key is seated approved,
    // past `require_approval` and the join application, and may set its app
    // profile and needs (`PUT /me/app/profile`, `GET /me/app`) without
    // holding `apps.register`. A client offers "add a program by its key"
    // only here.
    "apps.boundinvite",
    // A program lists the permissions it needs in `PUT /me/app/profile`
    // (`needs`), `GET /admin/apps` shows each with whether it already holds
    // it, and `POST /admin/apps/{pubkey}/needs/grant` (or `/grant-all`) grants
    // through a role made for that program. A client shows the Needs list only
    // here.
    "apps.needs",
    // There is no bot account. A program joins like anyone — an invite, a
    // keypair, a session — and a member holding `apps.register` registers a
    // profile, slash commands and event subscriptions for it under `/me/app`.
    // This replaces `bots.external`, which is gone rather than kept as a
    // synonym: a client that still tests for it is offering `POST /bots` and
    // a capability grant panel, and both endpoints answer 404 now. Removing
    // a published string is a breaking change and it is taken deliberately
    // here, in beta, because the alternative is an admin panel that looks
    // alive and cannot work.
    "apps.register",
    // Attachments are uploaded first (`POST /channels/{id}/upload`), stored on
    // disk and sent as `attachment_ids`; messages, posts and replies carry
    // `{id, url, name, mime, kind, size, width, height, state}`. A hub without
    // it takes inline `attachments` only, so a client hides the attach button.
    "attachments.stored",
    // The badge catalogue (achievement-badges.md): `GET /badges/defs`, badges
    // by hand, by rule (with levels) and from programs holding
    // `badges.programs`. A client shows the catalogue only where it exists.
    "badges.catalogue",
    // `GET /users/{pubkey}/profile` `badges` are the member's active
    // catalogue awards, each under its catalogue badge id (what
    // `hidden_badges` names), with `icon` and `program_pubkey`. Before it the
    // list held hub-to-hub badges, which never match a member, so a client
    // reads the profile's badges as the member's only here.
    "badges.earned",
    // A member hides badges from other members: `PATCH /me` takes
    // `hidden_badges` (badge ids, full replacement); the owner's reads carry
    // the list and flag those badges `hidden`, everyone else's omit them.
    "badges.hide",
    // Channel browse (channel-browse.md): `GET /channels` carries
    // `default_shown` and the caller's resolved `shown`, `PUT`/`DELETE
    // /channels/{id}/visibility` set and clear the caller's own choice,
    // `GET /channels/unread` flags `shown`, and survey choices map to
    // `channel_ids`. A client hides nothing and offers no Browse button
    // without it.
    "channels.browse",
    // `POST /channels/{id}/read` takes an optional `message_id` and moves the
    // caller's read marker back to just before that message ("mark unread").
    // An older hub ignores the body and marks the channel read, the opposite
    // of what was asked, so a client offers the action only on this string.
    "channels.markunread",
    // A channel can have `slowmode_secs` (one message per member per that
    // many seconds; `messages.slowmode.bypass` exempts). A refused send is a
    // 429 whose JSON body carries `retry_after_secs`.
    "channels.slowmode",
    // Voice works only in `voice` channels (decisions.md, "Voice lives in
    // voice channels"): the hub refuses a voice join, a voice move, an AFK
    // channel or an alliance voice grant anywhere else, and a text channel
    // can be switched to voice and back. A client that does not see this
    // string keeps offering voice in every channel, as such a hub allows.
    "channels.voice",
    // Edits in place for things the hub could only create and delete:
    // `PATCH /admin/emojis/{id}` (name), `PATCH /stickers/packs/{p}/stickers/{s}`
    // (name), `PATCH /soundboard/{id}` (emoji), and `GET /stickers/limits` for
    // pack managers. Gated so a client offers the edit only where re-creating,
    // which would change the id, is not the hub's only answer.
    "content.edit",
    // Every linked device reads and writes every DM (multi-device-dms.md):
    // device DM keys under `/identity/{pubkey}/device-keys`, the v3 envelope
    // (one body, one wrap of its key per device) on send and on federation,
    // 409 `devices_changed` with the current lists, the sender's own home
    // hubs mirrored, `dm_devices_changed` over the socket and the history
    // bundle route at pairing. A client sends v3 only where this is advertised
    // and the peer has at least one device record; v1 and v2 are gone.
    "dms.devices",
    // A plaintext DM may carry `plaintext_signer_cert`, so a paired device can
    // sign it with its subkey. Gated because an older hub verifies the
    // signature against the canonical key alone and refuses the send.
    "dms.plaintext.signercert",
    // A plaintext DM's signature is the v2 form, covering a client-chosen
    // message_id and created_at (sent alongside) and the member set. A client
    // seeing this signs v2; a hub without it still takes v1.
    "dms.plaintext.v2",
    // Adding and deleting custom emoji takes `emojis.manage`, no longer
    // `hub.appearance`; a role editor offers the permission only with this.
    "emojis.manage",
    // A refusal carries its fixed code in `x-wavvon-error-code` and the
    // values of its template in `x-wavvon-error-args` (refusal-codes.json),
    // so a client translates it.
    "errors.codes",
    // Hub events `member.joined` / `member.left` mean joining and leaving the
    // hub itself; the voice-channel pair is `voice.joined` / `voice.left`. On
    // an older hub `member.joined` still means a voice join, so an app must
    // not treat it as a greeting trigger without this string.
    "events.member.joined",
    // Friend requests, accepts and removals travel to both people's home
    // hubs (Wavvon-server#733). An older hub records a request carrying a
    // `hub_url` as accepted on the sender's side alone, so a client sends
    // one only with this.
    "friends.federated",
    // `/info` carries `created_at` (unix seconds): when the hub was created,
    // for the hub card. Omitted when unknown, so a client shows the date only
    // where the field can be present.
    "hub.createdat",
    // `PUT /admin/crest`, `/admin/crest/policy`, `PATCH /me` takes
    // `crest_hub_url`, members carry `crest` in `/users` and profiles, and
    // `PATCH /hub` and `/info` carry `spoken_languages`.
    "hub.crest",
    // `PATCH /hub` takes `landing_image` and `landing_colors`, and the
    // invite preview carries them with `description` and `online_count`.
    // An admin page must not offer fields an older hub would silently drop.
    "hub.landing",
    // `PUT /hub/languages` takes a `.wavvonlang` package (language-packs.md
    // §3), one per code; `DELETE /hub/languages/{sha256}` removes it.
    // A hub offers languages and never picks one. `GET /hub/languages`
    // lists them, `GET /hub/languages/{sha256}` serves one with immutable
    // caching, and `/info` carries `languages` while there is any.
    "hub.languages",
    // `DELETE /me` — a member can remove themselves from the hub: profile and
    // roles cleared, the pubkey kept as the anchor moderation and message
    // history point at. Gated because a client must not offer "leave this
    // community" against a hub that would answer 404, leaving the person
    // believing they left.
    "hub.leave",
    // GET/PUT /admin/settings/lockdown: one switch that stops new members
    // joining (and optionally holds back recent joiners), plus a join-rate
    // alert that can throw it. Events hub.lockdown and raid.suspected.
    "hub.lockdown",
    // An optional emoji per self-tag: `PATCH /admin/settings/tags` takes and
    // returns an `emoji` map, `/info` serves `self_tag_emoji`. The tag strings
    // and every search are unchanged.
    "hub.tagemoji",
    // The hub crest (hub-crest.md): `GET /crest`, `GET /crest/{pubkey}`.
    // `GET /hub/theme/{sha256}` serves the hub's theme in use (a
    // `.wavvontheme` package, themes.md §4) with immutable caching, and `/info`
    // carries `theme { sha256, has_preview }` while one is in use. The routes
    // that set a theme are `hub.themes`; this string still advertises the
    // public read, so a client fetches a theme only where it exists.
    "hub.theme",
    // `/info`'s `theme` carries `uploaded_at` (RFC 3339; when the package in
    // use was last uploaded). Gated so a client shows the upload date only
    // where it exists.
    "hub.theme.uploadedat",
    // Saved hub themes, one in use (Wavvon-server#561): `/hub/themes` (list,
    // create), `/hub/themes/{id}` (replace, delete), `/hub/themes/{id}/use`
    // and `/hub/themes/{id}/package`. Replaces `PUT`/`DELETE /hub/theme`.
    "hub.themes",
    // `widget_hidden` on `/me`: a member's opt-out of the public online
    // widget. The hub-wide widget routes this string once named are gone
    // (replaced by `hub.widgets`); the spelling stays because it is still
    // what advertises the opt-out.
    "hub.widget",
    // Saved widgets: `/admin/widgets` (list, create, `/{id}` replace and
    // delete, `/preview`), `GET /widget/{id}` and `GET /widget/{id}.json`.
    "hub.widgets",
    // A widget carries the admin's labels (`online_label`, `more_label`), a
    // layout (`order`, `align`, `button_place`, `density`) and a private
    // `note`, and no longer `lang`: the field set changed, and the input
    // refuses unknown fields, so a client sends the new ones only here.
    "hub.widgets.layout",
    // The identity is a stable id under a control chain held by one master
    // device (identity-control.md): `GET`/`POST /identity/{id}/control`,
    // controller candidates, and `control_chain` on `/auth/verify`.
    "identity.control",
    // `GET /invite-clients` (public) lists the clients an invite offers, and
    // `/admin/invite-clients` lets `hub.settings` list, add, edit, reorder and
    // remove them. A client shows the editor only where this is present.
    "invite.clients",
    // `POST /invites` accepts `bound_pubkey`: the invite admits that identity
    // and nobody else, and redeeming it also satisfies the admission
    // challenge. A client that cannot see this string must not offer the
    // field — the hub would ignore it and mint an ordinary bearer code while
    // the admin believed they had named someone, which is the one failure
    // this feature exists to prevent.
    "invites.bound",
    // `POST /invites` takes an optional `code` the creator chooses (3–32 of
    // a-z, 0-9, - and _, case-insensitive; 409 when taken).
    "invites.customcode",
    // Names on the hub-to-hub links: `GET /alliances/pending-invites` carries
    // `member_hub_names` and `shared_channel_count` (null from an inviter
    // that did not send them), `GET /alliances` carries `member_hub_names`,
    // and `GET /badges` / `GET /badges/pending` carry the issuing hub's
    // `issuer_name` / `from_hub_name`. On an older hub the fields are absent.
    "links.names",
    // `GET /users`, `GET /conversations/{id}/messages` and `GET
    // /admin/reports` honour `limit` + a keyset `cursor`. Without this the
    // hub ignores both and returns one truncated page — a client that pages
    // to exhaustion against an older hub sees a short list, not an error.
    "list.cursor",
    // `limit` + keyset `cursor` on the admin lists that grow with the hub:
    // `GET /hub/members` and `/admin/banlist/entries` (both used to stop at
    // 1000 rows without saying so), `/admin/certs` and
    // `/admin/survey/responses`. A client walking pages against a hub that
    // does not advertise this would get the same first page forever.
    "list.cursor.admin",
    // The same `limit` + keyset `cursor` dialect on the rest of the lists that
    // grow with use: `GET /moderation/bans`, `/moderation/mutes`, `/invites`,
    // `/hub/pending`, `/conversations`, `/channels/{id}/pins` and
    // `/channels/{id}/polls`. A second string rather than widening
    // `list.cursor`, because a client that pages one of these against a hub
    // advertising only `list.cursor` would page an endpoint that ignores the
    // cursor and hand back the first page over and over.
    "list.cursor.lists",
    // Leaving, a hub kick and a ban end membership the same way, and
    // `GET /users/{pubkey}/profile` of a former member carries
    // `former_member: true` with the name alone (plus `exit` for a caller who
    // may kick or ban). On an older hub a kicked or banned member's profile
    // was served whole, so a client shows "former member" only here.
    "members.former",
    // A role carries `mentionable`, set with `roles.manage`. `@Role Name`
    // (the whole name, case-insensitive) notifies its holders who can read
    // the channel when the role is mentionable, and any role from a sender
    // holding `messages.mention_everyone`, which also makes `@everyone`
    // notify every member who can read it. Inbox kinds `role` and
    // `everyone`. Without it a client offers no role in the mention picker
    // and no mentionable switch.
    "mentions.roles",
    // A message may carry `masquerade { name, avatar_url }`, shown instead
    // of the sender's own, with the real sender beside it (bridges, webhooks).
    "messages.masquerade",
    // `GET /moderation/banlist-flags` and its dismiss route: the hub raises an
    // item when a `soft-flag` ban-list source lists someone it admits, or a
    // member a sync newly finds listed. A client shows the list only here.
    "moderation.banlistflags",
    // What the Moderation settings pages show: reports carry
    // `message_author_pubkey`, banlist flags `source_name`, ban-list sources
    // `name` and `entry_count`, the lockdown settings `last_lockdown`, and
    // `GET /admin/audit-log` takes `staff_only`. Role assignments, hub
    // settings changes, invites and moderator message deletions are events
    // (`role.assigned`, `role.unassigned`, `hub.updated`, `invite.created`,
    // `message.deleted_by_moderator`), and a report's ban is `member.banned`.
    // Without it a client must not show those columns, or read an empty
    // staff log as nothing having happened.
    "moderation.pages",
    // `GET /notifications` lists the member's mentions and replies on this hub,
    // read once the channel's read marker passes them, and `GET
    // /channels/unread` carries `mention_count`. A client shows a red number
    // on a hub tab and the Activity list only where this is present.
    "notifications.inbox",
    // The permission catalogue is served by the hub and no longer copied into
    // each client: GET /permissions lists every id with its scope, and
    // GET /users/{pubkey}/permissions/why explains one answer. A client that
    // cannot see this string is talking to a hub whose permission ids are the
    // old snake_case set, so it must keep rendering its own built-in list —
    // the two spellings share no ids, and there is no dual-reading period
    // (permissions.md §6).
    "permissions.catalogue",
    // Each `GET /permissions` entry carries `category`, the section a roles
    // screen shows it under. Without it a client shows one flat section.
    "permissions.categories",
    // Web Push for a closed web client (push.rs): `GET /push/vapid-key`,
    // `PUT`/`DELETE /push/subscriptions` with the client's notify modes. A
    // mention, a reply or a DM to a member with no socket open is pushed with
    // only the hub, the channel or conversation and the kind, never text.
    "push.web",
    // The push subscription's notify also carries `hub_until` and
    // `channels_until`, epoch-ms deadlines of a timed mute; past one, that
    // mode counts as unset. An older hub ignores them and keeps a timed mute
    // silent until the client next re-sends its modes.
    "push.web.muteuntil",
    // The hub's admin can be a recovery guardian: the permission
    // `identity.recovery.approve` decides at `/admin/identity-recovery`, and
    // the hub signs an attestation for the approval.
    "recovery.admin.guardian",
    // The admins' own text on how they decide as a guardian: `recovery_admin_text`
    // in `PATCH /hub` and `GET /hub/settings`, `admin_guardian_text` in
    // `GET /identity/{id}/recovery/guardians`.
    "recovery.admin.guardiantext",
    // A recovery policy counts only when the head of the control chain carries
    // it: `PUT /identity/{id}/recovery-policy` refuses any other. For 30 days
    // after a change, `GET /identity/{id}/recovery/earlier` names the policies a
    // recovery may still start from, with every guardian proven.
    "recovery.anchored",
    // Recovery by guardians (identity-recovery-guardians.md): the signed
    // policy at `/identity/{id}/recovery-policy`, recovery requests opened at
    // any home hub and forwarded between them, factor proofs, the master's
    // cancel (refused once every guardian is proven), the vouch the running
    // hub signs when the wait ends, and the phrase lookup.
    "recovery.guardians",
    // A passkey guardian is registered at this hub on the page it serves at
    // `/recovery/passkey`, and proved there for a request.
    "recovery.passkey",
    // `POST /recovery/passkey/lookups` and the page's `?lookup=` mode: the
    // recover screen finds an identity by a discoverable passkey.
    "recovery.passkey.lookup",
    // An authenticator-app guardian: enrolled here, the secret copied to every
    // home hub, checked at the hub running the recovery.
    "recovery.totp",
    // `PUT /roles/order` reorders every role below the caller in one call.
    // Without it a client renumbers roles with one PATCH each, which can
    // half-apply, so it offers drag reordering only where this is present.
    "roles.order",
    // `PUT /roles/order` takes `builtin-everyone` too, so a role can rank
    // below it.
    "roles.order.everyone",
    // A role carries `talk_power` (0 to 1,000,000), read on every role and
    // set on `POST /roles` and `PATCH /roles/{id}`. Without it a hub can have
    // a channel `min_talk_power` that no role can meet.
    "roles.talkpower",
    // `screen_share_start` takes `audience: "room"`: the stream is listed,
    // announced and relayed only to the sharer's voice room.
    "screenshare.audience",
    // `/info` and `GET /hub/settings` carry `stream_limits` (max width, height,
    // fps, kbps; each absent when uncapped), `PATCH /hub` sets them, and a
    // `screen_share_start` declaring more is refused (#278). An older hub has
    // no caps to show and ignores the declared values.
    "screenshare.limits",
    // `GET /hub/settings` carries `lobby_enabled` and `challenge_difficulty`,
    // Gated so a
    // settings page shows the stored value only where the hub serves it; on an
    // older hub an absent field would read as the default, not as unknown.
    "settings.readback",
    // `GET /soundboard/settings` serves the hub's maximum clip duration and
    // byte cap, `PATCH /soundboard/settings` sets the duration (1-60 s,
    // `voice.soundboard.manage`), and an upload is held to it. Gated so the
    // trimmer shows "of N s maximum" only where the number is real; an older
    // hub holds every clip to 10 s.
    "soundboard.cliplimit",
    // Sticker packs, copies fetched from the hub that published them, and
    // `sticker_id` on a message (stickers.md). Gated so a client offers the
    // picker only where `POST /channels/{id}/stickers` exists.
    "stickers",
    // `POST /stickers/hold` has this hub hold another hub's sticker for a
    // member's saved collection, so its image reads from here
    // (Wavvon-clients#1092).
    "stickers.hold",
    // Screen-share streams over WebRTC through the hub (screen-share-sfu.md):
    // after `screen_share_start`, the sharer sends `stream_publish_offer` and
    // a viewer `stream_view_offer`, answered with SDP. A client carries
    // streams this way only here.
    "streams.webrtc",
    // `GET /survey/current` carries `answered`: whether the caller has
    // answered the onboarding survey. A client prompts only when it is false;
    // without it a client cannot tell and asks again (Wavvon-clients#745).
    "survey.answered",
    // A member of an allied hub can join voice in a channel this hub shares
    // with that alliance: the mint route on their hub, the grant field on
    // `/auth/verify` here, and the visitor scope behind it (alliances.md).
    // Gated because a client that cannot see this string must not offer a
    // voice affordance on an alliance channel it would then fail to join.
    "voice.alliance",
    // Voice keys are wrapped to device DM keys (multi-device-dms-plan.md
    // section 3): `voice_join` carries a `device_record`, the roster hands it
    // to the room's peers, and the key messages carry device ids. The
    // `dh-key` routes are gone. A client uses device-keyed voice only here.
    "voice.devicekeys",
    // `voice_hands` (who has a hand up, to everyone in the room) and
    // `voice_talk_granted` over the WebSocket. Without them a moderator only
    // learns of a raised hand by polling, and the member granted the floor
    // never learns it, so a client offers the raise-hand flow only here.
    "voice.hands",
    // `POST /channels/{id}/voice-kick/{pubkey}` (`voice.kick`) takes a member
    // out of one voice room and sends them `voice_kicked`; membership is
    // untouched. A client offers the action, and handles the message without
    // reconnecting, only here.
    "voice.kick",
    // `voice.screen_share` and `voice.camera` are separate grants from
    // `voice.join` (#277). A client may hide the share and camera buttons where
    // the member lacks them only on a hub that says so; an older hub gates
    // both on `voice.join` alone.
    "voice.media.permissions",
    // `voice_self_state` is accepted and relayed as
    // `voice_participant_self_state`, and voice rosters carry `muted` and
    // `deafened`. A client shows a the mute icon of a participant only here: an
    // older hub sends neither, and "absent" must not read as "unmuted".
    "voice.mute.state",
    // The stage is the room's: `POST`/`DELETE /channels/{id}/voice-pins/{pubkey}`
    // (`voice.stage`), `GET /channels/{id}/voice-pins`, and `voice_pins`
    // snapshots to the room. A client shows pins as shared only here; an older
    // hub has no stage of its own.
    "voice.pins",
    // `min_talk_power` gates transmitting, not joining, and the floor is
    // granted by a moderator rather than taken with `raise-hand`. Two things
    // a client may only do once it sees this string: read `may_speak` on
    // `voice_joined` — an older hub never sends it, and defaulting a missing
    // field to "muted" would silence every member on every hub that predates
    // this — and offer the grant route, which an older hub answers 404. On an
    // older hub a raised hand is still how the threshold is cleared.
    "voice.talk",
    // Voice over WebRTC data channels (voice-transport-v3.md): after
    // `voice_joined`, `voice_rtc_offer` with the token is answered by
    // `voice_rtc_answer`. A client picks this transport only here.
    "voice.webrtc",
    // `GET /info` carries `message_disclosures`: each active outgoing webhook
    // subscribed to a message event, with the channels it covers and the host
    // of its URL. Derived, not a setting. A client shows the card line only
    // here: on an older hub an absent list means nothing.
    "webhooks.disclosure",
    // Webhook deliveries (app dispatch, outgoing webhooks) carry
    // `X-Wavvon-Signature-V1` over the timestamp and the body. Advertised so a
    // program can tell a hub that never sends it from a replayed request
    // stripped of it, and refuse the second.
    "webhooks.signedtimestamp",
    // `POST /ws/ticket` and `/ws?ticket=`: a client that sees this opens
    // its socket with a single-use ticket instead of the session token, so
    // the token stays out of URLs (and the logs that keep them).
    "ws.ticket",
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sorted_and_unique() {
        let mut sorted = CAPABILITIES.to_vec();
        sorted.sort_unstable();
        assert_eq!(CAPABILITIES, sorted.as_slice(), "keep CAPABILITIES sorted");

        sorted.dedup();
        assert_eq!(CAPABILITIES.len(), sorted.len(), "duplicate capability");
    }

    /// One spelling, so a client's string literal either matches or the
    /// capability was never advertised — no "was it a dash or a dot" bugs.
    #[test]
    fn names_are_lowercase_dotted() {
        for cap in CAPABILITIES {
            assert!(!cap.is_empty(), "empty capability string");
            assert!(
                cap.split('.').all(|part| !part.is_empty()
                    && part
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())),
                "capability {cap:?} must be lowercase alphanumeric segments joined by dots",
            );
        }
    }
}
