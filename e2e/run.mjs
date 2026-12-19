// End-to-end against real hub binaries, not an in-process `AppState`.
//
// The integration suite under `crates/hub/tests` builds its own state and
// starts no process, so it cannot see anything that lives in migrations,
// bootstrap, config or the CLI — which is most of what an operator meets
// first. Every bug this harness has found was invisible to that suite for
// exactly that reason: a fresh hub is `invite_only`, and the in-process tests
// never wrote the setting, so `is_invite_only` answered false there and two
// hubs with default settings could never form an alliance.
//
// Several hubs is still one repo: two hubs are two processes of one binary.
// The stages that genuinely need a second checkout — the discovery site, and
// anything driving a browser from the clients repo — live in the monorepo's
// own `e2e-topology/`, which imports this file's `lib.mjs`.
//
// Usage:  node e2e/run.mjs [stage...]
//         stages: hubs alliance voice certs permissions pgupgrade challenge alliancesplit
//                 allianceroles alliancedelegate alliancepeople alliancestress alliancechurn alliancedrift linknames stickers attachments farm crossfarm
//                 (default: all)
//         E2E_VERBOSE=1 to stream every process's output.

import {
  ROOT, authenticate, check, checkEq, dbName, farm, farmToken, freshDb, hub,
  hubBinary, identity, identityFromSeed, json, port, psql, report, run, scenario,
  start, teardown, tempDir, waitForHttp,
} from "./lib.mjs";
import { existsSync, mkdtempSync, readdirSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { deflateSync } from "node:zlib";

const want = new Set(process.argv.slice(2).length ? process.argv.slice(2)
  : ["hubs","alliance","voice","certs","permissions","pgupgrade","challenge","alliancesplit","allianceroles","alliancepeople","alliancestress","alliancechurn","alliancedrift","linknames","stickers","attachments","farm","crossfarm"]);

if (!existsSync(hubBinary())) {
  console.error(`No hub binary at ${hubBinary()}\n  cargo build -p wavvon-hub`);
  process.exit(2);
}

// The hub carrying the *previous* PostgreSQL major. A binary bundles exactly
// one archive, chosen at build time by POSTGRESQL_VERSION, so a genuine major
// upgrade needs two of them — there is no arranging it from one.
const OLD_HUB_BINARY = process.env.E2E_OLD_HUB_BIN
  ?? join(ROOT, "target-pg17/debug/wavvon-hub.exe");

if (want.has("pgupgrade") && !existsSync(OLD_HUB_BINARY)) {
  console.error(
    `No previous-major hub binary at ${OLD_HUB_BINARY}\n` +
    `  POSTGRESQL_VERSION="=17.6.0" cargo build -p wavvon-hub --target-dir target-pg17\n` +
    `  or point E2E_OLD_HUB_BIN at one you have.`,
  );
  process.exit(2);
}

const state = {};

const crcTable = Array.from({ length: 256 }, (_, n) => {
  let c = n;
  for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  return c >>> 0;
});
const crc32 = (buf) => {
  let c = 0xffffffff;
  for (const b of buf) c = crcTable[(c ^ b) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
};
const pngChunk = (type, data) => {
  const len = Buffer.alloc(4);
  len.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([len, body, crc]);
};
// A w x h RGB PNG with a gradient, so two seeds are two images.
const png = (w, h, seed) => {
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(w, 0);
  ihdr.writeUInt32BE(h, 4);
  ihdr[8] = 8;
  ihdr[9] = 2;
  const stride = 1 + w * 3;
  const raw = Buffer.alloc(stride * h);
  for (let y = 0; y < h; y++) {
    for (let x = 0; x < w; x++) {
      const o = y * stride + 1 + x * 3;
      raw[o] = seed;
      raw[o + 1] = (x * 4) & 255;
      raw[o + 2] = (y * 4) & 255;
    }
  }
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    pngChunk("IHDR", ihdr),
    pngChunk("IDAT", deflateSync(raw)),
    pngChunk("IEND", Buffer.alloc(0)),
  ]);
};


try {
  // ── hubs ────────────────────────────────────────────────────────────────
  if (want.has("hubs") || want.has("alliance") || want.has("voice")
      || want.has("certs")) {
    state.ownerA = identity();
    state.ownerB = identity();
    state.hubA = await hub("hub-a", state.ownerA);
    state.hubB = await hub("hub-b", state.ownerB);

    await scenario("two hubs boot with separate identities and databases", async () => {
      const a = await json(`${state.hubA.url}/info`);
      const b = await json(`${state.hubB.url}/info`);
      checkEq(a.status, 200, "hub A /info");
      checkEq(b.status, 200, "hub B /info");
      check(a.body.public_key && b.body.public_key, "both hubs must report a pubkey");
      check(
        a.body.public_key !== b.body.public_key,
        "two hubs sharing an identity means they shared a working directory",
      );
      check(
        a.body.capabilities.includes("voice.alliance"),
        `hub A must advertise voice.alliance, got ${a.body.capabilities}`,
      );
    });

    await scenario("the seeded owner pubkey really is the owner", async () => {
      const v = await authenticate(state.hubA.url, state.ownerA);
      checkEq(v.status, 200, `owner auth on hub A: ${JSON.stringify(v.body)}`);
      state.tokenA = v.body.token;
      const vb = await authenticate(state.hubB.url, state.ownerB);
      checkEq(vb.status, 200, `owner auth on hub B: ${JSON.stringify(vb.body)}`);
      state.tokenB = vb.body.token;

      // Creating a channel needs a real permission, so this proves ownership
      // rather than merely proving a session.
      const ch = await json(`${state.hubA.url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({ name: "war-room", channel_type: "voice" }),
      });
      checkEq(ch.status, 201, `owner should create a channel: ${JSON.stringify(ch.body)}`);
      state.channelA = ch.body.id;

      // A fresh hub is invite_only (hub 10f3e2d, 2026-07-06), so anyone who is
      // not the seeded owner needs a code. Minted once here for hub B, whose
      // members are the visitors in the voice stage.
      const inv = await json(`${state.hubB.url}/invites`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenB}` },
        body: JSON.stringify({}),
      });
      check(
        inv.status === 200 || inv.status === 201,
        `hub B should mint a member invite: ${inv.status} ${JSON.stringify(inv.body)}`,
      );
      state.inviteB = inv.body.code;
      check(state.inviteB, `invite response should carry a code, got ${JSON.stringify(inv.body)}`);
    });
  }

  // ── alliance ────────────────────────────────────────────────────────────
  if (want.has("alliance") || want.has("voice")) {
    await scenario("two hubs form an alliance and share a channel across it", async () => {
      const al = await json(`${state.hubA.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({ name: "Topology Pact" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      state.allianceId = al.body.id;

      const share = await json(
        `${state.hubA.url}/alliances/${state.allianceId}/channels`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${state.tokenA}` },
          body: JSON.stringify({ channel_id: state.channelA }),
        },
      );
      checkEq(share.status, 200, `share channel: ${JSON.stringify(share.body)}`);

      const inv = await json(`${state.hubA.url}/alliances/${state.allianceId}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenA}` },
      });
      checkEq(inv.status, 200, `mint alliance invite: ${JSON.stringify(inv.body)}`);

      // Hub B joins through its *own* endpoint, which calls hub A and mirrors
      // the alliance locally — the two-hub handshake this stage exists for.
      const joined = await json(`${state.hubB.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenB}` },
        body: JSON.stringify({
          inviter_hub_url: state.hubA.url,
          alliance_id: state.allianceId,
          invite_token: inv.body.token,
          own_hub_url: state.hubB.url,
        }),
      });
      checkEq(joined.status, 200, `hub B joins: ${JSON.stringify(joined.body)}`);

      const detail = await json(`${state.hubA.url}/alliances/${state.allianceId}`, {
        headers: { Authorization: `Bearer ${state.tokenA}` },
      });
      checkEq(detail.body.members.length, 2, "hub A should see two members");
    });

    await scenario("hub B sees hub A's shared channel over federation", async () => {
      const shared = await json(
        `${state.hubB.url}/alliances/${state.allianceId}/channels`,
        { headers: { Authorization: `Bearer ${state.tokenB}` } },
      );
      checkEq(shared.status, 200, `list shared channels from B: ${JSON.stringify(shared.body)}`);
      const remote = shared.body.find((c) => c.channel_id === state.channelA);
      check(
        remote,
        `hub B must see A's channel through federation, got ${JSON.stringify(shared.body)}`,
      );
      checkEq(remote.hub_public_key, (await json(`${state.hubA.url}/info`)).body.public_key,
        "the shared entry must be attributed to hub A");
    });
  }

  // ── alliance voice ──────────────────────────────────────────────────────
  if (want.has("voice")) {
    await scenario("a member of hub B is admitted to hub A's voice room", async () => {
      // A plain member of B, not its owner: the grant is about membership.
      const visitor = identity();
      const v = await authenticate(state.hubB.url, visitor, { invite_code: state.inviteB });
      checkEq(v.status, 200, `visitor auth on hub B: ${JSON.stringify(v.body)}`);
      const visitorToken = v.body.token;

      const minted = await json(
        `${state.hubB.url}/alliances/${state.allianceId}/voice-grant`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${visitorToken}` },
          body: JSON.stringify({ channel_id: state.channelA }),
        },
      );
      checkEq(minted.status, 200, `hub B mints a grant: ${JSON.stringify(minted.body)}`);
      checkEq(minted.body.owner_hub_url, state.hubA.url, "the grant must name hub A");
      checkEq(minted.body.channel_name, "war-room", "the grant should carry the room's name");

      // Redeemed at hub A, where the visitor has never been seen before.
      const admitted = await authenticate(state.hubA.url, visitor, {
        alliance_voice_grant: minted.body.grant,
      });
      checkEq(admitted.status, 200, `hub A admits the visitor: ${JSON.stringify(admitted.body)}`);
      checkEq(admitted.body.scope, "alliance_voice", "a visitor must not get a member session");
      const vt = admitted.body.token;

      // The relay coordinates are the whole reason /info is on the allowlist.
      const info = await json(`${state.hubA.url}/info`, {
        headers: { Authorization: `Bearer ${vt}` },
      });
      checkEq(info.status, 200, "a visitor must be able to read /info");
      check(
        info.body.capabilities?.includes("voice.webrtc"),
        "the visitor needs to know how to reach the relay",
      );

      // And nothing else on hub A.
      for (const path of ["/users", "/channels", "/conversations", "/me"]) {
        const r = await json(`${state.hubA.url}${path}`, {
          headers: { Authorization: `Bearer ${vt}` },
        });
        checkEq(r.status, 403, `${path} must be closed to a voice visitor`);
      }
    });

    await scenario("the owner closes a room to the alliance with a channel grant", async () => {
      const visitor = identity();
      const vb = await authenticate(state.hubB.url, visitor, { invite_code: state.inviteB });
      checkEq(vb.status, 200, `second visitor auth on hub B: ${JSON.stringify(vb.body)}`);
      const minted = await json(
        `${state.hubB.url}/alliances/${state.allianceId}/voice-grant`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${vb.body.token}` },
          body: JSON.stringify({ channel_id: state.channelA }),
        },
      );
      checkEq(minted.status, 200, `mint for the policy check: ${JSON.stringify(minted.body)}`);

      // Through hub A's own channel-permission route: the base role every
      // visitor holds is denied voice.join on this one room.
      const base = `alleati-${state.allianceId}`;
      const closed = await json(
        `${state.hubA.url}/channels/${state.channelA}/permissions/${base}`,
        {
          method: "PUT",
          headers: { Authorization: `Bearer ${state.tokenA}` },
          body: JSON.stringify({ allow: [], deny: ["voice.join"] }),
        },
      );
      checkEq(closed.status, 200, `hub A closes the room: ${JSON.stringify(closed.body)}`);

      const refused = await authenticate(state.hubA.url, visitor, {
        alliance_voice_grant: minted.body.grant,
      });
      checkEq(refused.status, 403, "a closed room must refuse the visit");
      check(
        String(refused.body).includes("voice_join_not_granted"),
        `expected voice_join_not_granted, got ${JSON.stringify(refused.body)}`,
      );

      const reopened = await json(
        `${state.hubA.url}/channels/${state.channelA}/permissions/${base}`,
        {
          method: "PUT",
          headers: { Authorization: `Bearer ${state.tokenA}` },
          body: JSON.stringify({ allow: ["voice.join"], deny: [] }),
        },
      );
      checkEq(reopened.status, 200, "and the room reopens with the grant put back");
    });
  }

  // ── certs ───────────────────────────────────────────────────────────────
  if (want.has("certs")) {
    await scenario("hub A pulls a candidate's certs from the issuer it trusts", async () => {
      // A member of hub B, certified there.
      const newcomer = identity();
      const nb = await authenticate(state.hubB.url, newcomer, { invite_code: state.inviteB });
      checkEq(nb.status, 200, `newcomer auth on hub B: ${JSON.stringify(nb.body)}`);

      const issued = await json(`${state.hubB.url}/admin/certs/${newcomer.pubkey}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenB}` },
        body: JSON.stringify({}),
      });
      checkEq(issued.status, 201, `hub B certifies its member: ${JSON.stringify(issued.body)}`);

      const hubBInfo = await json(`${state.hubB.url}/info`);
      const issuerPubkey = hubBInfo.body.public_key;

      // Hub A trusts hub B — and knows where to reach it. Trust without an
      // address is the case the next scenario covers.
      const settings = await json(`${state.hubA.url}/admin/settings/certs`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({
          cert_others: "refuse",
          cert_trusted_issuers: [issuerPubkey],
          cert_issuer_urls: { [issuerPubkey]: state.hubB.url },
        }),
      });
      checkEq(settings.status, 204, `hub A sets its cert policy: ${JSON.stringify(settings.body)}`);

      // An invite, because a fresh hub is invite_only and that gate is a
      // different one — this scenario is about the cert gate behind it.
      const inv = await json(`${state.hubA.url}/invites`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({}),
      });
      check(inv.status === 200 || inv.status === 201, `hub A mints an invite: ${JSON.stringify(inv.body)}`);

      // The point: the client presents no certifications at all, because no
      // client ever does. Hub A fetches the portfolio from hub B itself.
      const admitted = await authenticate(state.hubA.url, newcomer, {
        invite_code: inv.body.code,
      });
      checkEq(
        admitted.status,
        200,
        `hub A must admit a member its trusted issuer vouches for: ${JSON.stringify(admitted.body)}`,
      );
      state.certInvite = inv.body.code;
      state.certIssuerPubkey = issuerPubkey;
    });

    await scenario("an issuer with no address is trusted but not pulled", async () => {
      const stranger = identity();
      // Same trust, address removed: nothing pushes a cert, so there is
      // nothing left to admit them on.
      const settings = await json(`${state.hubA.url}/admin/settings/certs`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({
          cert_others: "refuse",
          cert_trusted_issuers: [state.certIssuerPubkey],
          cert_issuer_urls: {},
        }),
      });
      checkEq(settings.status, 204, "hub A drops the issuer's address");

      const inv = await json(`${state.hubA.url}/invites`, {
        method: "POST",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({}),
      });
      check(inv.status === 200 || inv.status === 201, "hub A mints a second invite");

      // The auth limiter is 10 burst, 1/s, per IP — and every hub in this
      // harness is reached from 127.0.0.1, so a stage that authenticates a few
      // times in a row runs the budget down and gets a 429 where it expected a
      // verdict. Let it refill rather than reading rate limiting as a policy
      // decision.
      await new Promise((r) => setTimeout(r, 4000));
      const refused = await authenticate(state.hubA.url, stranger, {
        invite_code: inv.body.code,
      });
      checkEq(refused.status, 403, "with no address to pull from, the gate holds");
      check(
        String(refused.body).includes("cert_required"),
        `expected cert_required, got ${JSON.stringify(refused.body)}`,
      );

      // Leave hub A open again: later stages authenticate against it.
      await json(`${state.hubA.url}/admin/settings/certs`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${state.tokenA}` },
        body: JSON.stringify({ cert_others: "lobby" }),
      });
    });
  }

// ── permissions ─────────────────────────────────────────────────────────
  //
  // The permission rebuild's first three items (server #37, #38, #39), against
  // a real binary rather than an in-process `AppState`. Two of the three are
  // reachable over HTTP alone; the voice gate is not, because voice admission
  // is a WebSocket message and the leak it can cause is the *absence* of one.
  if (want.has("permissions")) {
    const owner = identity();
    const h = await hub("hub-perms", owner);
    const ov = await authenticate(h.url, owner);
    checkEq(ov.status, 200, `owner auth: ${JSON.stringify(ov.body)}`);
    const ownerToken = ov.body.token;
    const asOwner = { Authorization: `Bearer ${ownerToken}` };

    const post = (path, token, body) => json(`${h.url}${path}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    });
    const patch = (path, token, body) => json(`${h.url}${path}`, {
      method: "PATCH",
      headers: { Authorization: `Bearer ${token}` },
      body: JSON.stringify(body),
    });
    const put = (path, token) => json(`${h.url}${path}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${token}` },
    });
    /** Deny a permission for @everyone on one channel. */
    const denyEveryone = (channelId, deny) => json(
      `${h.url}/channels/${channelId}/permissions/builtin-everyone`,
      {
        method: "PUT",
        headers: asOwner,
        body: JSON.stringify({ allow: [], deny }),
      },
    );
    const channelIds = async (token) => {
      const r = await json(`${h.url}/channels`, { headers: { Authorization: `Bearer ${token}` } });
      checkEq(r.status, 200, "list channels");
      return r.body.map((c) => c.id);
    };

    /** Open a member WebSocket and collect every frame it is sent.
     *
     *  Both halves of the split need this. The gate is a reply to a message;
     *  the leak is a frame that must never arrive, and only a real socket can
     *  say "nothing came" — an HTTP check would pass with the subscription
     *  wide open. */
    async function socket(token) {
      const ws = new WebSocket(`${h.url.replace("http://", "ws://")}/ws?token=${token}`);
      const frames = [];
      ws.addEventListener("message", (ev) => {
        try { frames.push(JSON.parse(ev.data)); } catch { /* binary voice frames */ }
      });
      await new Promise((resolve, reject) => {
        ws.addEventListener("open", resolve, { once: true });
        ws.addEventListener("error", () => reject(new Error("ws failed to open")), { once: true });
      });
      return {
        send: (m) => ws.send(JSON.stringify(m)),
        /** First frame of one of `types`, or null once `ms` has passed. */
        await: async (types, ms = 6000) => {
          const deadline = Date.now() + ms;
          for (;;) {
            const hit = frames.find((f) => types.includes(f.type));
            if (hit) return hit;
            if (Date.now() >= deadline) return null;
            await new Promise((r) => setTimeout(r, 50));
          }
        },
        frames,
        close: () => ws.close(),
      };
    }

    await scenario("an unknown permission string is refused, and nothing is written", async () => {
      const bad = await post("/roles", ownerToken, {
        name: "Typo", priority: 50, permissions: ["channels.manage", "roles.manege"],
      });
      checkEq(bad.status, 400, `a bogus permission must be refused: ${JSON.stringify(bad.body)}`);
      check(
        JSON.stringify(bad.body).includes("roles.manege"),
        `the refusal should name the offending string, got ${JSON.stringify(bad.body)}`,
      );

      const roles = await json(`${h.url}/roles`, { headers: asOwner });
      check(
        !roles.body.some((r) => r.name === "Typo"),
        "a refused create must not leave the role behind",
      );
    });

    await scenario("a rejected update does not half-apply", async () => {
      const made = await post("/roles", ownerToken, {
        name: "Renameable", priority: 40, permissions: ["messages.manage"],
      });
      checkEq(made.status, 201, `create: ${JSON.stringify(made.body)}`);

      // Name and permissions in one call, one string bad. The hub applies the
      // name in its own statement before rewriting permissions, so validating
      // late would commit the rename behind the 400.
      const bad = await patch(`/roles/${made.body.id}`, ownerToken, {
        name: "Renamed", permissions: ["messages.manage", "not_a_permission"],
      });
      checkEq(bad.status, 400, `bad update must be refused: ${JSON.stringify(bad.body)}`);

      const roles = await json(`${h.url}/roles`, { headers: asOwner });
      const after = roles.body.find((r) => r.id === made.body.id);
      checkEq(after?.name, "Renameable", "a refused update must not have renamed the role");
    });

    // The delegate every escalation below is attempted from: it can manage
    // roles and channels, and holds nothing else beyond what @everyone carries.
    const delegateRole = await post("/roles", ownerToken, {
      name: "Delegate", priority: 50, permissions: ["roles.manage", "channels.manage"],
    });
    checkEq(delegateRole.status, 201, `delegate role: ${JSON.stringify(delegateRole.body)}`);
    const enforcer = await post("/roles", ownerToken, {
      name: "Enforcer", priority: 20, permissions: ["moderation.ban.permanent"],
    });
    checkEq(enforcer.status, 201, `enforcer role: ${JSON.stringify(enforcer.body)}`);

    const invite = await post("/invites", ownerToken, {});
    check(invite.status === 200 || invite.status === 201, `member invite: ${invite.status}`);
    const delegate = identity();
    const dv = await authenticate(h.url, delegate, { invite_code: invite.body.code });
    checkEq(dv.status, 200, `delegate auth: ${JSON.stringify(dv.body)}`);
    const delegateToken = dv.body.token;
    const grant = await put(`/users/${delegate.pubkey}/roles/${delegateRole.body.id}`, ownerToken);
    checkEq(grant.status, 200, `grant the delegate role: ${JSON.stringify(grant.body)}`);

    await scenario("a delegate cannot hand out a permission it does not hold", async () => {
      // Every priority below is *under* the delegate's own 50, so the rank
      // guard that already existed lets all four through. The escalation never
      // needed rank: a role beneath you can carry permissions above you.
      const minted = await post("/roles", delegateToken, {
        name: "Sneak", priority: 49, permissions: ["moderation.ban.permanent"],
      });
      checkEq(minted.status, 403, `minting: ${JSON.stringify(minted.body)}`);

      const own = await post("/roles", delegateToken, {
        name: "Greeter", priority: 49, permissions: ["messages.send", "channels.manage"],
      });
      checkEq(own.status, 201, `what it does hold must still work: ${JSON.stringify(own.body)}`);

      const widened = await patch(`/roles/${own.body.id}`, delegateToken, {
        permissions: ["messages.send", "moderation.ban.permanent"],
      });
      checkEq(widened.status, 403, `widening: ${JSON.stringify(widened.body)}`);

      const assigned = await put(
        `/users/${delegate.pubkey}/roles/${enforcer.body.id}`, delegateToken,
      );
      checkEq(assigned.status, 403, `assigning to itself: ${JSON.stringify(assigned.body)}`);

      // The fourth door, and the widest: creating an invite needs
      // manage_channels, not manage_roles, so without this guard anyone who
      // could invite people could redeem a role-granting code as a second
      // identity.
      const viaInvite = await post("/invites", delegateToken, {
        grant_role_id: enforcer.body.id,
      });
      checkEq(viaInvite.status, 403, `via a role-granting invite: ${JSON.stringify(viaInvite.body)}`);
    });

    await scenario("the owner is unaffected by the ceiling", async () => {
      const ok = await put(`/users/${delegate.pubkey}/roles/${enforcer.body.id}`, ownerToken);
      checkEq(ok.status, 200, `the owner may assign it: ${JSON.stringify(ok.body)}`);
    });

    // ── the split ───────────────────────────────────────────────────────
    const member = identity();
    const mv = await authenticate(h.url, member, { invite_code: invite.body.code });
    checkEq(mv.status, 200, `member auth: ${JSON.stringify(mv.body)}`);
    const memberToken = mv.body.token;

    const lobby = await post("/channels", ownerToken, { name: "lobby", channel_type: "voice" });
    checkEq(lobby.status, 201, `lobby: ${JSON.stringify(lobby.body)}`);
    const raid = await post("/channels", ownerToken, { name: "raid", channel_type: "voice" });
    checkEq(raid.status, 201, `raid: ${JSON.stringify(raid.body)}`);
    const vault = await post("/channels", ownerToken, { name: "vault" });
    checkEq(vault.status, 201, `vault: ${JSON.stringify(vault.body)}`);

    await scenario("denying read alone no longer hides a channel", async () => {
      checkEq((await denyEveryone(lobby.body.id, ["messages.read"])).status, 200, "deny read");
      const visible = await channelIds(memberToken);
      check(
        visible.includes(lobby.body.id),
        "a channel the member may still join has to reach the client, or the permission is inert",
      );

      // Hiding it is two denials now, and that is the documented price.
      checkEq(
        (await denyEveryone(vault.body.id, ["messages.read", "voice.join"])).status, 200,
        "deny both",
      );
      const after = await channelIds(memberToken);
      check(!after.includes(vault.body.id), "denying both must hide the channel");
    });

    await scenario("denying voice leaves the text channel working", async () => {
      checkEq((await denyEveryone(raid.body.id, ["voice.join"])).status, 200, "deny voice");
      const visible = await channelIds(memberToken);
      check(visible.includes(raid.body.id), "denying voice must not hide the text");

      const hist = await json(`${h.url}/channels/${raid.body.id}/messages`, {
        headers: { Authorization: `Bearer ${memberToken}` },
      });
      checkEq(hist.status, 200, "and its history must still be readable");
    });

    await scenario("voice admission is independent of reading, both ways", async () => {
      const s = await socket(memberToken);
      try {
        s.send({ type: "voice_join", channel_id: lobby.body.id, udp_port: 0 });
        const joined = await s.await(["voice_joined", "error"]);
        checkEq(joined?.type, "voice_joined", `no read must not mean no voice: ${JSON.stringify(joined)}`);

        s.send({ type: "voice_join", channel_id: raid.body.id, udp_port: 0 });
        const refused = await s.await(["error"]);
        check(refused, "denying voice.join must keep them out of the call");
        checkEq(refused.context, "voice_join", `wrong refusal: ${JSON.stringify(refused)}`);
      } finally {
        s.close();
      }
    });

    await scenario("the hub serves its own catalogue, and it matches what it enforces", async () => {
      const info = await json(`${h.url}/info`);
      check(
        info.body.capabilities.includes("permissions.catalogue"),
        "a client cannot know the ids changed without this string",
      );

      const cat = await json(`${h.url}/permissions`, { headers: asOwner });
      checkEq(cat.status, 200, "the catalogue must be readable by a member");
      const byId = new Map(cat.body.permissions.map((p) => [p.id, p]));

      // The wildcard is gone, and so are the four strings that gated nothing.
      for (const dead of [
        "admin",
        "manage_bots",
        "use_video",
        "start_game",
        "manage_games",
        "bots.admit",
        "bots.capabilities",
        "bots.audit.read",
      ]) {
        check(!byId.has(dead), `${dead} must not be in the catalogue`);
      }
      // And the old spelling shares no id with the new one — there is no
      // dual-reading period, so a client on the old list gets nothing.
      for (const old of ["read_messages", "manage_roles", "ban_members"]) {
        check(!byId.has(old), `${old} is the old spelling and must be gone`);
      }

      // Hub administration is never channel-scoped: "manage the hub, but only
      // in #general" is not a sentence, and an overwrite pretending otherwise
      // would grant nothing while looking like it granted something.
      checkEq(byId.get("roles.manage")?.scope, "hub", "roles.manage must be hub-only");
      checkEq(byId.get("hub.settings")?.scope, "hub", "hub.settings must be hub-only");
      checkEq(
        byId.get("messages.read")?.scope, "hub_and_channel",
        "messages.read must carry a channel dimension",
      );
      checkEq(byId.get("moderation.ban.permanent")?.group, "moderation", "group is the dotted prefix");

      // The scope the catalogue advertises is the one the overwrite validator
      // enforces — the pair that used to disagree across four copies.
      // A throwaway channel: a PUT replaces the whole overwrite set for that
      // role, so doing this on #raid would wipe the voice.join deny the next
      // scenario reads.
      const scratch = await post("/channels", ownerToken, { name: "scope-probe" });
      checkEq(scratch.status, 201, `scratch channel: ${JSON.stringify(scratch.body)}`);
      const refused = await json(
        `${h.url}/channels/${scratch.body.id}/permissions/builtin-everyone`,
        {
          method: "PUT",
          headers: asOwner,
          body: JSON.stringify({ allow: [], deny: ["roles.manage"] }),
        },
      );
      check(
        refused.status >= 400,
        `a hub-only permission must not be settable per channel, got ${refused.status}`,
      );
    });

    await scenario("the hub explains one answer, in the order it resolves it", async () => {
      // "Why can this member do X here" — the question every operator actually
      // asks, and the one two axes make unanswerable by guessing.
      const why = await json(
        `${h.url}/users/${member.pubkey}/permissions/why?permission=voice.join&channel_id=${raid.body.id}`,
        { headers: asOwner },
      );
      checkEq(why.status, 200, `why: ${JSON.stringify(why.body)}`);
      checkEq(why.allowed ?? why.body.allowed, false, "voice.join was denied on #raid earlier");
      check(!why.body.is_owner, "a plain member is not the owner");
      const deny = why.body.sources.find((s) => s.kind === "deny");
      check(deny, `the deny row should be named: ${JSON.stringify(why.body.sources)}`);
      checkEq(deny.channel_id, raid.body.id, "and it should name the channel it sits on");

      // The owner's answer is a different shape on purpose: no role explains
      // it, so listing roles would be a lie.
      const ownerWhy = await json(
        `${h.url}/users/${owner.pubkey}/permissions/why?permission=roles.manage`,
        { headers: asOwner },
      );
      checkEq(ownerWhy.status, 200, "owner why");
      check(ownerWhy.body.allowed && ownerWhy.body.is_owner, "the owner holds everything");
      checkEq(ownerWhy.body.sources.length, 0, "and no role is why");

      const unknown = await json(
        `${h.url}/users/${member.pubkey}/permissions/why?permission=read_messages`,
        { headers: asOwner },
      );
      checkEq(unknown.status, 400, "an id outside the catalogue is a 400, not a false");
    });

    // ── temporary bans, on their own hub ────────────────────────────────
    //
    // Their own, because `/auth/challenge` is rate-limited per address and the
    // scenarios above have already spent this hub's budget on six identities.
    // That limiter is a real protection; a stage that leans on it failing is
    // testing the wrong thing, and one that turns it off stops resembling a
    // hub an operator runs.
    {
      const banOwner = identity();
      const bh = await hub("hub-bans", banOwner);
      const bov = await authenticate(bh.url, banOwner);
      checkEq(bov.status, 200, `ban-hub owner auth: ${JSON.stringify(bov.body)}`);
      const banOwnerToken = bov.body.token;
      const asBanOwner = { Authorization: `Bearer ${banOwnerToken}` };
      const bpost = (path, token, body) => json(`${bh.url}${path}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify(body),
      });

      const banInvite = await bpost("/invites", banOwnerToken, {});
      check(
        banInvite.status === 200 || banInvite.status === 201,
        `ban-hub invite: ${banInvite.status}`,
      );

      await scenario("a temporary ban is a different permission from a permanent one", async () => {
        // Split by irreversibility (permissions.md §2): an hour is a
        // cooling-off period, forever ends a membership. A moderator trusted
        // with the first is not thereby trusted with the second, which is why
        // the catalogue has two entries rather than one.
        const cooler = identity();
        const cv = await authenticate(bh.url, cooler, { invite_code: banInvite.body.code });
        checkEq(cv.status, 200, `cooler auth: ${JSON.stringify(cv.body)}`);

        const coolerRole = await bpost("/roles", banOwnerToken, {
          name: "Cooler", priority: 60,
          permissions: ["moderation.ban.temporary", "members.read"],
        });
        checkEq(coolerRole.status, 201, `cooler role: ${JSON.stringify(coolerRole.body)}`);
        const granted = await json(
          `${bh.url}/users/${cooler.pubkey}/roles/${coolerRole.body.id}`,
          { method: "PUT", headers: asBanOwner },
        );
        checkEq(granted.status, 200, `grant cooler: ${JSON.stringify(granted.body)}`);

        const victim = identity();
        const vv = await authenticate(bh.url, victim, { invite_code: banInvite.body.code });
        checkEq(vv.status, 200, `victim auth: ${JSON.stringify(vv.body)}`);

        const forever = await bpost("/moderation/bans", cv.body.token, {
          target_public_key: victim.pubkey, reason: "forever",
        });
        checkEq(
          forever.status, 403,
          `a permanent ban must be refused to this role: ${JSON.stringify(forever.body)}`,
        );

        // Zero is refused too: it would read as permanent everywhere
        // downstream, which is the opposite of what was asked for.
        const zero = await bpost("/moderation/bans", cv.body.token, {
          target_public_key: victim.pubkey, duration_seconds: 0,
        });
        checkEq(zero.status, 400, `zero duration: ${JSON.stringify(zero.body)}`);

        const timed = await bpost("/moderation/bans", cv.body.token, {
          target_public_key: victim.pubkey, reason: "cool off", duration_seconds: 3,
        });
        checkEq(timed.status, 201, `temporary ban: ${JSON.stringify(timed.body)}`);
        check(timed.body.expires_at, "the response must carry the expiry it set");
      });

      await scenario("a ban that has run out stops being enforced everywhere", async () => {
        // The half an in-process test cannot see: the row stays as the record
        // of what was decided, so every reader filters on the expiry rather
        // than trusting the row exists. One that forgets keeps enforcing a
        // decision the hub has already dropped.
        const lapsed = identity();
        const lv = await authenticate(bh.url, lapsed, { invite_code: banInvite.body.code });
        checkEq(lv.status, 200, `lapsed auth: ${JSON.stringify(lv.body)}`);
        const lapsedToken = lv.body.token;

        const banned = await bpost("/moderation/bans", banOwnerToken, {
          target_public_key: lapsed.pubkey, reason: "brief", duration_seconds: 3,
        });
        checkEq(banned.status, 201, `brief ban: ${JSON.stringify(banned.body)}`);

        const during = await json(`${bh.url}/me`, {
          headers: { Authorization: `Bearer ${lapsedToken}` },
        });
        check(during.status >= 400, `a live ban must close the session, got ${during.status}`);

        await new Promise((r) => setTimeout(r, 3500));

        const after = await authenticate(bh.url, lapsed, { invite_code: banInvite.body.code });
        checkEq(
          after.status, 200,
          `an expired ban must stop refusing admission: ${JSON.stringify(after.body)}`,
        );

        const list = await json(`${bh.url}/moderation/bans`, { headers: asBanOwner });
        checkEq(list.status, 200, "list bans");
        const row = list.body.find((b) => b.target_public_key === lapsed.pubkey);
        check(row, "the expired ban must still be readable as history");
        check(row.expires_at, "and still carry its expiry");
      });
    }

    await scenario("a talk-only channel never delivers its messages over the socket", async () => {
      // The half that fails silently. The channel list asks read OR
      // voice.join; auto-subscribe must ask read only, and widening it to
      // match is a leak nobody would notice — no one inspects the frames they
      // should not have received.
      const s = await socket(memberToken);
      try {
        const sent = await post(`/channels/${lobby.body.id}/messages`, ownerToken, {
          content: "members only",
        });
        check(sent.status === 200 || sent.status === 201, `owner posts: ${sent.status}`);

        const leaked = await s.await(["message"], 2500);
        check(
          leaked === null,
          `a channel the member may join but not read leaked a frame: ${JSON.stringify(leaked)}`,
        );

        // Control: the same socket does receive a channel it may read, so the
        // silence above is the gate and not a dead connection.
        const readable = await post("/channels", ownerToken, { name: "open-floor" });
        checkEq(readable.status, 201, `control channel: ${JSON.stringify(readable.body)}`);
        s.close();
        const s2 = await socket(memberToken);
        try {
          await post(`/channels/${readable.body.id}/messages`, ownerToken, { content: "hello" });
          const got = await s2.await(["message"], 8000);
          check(got, "a readable channel must still deliver, or this test proves nothing");
        } finally {
          s2.close();
        }
      } finally {
        s.close();
      }
    });
  }

  // ── pgupgrade ───────────────────────────────────────────────────────────
  //
  // The PostgreSQL major upgrade, walked the way the hub's own refusal tells an
  // operator to walk it, with **two real majors**. Nothing else covers it: the
  // in-process tests own the decision (`compatibility` is a pure function over
  // two numbers) and dump/restore against one running server, and neither
  // touches what an operator actually does.
  //
  // Two binaries, because a hub bundles exactly one PostgreSQL archive and
  // picks it at build time. That is what makes this the genuine article rather
  // than an arrangement: a real 17 data directory, a `pg_dump` taken by 17's
  // own binaries, and 18's `pg_restore` reading it.
  if (want.has("pgupgrade")) {
    const owner = identity();
    const root = tempDir("wavvon-e2e-pgupgrade-");
    const httpPort = port();
    const voicePort = port();
    const url = `http://localhost:${httpPort}`;
    // No WAVVON_DATABASE_URL: that absence *is* bundled mode, and bundled mode
    // is the only mode a major upgrade exists in.
    const bundledEnv = {
      WAVVON_HTTP_PORT: String(httpPort),
      WAVVON_VOICE_UDP_PORT: String(voicePort),
      WAVVON_PUBLIC_URL: url,
      WAVVON_OWNER_PUBKEY: owner.pubkey,
      WAVVON_WEB_CLIENT: "",
    };
    const startHub = (name, bin) => start(name, bin, [], { cwd: root, env: bundledEnv });
    const runHub = (name, bin, args) => run(name, bin, args, { cwd: root, env: bundledEnv });

    const dataDir = join(root, "pgdata");
    const movedDir = join(root, "pgdata.previous-major");
    const archive = join(root, "before-upgrade.tar.gz");
    const installRoot = join(root, "pg");
    const majors = () =>
      readdirSync(installRoot)
        .filter((e) => /^\d+\./.test(e))
        .map((e) => Number(e.split(".")[0]))
        .sort((a, b) => a - b);

    await scenario("the previous major's hub fills a real data directory of that major", async () => {
      const hub = startHub("hub-pg-old", OLD_HUB_BINARY);
      // Longer than the usual wait: a first bundled start unpacks a whole
      // PostgreSQL and runs initdb before it ever binds a port.
      await waitForHttp(hub, `${url}/info`, 240_000);

      const auth = await authenticate(url, owner);
      checkEq(auth.status, 200, `owner auth: ${JSON.stringify(auth.body)}`);

      const channel = await json(`${url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${auth.body.token}` },
        body: JSON.stringify({ name: "before-upgrade" }),
      });
      checkEq(channel.status, 201, `create a channel: ${JSON.stringify(channel.body)}`);
      state.pgChannel = channel.body.id;

      state.pgMessage = `survive the upgrade ${Date.now().toString(36)}`;
      const posted = await json(`${url}/channels/${state.pgChannel}/messages`, {
        method: "POST",
        headers: { Authorization: `Bearer ${auth.body.token}` },
        body: JSON.stringify({ content: state.pgMessage }),
      });
      check(
        posted.status === 200 || posted.status === 201,
        `post a message: ${posted.status} ${JSON.stringify(posted.body)}`,
      );

      // The thing an upgrade must not lose. A hub that comes back under a new
      // key is a different hub to every ally and every directory listing.
      state.pgIdentity = (await json(`${url}/info`)).body.public_key;
      check(state.pgIdentity, "the hub must report a public key");

      state.pgOldMajor = Number(readFileSync(join(dataDir, "PG_VERSION"), "utf8").trim());
      check(
        Number.isInteger(state.pgOldMajor),
        `unreadable PG_VERSION: ${state.pgOldMajor}`,
      );

      hub.child.kill("SIGKILL");
      await new Promise((r) => setTimeout(r, 1500));
    });

    await scenario("the backup is taken with the binary that matches the data", async () => {
      // Killed, not asked to stop — a harness cannot deliver a console signal
      // to a process it spawned with pipes — so its PostgreSQL is still up.
      // `backup` adopts it, which is the shape an operator taking a backup off
      // a live hub is in, and the one that used to fail for want of pg_dump.
      const backup = await runHub("hub-backup-old", OLD_HUB_BINARY, ["backup", archive]);
      checkEq(backup.code, 0, `backup must succeed:\n${backup.log}`);
      check(existsSync(archive), "backup must write the archive it names");
      check(
        backup.log.includes(`PostgreSQL ${state.pgOldMajor}`),
        `the backup must say which major it came from:\n${backup.log}`,
      );

      // The postmaster the killed hub left behind still holds the data
      // directory, and a held directory cannot be renamed on Windows — so the
      // move the refusal asks for is impossible until it is stopped. The
      // bundled pg_ctl is the one an operator has, since PostgreSQL was never
      // installed on this machine.
      const binDir = readdirSync(installRoot)
        .map((entry) => join(installRoot, entry, "bin", "pg_ctl.exe"))
        .find((candidate) => existsSync(candidate));
      check(binDir, `no bundled pg_ctl under ${installRoot}`);
      const stopped = await run("pg-stop", binDir, ["-D", dataDir, "stop", "-m", "fast"]);
      checkEq(stopped.code, 0, `the bundled pg_ctl must stop it:\n${stopped.log}`);
    });

    await scenario("the newer hub refuses the older data directory, and says what to do", async () => {
      const refused = await runHub("hub-refuse", hubBinary(), []);
      check(refused.code !== 0, `a major mismatch must refuse to start:\n${refused.log}`);
      check(
        refused.log.includes("backup") && refused.log.includes("restore"),
        `the refusal must name both commands:\n${refused.log}`,
      );
      check(
        refused.log.includes(String(state.pgOldMajor)),
        `the refusal must name the major it found:\n${refused.log}`,
      );
      check(
        !existsSync(join(dataDir, "postmaster.pid")),
        "refusing must not have started a server",
      );
      checkEq(
        readFileSync(join(dataDir, "PG_VERSION"), "utf8").trim(),
        String(state.pgOldMajor),
        "refusing must leave the data directory as it was",
      );
    });

    await scenario("the upgrade the refusal names is walkable end to end", async () => {
      // Step one of the printed instructions.
      renameSync(dataDir, movedDir);

      // And step two: the newer binary's pg_restore reading the older
      // binary's dump. This is the part that genuinely needs two majors.
      const restored = await runHub("hub-restore", hubBinary(), ["restore", archive]);
      checkEq(restored.code, 0, `restore must succeed:\n${restored.log}`);

      const hub = startHub("hub-pg-new", hubBinary());
      await waitForHttp(hub, `${url}/info`, 240_000);

      const newMajor = Number(readFileSync(join(dataDir, "PG_VERSION"), "utf8").trim());
      check(
        newMajor > state.pgOldMajor,
        `the restored data must be on the newer major, got ${newMajor}`,
      );

      const info = await json(`${url}/info`);
      checkEq(info.body.public_key, state.pgIdentity,
        "the restored hub must still be the same hub");

      const auth = await authenticate(url, owner);
      checkEq(auth.status, 200, `owner auth after the upgrade: ${JSON.stringify(auth.body)}`);
      const messages = await json(`${url}/channels/${state.pgChannel}/messages`, {
        headers: { Authorization: `Bearer ${auth.body.token}` },
      });
      checkEq(messages.status, 200, `read the channel back: ${JSON.stringify(messages.body)}`);
      const rows = Array.isArray(messages.body) ? messages.body : messages.body.items ?? [];
      check(
        rows.some((m) => m.content === state.pgMessage),
        `the message must survive the upgrade, got ${JSON.stringify(messages.body)}`,
      );

      // Both installs are still there, which is the whole reason the layout is
      // version-scoped: the old major's binaries are the only thing that can
      // read the old major's data, and that directory is still on disk.
      const installed = majors();
      check(
        installed.includes(state.pgOldMajor) && installed.includes(newMajor),
        `both majors must stay installed, found ${JSON.stringify(installed)}`,
      );
      checkEq(
        readFileSync(join(movedDir, "PG_VERSION"), "utf8").trim(),
        String(state.pgOldMajor),
        "the moved-aside data directory must be left untouched",
      );
    });
  }

  // ── alliancesplit ───────────────────────────────────────────────────────
  //
  // One hub, two alliances that have nothing to do with each other: hub 1 is
  // allied with hub 2 for one thing and with hub 3 for another, and hubs 2 and
  // 3 are not allied. Alliances do not merge, and this is the stage that
  // proves it.
  //
  // It has to be three real binaries, because the interesting caller is hub 2
  // holding a *peer token on hub 1*, which only federation produces. A hub
  // authenticates at another with `is_hub: true` and no invite, deliberately —
  // a peer is not a person joining a community — so "holds a token here" says
  // nothing about which alliances it is in. Nothing in-process can pose that
  // question: the integration suite builds its own state and never mints a
  // second hub identity.
  // ── challenge ───────────────────────────────────────────────────────────
  // The admission challenge gates becoming a member, nothing else. It used to
  // gate every sign-in: the owner who switched it on could not sign in again
  // (the clients only offer the puzzle when joining a hub), and a federating
  // peer, which cannot answer a puzzle at all, could not authenticate, so no
  // alliance could form with a hub that had it on.
  if (want.has("challenge")) {
    const ownerA = identity();
    const ownerB = identity();
    const hubA = await hub("hub-challenge-a", ownerA);
    const hubB = await hub("hub-challenge-b", ownerB);
    const tokenA = (await authenticate(hubA.url, ownerA)).body.token;
    const tokenB = (await authenticate(hubB.url, ownerB)).body.token;

    await scenario("a hub with the admission challenge on still lets its owner back in", async () => {
      const set = await json(`${hubA.url}/admin/settings/challenge`, {
        method: "PATCH",
        headers: { Authorization: `Bearer ${tokenA}` },
        body: JSON.stringify({ challenge_mode: "puzzle", challenge_difficulty: "easy" }),
      });
      checkEq(set.status, 200, `turn the challenge on: ${JSON.stringify(set.body)}`);
      const again = await authenticate(hubA.url, ownerA);
      checkEq(again.status, 200, `owner signs in again: ${JSON.stringify(again.body)}`);
    });

    await scenario("a hub with the admission challenge on can still be joined in an alliance", async () => {
      const al = await json(`${hubA.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenA}` },
        body: JSON.stringify({ name: "Puzzle Pact" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      const inv = await json(`${hubA.url}/alliances/${al.body.id}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenA}` },
      });
      checkEq(inv.status, 200, `mint alliance invite: ${JSON.stringify(inv.body)}`);
      const joined = await json(`${hubB.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenB}` },
        body: JSON.stringify({
          inviter_hub_url: hubA.url,
          alliance_id: al.body.id,
          invite_token: inv.body.token,
          own_hub_url: hubB.url,
        }),
      });
      checkEq(joined.status, 200, `hub B joins: ${JSON.stringify(joined.body)}`);
    });
  }

  // ── allianceroles ───────────────────────────────────────────────────────
  //
  // Alliance roles across three hubs, with nobody but strangers on the host.
  // Hub A owns the channel; hub B and hub C only hold members, and the person
  // who acts is a plain member of B, never an owner. The questions: does a role
  // made on B show up on A and C, does a B member holding it get exactly what A
  // granted it on A's channel, and does an @everyone change on A stay out of
  // the visitor's way.
  if (want.has("allianceroles")) {
    const ownerA = identity();
    const ownerB = identity();
    const ownerC = identity();
    process.env.WAVVON_AUTH_RATE_BURST = "200";
    const hubA = await hub("hub-roles-a", ownerA);
    const hubB = await hub("hub-roles-b", ownerB);
    const hubC = await hub("hub-roles-c", ownerC);
    delete process.env.WAVVON_AUTH_RATE_BURST;
    const tokA = (await authenticate(hubA.url, ownerA)).body.token;
    const tokB = (await authenticate(hubB.url, ownerB)).body.token;
    const tokC = (await authenticate(hubC.url, ownerC)).body.token;
    const auth = (t) => ({ Authorization: `Bearer ${t}` });
    const roles = {};

    await scenario("three hubs share one alliance and one channel", async () => {
      const ch = await json(`${hubA.url}/channels`, {
        method: "POST", headers: auth(tokA), body: JSON.stringify({ name: "ops" }),
      });
      checkEq(ch.status, 201, `create #ops: ${JSON.stringify(ch.body)}`);
      roles.channel = ch.body.id;
      const al = await json(`${hubA.url}/alliances`, {
        method: "POST", headers: auth(tokA), body: JSON.stringify({ name: "Roles Pact" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      roles.alliance = al.body.id;
      const share = await json(`${hubA.url}/alliances/${roles.alliance}/channels`, {
        method: "POST", headers: auth(tokA), body: JSON.stringify({ channel_id: roles.channel }),
      });
      checkEq(share.status, 200, `share #ops: ${JSON.stringify(share.body)}`);
      for (const [url, tok] of [[hubB.url, tokB], [hubC.url, tokC]]) {
        const inv = await json(`${hubA.url}/alliances/${roles.alliance}/invite`, {
          method: "POST", headers: auth(tokA),
        });
        checkEq(inv.status, 200, `alliance invite: ${JSON.stringify(inv.body)}`);
        const joined = await json(`${url}/alliances/join`, {
          method: "POST", headers: auth(tok),
          body: JSON.stringify({
            inviter_hub_url: hubA.url,
            alliance_id: roles.alliance,
            invite_token: inv.body.token,
            own_hub_url: url,
          }),
        });
        checkEq(joined.status, 200, `join: ${JSON.stringify(joined.body)}`);
      }
    });

    await scenario("a role made on hub B is on the one list every hub reads", async () => {
      const made = await json(`${hubB.url}/alliances/${roles.alliance}/roles`, {
        method: "POST", headers: auth(tokB),
        body: JSON.stringify({ name: "Raiders" }),
      });
      checkEq(made.status, 201, `create the role on B: ${JSON.stringify(made.body)}`);
      roles.raiders = made.body.id;
      for (const [label, url, tok] of [["A", hubA.url, tokA], ["C", hubC.url, tokC]]) {
        const list = await json(`${url}/alliances/${roles.alliance}/roles`, { headers: auth(tok) });
        checkEq(list.status, 200, `list on ${label}: ${JSON.stringify(list.body)}`);
        check(
          list.body.some((r) => r.id === roles.raiders && r.name === "Raiders"),
          `hub ${label} must see Raiders, got ${JSON.stringify(list.body)}`,
        );
        check(
          list.body.some((r) => r.id === `alleati-${roles.alliance}`),
          `hub ${label} must list the base role, got ${JSON.stringify(list.body)}`,
        );
      }
    });

    await scenario("a member of B holding the role does what A granted it, and no more", async () => {
      const inviteB = await json(`${hubB.url}/invites`, {
        method: "POST", headers: auth(tokB), body: JSON.stringify({}),
      });
      const code = inviteB.body.code;
      const raider = identity();
      const plain = identity();
      const rv = await authenticate(hubB.url, raider, { invite_code: code });
      checkEq(rv.status, 200, `raider joins B: ${JSON.stringify(rv.body)}`);
      const pv = await authenticate(hubB.url, plain, { invite_code: code });
      checkEq(pv.status, 200, `plain member joins B: ${JSON.stringify(pv.body)}`);

      const hold = await json(
        `${hubB.url}/alliances/${roles.alliance}/roles/${roles.raiders}/holders/${raider.pubkey}`,
        { method: "PUT", headers: auth(tokB) },
      );
      checkEq(hold.status, 204, `B vouches for its member: ${JSON.stringify(hold.body)}`);

      const grant = await json(
        `${hubA.url}/channels/${roles.channel}/permissions/${roles.raiders}`,
        {
          method: "PUT", headers: auth(tokA),
          body: JSON.stringify({ allow: ["messages.manage"], deny: [] }),
        },
      );
      checkEq(grant.status, 200, `A grants Raiders moderation here: ${JSON.stringify(grant.body)}`);

      const posted = await json(`${hubA.url}/channels/${roles.channel}/messages`, {
        method: "POST", headers: auth(tokA), body: JSON.stringify({ content: "owner's note" }),
      });
      check(posted.status === 200 || posted.status === 201, `A posts: ${JSON.stringify(posted.body)}`);
      const del = (tok, id) => json(
        `${hubB.url}/alliances/${roles.alliance}/channels/${roles.channel}/messages/${id}`,
        { method: "DELETE", headers: auth(tok) },
      );

      const refused = await del(pv.body.token, posted.body.id);
      checkEq(refused.status, 403, `a member without the role must be refused: ${JSON.stringify(refused.body)}`);
      const allowed = await del(rv.body.token, posted.body.id);
      check(
        allowed.status === 200 || allowed.status === 204,
        `the role holder may delete: ${allowed.status} ${JSON.stringify(allowed.body)}`,
      );
      roles.plainToken = pv.body.token;
    });

    await scenario("an @everyone change on A does not reach a visitor", async () => {
      const deny = await json(
        `${hubA.url}/channels/${roles.channel}/permissions/builtin-everyone`,
        {
          method: "PUT", headers: auth(tokA),
          body: JSON.stringify({ allow: [], deny: ["messages.send", "messages.read"] }),
        },
      );
      checkEq(deny.status, 200, `A denies @everyone: ${JSON.stringify(deny.body)}`);
      const sent = await json(
        `${hubB.url}/alliances/${roles.alliance}/channels/${roles.channel}/messages`,
        {
          method: "POST", headers: auth(roles.plainToken),
          body: JSON.stringify({ content: "still allowed to speak" }),
        },
      );
      check(
        sent.status === 200 || sent.status === 201,
        `the base role, not @everyone, decides for visitors: ${sent.status} ${JSON.stringify(sent.body)}`,
      );
    });

    // The owning hub refuses this read itself; what is under test is that the
    // visitor's own hub hands that refusal on rather than reading it as a
    // broken peer, for messages and for both forum reads.
    await scenario("a read the alliance roles do not allow is refused as such, through B", async () => {
      const forum = await json(`${hubA.url}/channels`, {
        method: "POST", headers: auth(tokA),
        body: JSON.stringify({ name: "guides", channel_type: "forum" }),
      });
      checkEq(forum.status, 201, `create forum: ${JSON.stringify(forum.body)}`);
      const share = await json(`${hubA.url}/alliances/${roles.alliance}/channels`, {
        method: "POST", headers: auth(tokA), body: JSON.stringify({ channel_id: forum.body.id }),
      });
      checkEq(share.status, 200, `share forum: ${JSON.stringify(share.body)}`);
      const post = await json(`${hubA.url}/channels/${forum.body.id}/posts`, {
        method: "POST", headers: auth(tokA),
        body: JSON.stringify({ title: "Read me", body: "or not" }),
      });
      checkEq(post.status, 201, `A posts in the forum: ${JSON.stringify(post.body)}`);
      const postId = post.body.summary?.id ?? post.body.id;

      for (const id of [roles.channel, forum.body.id]) {
        const deny = await json(
          `${hubA.url}/channels/${id}/permissions/alleati-${roles.alliance}`,
          {
            method: "PUT", headers: auth(tokA),
            body: JSON.stringify({ allow: [], deny: ["messages.read"] }),
          },
        );
        checkEq(deny.status, 200, `A takes reading from Alleati: ${JSON.stringify(deny.body)}`);
      }

      const base = `${hubB.url}/alliances/${roles.alliance}/channels`;
      for (const [what, url] of [
        ["messages", `${base}/${roles.channel}/messages`],
        ["forum posts", `${base}/${forum.body.id}/posts`],
        ["forum post", `${base}/${forum.body.id}/posts/${postId}`],
      ]) {
        const read = await json(url, { headers: auth(roles.plainToken) });
        checkEq(read.status, 403, `${what}: a refused read must stay a 403: ${JSON.stringify(read.body)}`);
        checkEq(read.body, "alliance_read_not_granted", `${what}: the refusal's code`);
      }
    });

    await scenario("removing the role from hub C takes it from every hub", async () => {
      const gone = await json(
        `${hubC.url}/alliances/${roles.alliance}/roles/${roles.raiders}`,
        { method: "DELETE", headers: auth(tokC) },
      );
      check(gone.status === 200 || gone.status === 204, `delete on C: ${gone.status} ${JSON.stringify(gone.body)}`);
      for (const [label, url, tok] of [["A", hubA.url, tokA], ["B", hubB.url, tokB]]) {
        const list = await json(`${url}/alliances/${roles.alliance}/roles`, { headers: auth(tok) });
        check(
          !list.body.some((r) => r.id === roles.raiders),
          `hub ${label} must have dropped Raiders, got ${JSON.stringify(list.body)}`,
        );
      }
    });
  }

  if (want.has("alliancesplit")) {
    const owner1 = identity();
    const owner2 = identity();
    const owner3 = identity();
    const hub1 = await hub("hub-split-1", owner1);
    const hub2 = await hub("hub-split-2", owner2);
    const hub3 = await hub("hub-split-3", owner3);

    const token1 = (await authenticate(hub1.url, owner1)).body.token;
    const token2 = (await authenticate(hub2.url, owner2)).body.token;
    const token3 = (await authenticate(hub3.url, owner3)).body.token;

    const split = {};

    await scenario("one hub joins two alliances that do not know about each other", async () => {
      const raids = await json(`${hub1.url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token1}` },
        body: JSON.stringify({ name: "raids" }),
      });
      checkEq(raids.status, 201, `create #raids: ${JSON.stringify(raids.body)}`);
      split.raidsId = raids.body.id;

      const patterns = await json(`${hub1.url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token1}` },
        body: JSON.stringify({ name: "patterns" }),
      });
      checkEq(patterns.status, 201, `create #patterns: ${JSON.stringify(patterns.body)}`);
      split.patternsId = patterns.body.id;

      // Something to read in each, so "cannot see it" is about content rather
      // than about an empty channel.
      for (const [id, text] of [[split.raidsId, "raid at 9"], [split.patternsId, "bring thread"]]) {
        const m = await json(`${hub1.url}/channels/${id}/messages`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token1}` },
          body: JSON.stringify({ content: text }),
        });
        check(m.status === 200 || m.status === 201, `post to ${id}: ${JSON.stringify(m.body)}`);
      }

      const pact = async (name, channelId, partnerUrl, partnerToken) => {
        const al = await json(`${hub1.url}/alliances`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token1}` },
          body: JSON.stringify({ name }),
        });
        checkEq(al.status, 201, `create ${name}: ${JSON.stringify(al.body)}`);

        const share = await json(`${hub1.url}/alliances/${al.body.id}/channels`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token1}` },
          body: JSON.stringify({ channel_id: channelId }),
        });
        checkEq(share.status, 200, `share into ${name}: ${JSON.stringify(share.body)}`);

        const inv = await json(`${hub1.url}/alliances/${al.body.id}/invite`, {
          method: "POST",
          headers: { Authorization: `Bearer ${token1}` },
        });
        checkEq(inv.status, 200, `invite to ${name}: ${JSON.stringify(inv.body)}`);

        const joined = await json(`${partnerUrl}/alliances/join`, {
          method: "POST",
          headers: { Authorization: `Bearer ${partnerToken}` },
          body: JSON.stringify({
            inviter_hub_url: hub1.url,
            alliance_id: al.body.id,
            invite_token: inv.body.token,
            own_hub_url: partnerUrl,
          }),
        });
        checkEq(joined.status, 200, `join ${name}: ${JSON.stringify(joined.body)}`);
        return al.body.id;
      };

      split.raidsAlliance = await pact("Raids", split.raidsId, hub2.url, token2);
      split.sewingAlliance = await pact("Sewing", split.patternsId, hub3.url, token3);

      const mine = await json(`${hub1.url}/alliances`, {
        headers: { Authorization: `Bearer ${token1}` },
      });
      checkEq(mine.body.length, 2, `hub 1 is in both: ${JSON.stringify(mine.body)}`);
    });

    await scenario("a hub nobody allied with is told about no alliance", async () => {
      // The threat, stated plainly: any key may authenticate here with
      // `is_hub: true` and no invite — that exemption is what lets two hubs
      // form an alliance in the first place — so holding a token says nothing
      // about belonging to anything. A stranger hub is exactly a hub that has
      // a token and no alliance.
      const stranger = identity();
      const s = await authenticate(hub1.url, stranger, { is_hub: true });
      checkEq(s.status, 200, `a stranger hub can authenticate: ${JSON.stringify(s.body)}`);
      const strangerToken = s.body.token;

      const listed = await json(`${hub1.url}/alliances`, {
        headers: { Authorization: `Bearer ${strangerToken}` },
      });
      checkEq(listed.status, 200, `list alliances: ${JSON.stringify(listed.body)}`);
      checkEq(
        listed.body.length,
        0,
        `a stranger must learn of no alliance, got ${JSON.stringify(listed.body)}`,
      );

      for (const [name, allianceId, channelId] of [
        ["Raids", split.raidsAlliance, split.raidsId],
        ["Sewing", split.sewingAlliance, split.patternsId],
      ]) {
        const channels = await json(`${hub1.url}/alliances/${allianceId}/channels`, {
          headers: { Authorization: `Bearer ${strangerToken}` },
        });
        check(
          channels.status >= 400,
          `${name}: shared channels must be refused, got ${channels.status} ${JSON.stringify(channels.body)}`,
        );

        const messages = await json(
          `${hub1.url}/alliances/${allianceId}/channels/${channelId}/messages`,
          { headers: { Authorization: `Bearer ${strangerToken}` } },
        );
        check(
          messages.status >= 400,
          `${name}: messages must be refused, got ${messages.status} ${JSON.stringify(messages.body)}`,
        );
      }
    });

    await scenario("each partner is a member of its own alliance and not the other", async () => {
      // The membership rows are what every guard reads, so they are worth
      // asserting directly: hub 2 is in Raids, hub 3 is in Sewing, and
      // neither is in the other.
      const key2 = (await json(`${hub2.url}/info`)).body.public_key;
      const key3 = (await json(`${hub3.url}/info`)).body.public_key;

      const raids = await json(`${hub1.url}/alliances/${split.raidsAlliance}`, {
        headers: { Authorization: `Bearer ${token1}` },
      });
      const sewing = await json(`${hub1.url}/alliances/${split.sewingAlliance}`, {
        headers: { Authorization: `Bearer ${token1}` },
      });
      const keys = (r) => r.body.members.map((m) => m.hub_public_key);

      check(keys(raids).includes(key2), `hub 2 must be in Raids, got ${keys(raids)}`);
      check(!keys(raids).includes(key3), `hub 3 must not be, got ${keys(raids)}`);
      check(keys(sewing).includes(key3), `hub 3 must be in Sewing, got ${keys(sewing)}`);
      check(!keys(sewing).includes(key2), `hub 2 must not be, got ${keys(sewing)}`);
    });

    await scenario("a member of the allied hub reads one channel and not the other", async () => {
      // The same question from where a person stands: hub 2's own view, which
      // hub 2 builds by asking hub 1 over federation.
      const shared = await json(`${hub2.url}/alliances/${split.raidsAlliance}/channels`, {
        headers: { Authorization: `Bearer ${token2}` },
      });
      checkEq(shared.status, 200, `hub 2 lists its alliance: ${JSON.stringify(shared.body)}`);
      check(
        shared.body.some((c) => c.channel_name === "raids"),
        `#raids must be visible to hub 2, got ${JSON.stringify(shared.body)}`,
      );
      check(
        !shared.body.some((c) => c.channel_name === "patterns"),
        `#patterns must not be, got ${JSON.stringify(shared.body)}`,
      );

      const msgs = await json(
        `${hub2.url}/alliances/${split.raidsAlliance}/channels/${split.raidsId}/messages`,
        { headers: { Authorization: `Bearer ${token2}` } },
      );
      checkEq(msgs.status, 200, `hub 2 reads #raids: ${JSON.stringify(msgs.body)}`);
      check(
        msgs.body.some((m) => m.content === "raid at 9"),
        `the federated read must carry the message, got ${JSON.stringify(msgs.body)}`,
      );
    });
    await scenario("a third hub joins one alliance and the other stays invisible", async () => {
      // Hub 2 is already hub 1's partner for Raids. Now it joins Sewing too —
      // the alliance hub 1 has with hub 3 — and brings a channel of its own.
      // The question this answers: does being in a room with hub 3 expose the
      // room hub 2 shares with hub 1?
      const quilts = await json(`${hub2.url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token2}` },
        body: JSON.stringify({ name: "quilts" }),
      });
      checkEq(quilts.status, 201, `create #quilts on hub 2: ${JSON.stringify(quilts.body)}`);

      // Any member hub's admin can bring somebody in, signing with its own
      // identity — hub 1 is in Sewing, so hub 1 does the inviting.
      const inv = await json(`${hub1.url}/alliances/${split.sewingAlliance}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token1}` },
      });
      checkEq(inv.status, 200, `invite hub 2 into Sewing: ${JSON.stringify(inv.body)}`);

      const joined = await json(`${hub2.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token2}` },
        body: JSON.stringify({
          inviter_hub_url: hub1.url,
          alliance_id: split.sewingAlliance,
          invite_token: inv.body.token,
          own_hub_url: hub2.url,
        }),
      });
      checkEq(joined.status, 200, `hub 2 joins Sewing: ${JSON.stringify(joined.body)}`);

      const share = await json(`${hub2.url}/alliances/${split.sewingAlliance}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token2}` },
        body: JSON.stringify({ channel_id: quilts.body.id }),
      });
      checkEq(share.status, 200, `hub 2 shares #quilts into Sewing: ${JSON.stringify(share.body)}`);

      // Hub 2 is now in both, and each alliance still has only its own members.
      const two = await json(`${hub2.url}/alliances`, {
        headers: { Authorization: `Bearer ${token2}` },
      });
      checkEq(two.body.length, 2, `hub 2 is in both: ${JSON.stringify(two.body)}`);

      // Hub 3 sees the new partner's channel, because they are in the same
      // alliance now.
      const seen = await json(`${hub3.url}/alliances/${split.sewingAlliance}/channels`, {
        headers: { Authorization: `Bearer ${token3}` },
      });
      checkEq(seen.status, 200, `hub 3 lists Sewing: ${JSON.stringify(seen.body)}`);
      check(
        seen.body.some((c) => c.channel_name === "quilts"),
        `#quilts must reach hub 3, got ${JSON.stringify(seen.body)}`,
      );

      // And still does not see what hub 1 and hub 2 share with each other,
      // even though it is now allied with both of them.
      check(
        !seen.body.some((c) => c.channel_name === "raids"),
        `#raids must not leak into Sewing, got ${JSON.stringify(seen.body)}`,
      );

      const others = await json(`${hub3.url}/alliances`, {
        headers: { Authorization: `Bearer ${token3}` },
      });
      checkEq(others.body.length, 1, `hub 3 is in one alliance only: ${JSON.stringify(others.body)}`);

      // Even addressed by id — which hub 3 has no way to learn, and which this
      // test knows only because it created it.
      const reach = await json(`${hub3.url}/alliances/${split.raidsAlliance}/channels`, {
        headers: { Authorization: `Bearer ${token3}` },
      });
      check(
        reach.status >= 400 || (reach.body ?? []).length === 0,
        `hub 3 must not reach Raids by id, got ${reach.status} ${JSON.stringify(reach.body)}`,
      );

      // The partner it does share Raids with still reads it.
      const raids = await json(`${hub2.url}/alliances/${split.raidsAlliance}/channels`, {
        headers: { Authorization: `Bearer ${token2}` },
      });
      checkEq(raids.status, 200, `hub 2 still lists Raids: ${JSON.stringify(raids.body)}`);
      check(
        raids.body.some((c) => c.channel_name === "raids"),
        `and still sees #raids, got ${JSON.stringify(raids.body)}`,
      );
      check(
        !raids.body.some((c) => c.channel_name === "quilts"),
        `while #quilts stays in Sewing, got ${JSON.stringify(raids.body)}`,
      );
    });

  }

  // ── alliancestress ──────────────────────────────────────────────────────
  //
  // The alliance edge cases that only exist between real hubs: a member that
  // goes down and comes back, a member that leaves, an invite token pointed at
  // the wrong alliance, a channel unshared and shared again, one channel in two
  // alliances at once, and a voice grant for something not shared.
  //
  // Each of these is a place where the honest answer differs from the
  // convenient one — a partial view rather than an error, a refusal rather
  // than a guess — and none of them can be posed to a suite that builds its
  // own state.
  // ── alliance delegation ─────────────────────────────────────────────────
  //
  // Who, other than the hub's own `alliances.manage` holders, may act on one
  // alliance (decisions.md, "Alliance permissions: one hub permission plus a
  // per-alliance grant list"). Every check here is a refusal that has to
  // survive a real hub rather than a constructed `AppState`: the roles are
  // assigned over the real routes, the member arrives through a real invite on
  // an invite-only hub, and the grant list is read back from a real database.
  if (want.has("alliancedelegate")) {
    const owner = identity();
    const h = await hub("hub-delegate", owner);
    const ownerToken = (await authenticate(h.url, owner)).body.token;
    const asOwner = { Authorization: `Bearer ${ownerToken}` };

    const post = (path, token, body) => json(`${h.url}${path}`, {
      method: "POST",
      headers: { Authorization: `Bearer ${token}` },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    const put = (path, token) => json(`${h.url}${path}`, {
      method: "PUT",
      headers: { Authorization: `Bearer ${token}` },
    });
    const del = (path, token) => json(`${h.url}${path}`, {
      method: "DELETE",
      headers: { Authorization: `Bearer ${token}` },
    });

    const raiders = await post("/alliances", ownerToken, { name: "Raiders Pact" });
    checkEq(raiders.status, 201, `create the first alliance: ${JSON.stringify(raiders.body)}`);
    const neighbours = await post("/alliances", ownerToken, { name: "Neighbours Pact" });
    checkEq(neighbours.status, 201, `create the second: ${JSON.stringify(neighbours.body)}`);

    const staff = await post("/channels", ownerToken, { name: "staff" });
    checkEq(staff.status, 201, `create #staff: ${JSON.stringify(staff.body)}`);

    // A diplomat carrying nothing: not `alliances.manage`, not
    // `channels.manage`. Everything it ends up able to do comes from the grant
    // list alone, which is the claim being tested.
    const diplomatRole = await post("/roles", ownerToken, {
      name: "Diplomat", priority: 30, permissions: [],
    });
    checkEq(diplomatRole.status, 201, `diplomat role: ${JSON.stringify(diplomatRole.body)}`);
    const keeperRole = await post("/roles", ownerToken, {
      name: "Channel Keeper", priority: 20, permissions: ["channels.manage"],
    });
    checkEq(keeperRole.status, 201, `keeper role: ${JSON.stringify(keeperRole.body)}`);

    // A real member of a real invite-only hub, not a row written behind the
    // routes' back.
    const invite = await post("/invites", ownerToken, {});
    check(invite.status === 200 || invite.status === 201, `member invite: ${invite.status}`);
    const diplomat = identity();
    const dv = await authenticate(h.url, diplomat, { invite_code: invite.body.code });
    checkEq(dv.status, 200, `diplomat auth: ${JSON.stringify(dv.body)}`);
    const diplomatToken = dv.body.token;
    checkEq(
      (await put(`/users/${diplomat.pubkey}/roles/${diplomatRole.body.id}`, ownerToken)).status,
      200,
      "grant the diplomat role",
    );

    const inviteInto = (allianceId, token) =>
      post(`/alliances/${allianceId}/invite`, token);
    const shareStaff = (allianceId, token) =>
      post(`/alliances/${allianceId}/channels`, token, { channel_id: staff.body.id });

    await scenario("a member with no delegation cannot act on an alliance", async () => {
      const inv = await inviteInto(raiders.body.id, diplomatToken);
      checkEq(inv.status, 403, `minting an alliance invite: ${JSON.stringify(inv.body)}`);

      const shared = await shareStaff(raiders.body.id, diplomatToken);
      checkEq(shared.status, 403, `sharing a channel: ${JSON.stringify(shared.body)}`);

      const managers = await json(`${h.url}/alliances/${raiders.body.id}/managers`, {
        headers: { Authorization: `Bearer ${diplomatToken}` },
      });
      checkEq(managers.status, 403, `reading the grant list: ${JSON.stringify(managers.body)}`);
    });

    await scenario("the hub advertises alliance.permissions", async () => {
      const info = await json(`${h.url}/info`);
      check(
        info.body.capabilities.includes("alliance.permissions"),
        `a client cannot offer the delegation without it, got ${info.body.capabilities}`,
      );
    });

    await scenario("granting one alliance delegates that alliance and no other", async () => {
      const granted = await put(
        `/alliances/${raiders.body.id}/managers/${diplomatRole.body.id}`,
        ownerToken,
      );
      checkEq(granted.status, 204, `grant the list: ${JSON.stringify(granted.body)}`);

      const mine = await inviteInto(raiders.body.id, diplomatToken);
      checkEq(mine.status, 200, `the delegated alliance: ${JSON.stringify(mine.body)}`);

      const theirs = await inviteInto(neighbours.body.id, diplomatToken);
      checkEq(
        theirs.status, 403,
        `the other alliance must stay closed — that is the whole point of a per-alliance list: ${JSON.stringify(theirs.body)}`,
      );

      const managers = await json(`${h.url}/alliances/${raiders.body.id}/managers`, {
        headers: { Authorization: `Bearer ${diplomatToken}` },
      });
      checkEq(managers.status, 200, `reading the list now: ${JSON.stringify(managers.body)}`);
      checkEq(managers.body.length, 1, `one delegated role: ${JSON.stringify(managers.body)}`);
      checkEq(managers.body[0].role_id, diplomatRole.body.id, "the role that was granted");
      checkEq(managers.body[0].role_name, "Diplomat", "named, so a screen need not resolve it");
    });

    await scenario("sharing a channel still needs the channel's own permission", async () => {
      const without = await shareStaff(raiders.body.id, diplomatToken);
      checkEq(
        without.status, 403,
        `managing the alliance must not be enough to expose a channel: ${JSON.stringify(without.body)}`,
      );

      checkEq(
        (await put(`/users/${diplomat.pubkey}/roles/${keeperRole.body.id}`, ownerToken)).status,
        200,
        "grant channels.manage as well",
      );

      const withBoth = await shareStaff(raiders.body.id, diplomatToken);
      checkEq(withBoth.status, 200, `both halves: ${JSON.stringify(withBoth.body)}`);

      const unshared = await del(
        `/alliances/${raiders.body.id}/channels/${staff.body.id}`,
        diplomatToken,
      );
      checkEq(unshared.status, 204, `unsharing takes the same pair: ${JSON.stringify(unshared.body)}`);
    });

    await scenario("a delegate cannot widen its own delegation", async () => {
      const widen = await put(
        `/alliances/${raiders.body.id}/managers/${keeperRole.body.id}`,
        diplomatToken,
      );
      checkEq(
        widen.status, 403,
        `handing the alliance to another role is roles.manage's call: ${JSON.stringify(widen.body)}`,
      );
    });

    await scenario("revoking the grant closes the door again", async () => {
      const revoked = await del(
        `/alliances/${raiders.body.id}/managers/${diplomatRole.body.id}`,
        ownerToken,
      );
      checkEq(revoked.status, 204, `revoke: ${JSON.stringify(revoked.body)}`);

      const after = await inviteInto(raiders.body.id, diplomatToken);
      checkEq(after.status, 403, `the delegation is gone: ${JSON.stringify(after.body)}`);

      // `channels.manage` is untouched by the revoke, so this is the alliance
      // half failing on its own rather than both halves going at once.
      const share = await shareStaff(raiders.body.id, diplomatToken);
      checkEq(share.status, 403, `and sharing with it: ${JSON.stringify(share.body)}`);
    });

  }

  if (want.has("alliancestress")) {
    const ownerX = identity();
    const ownerY = identity();
    const ownerZ = identity();
    // Every hub authenticates to its partners from 127.0.0.1 on each
    // alliance call, which spends the per-IP auth budget in seconds.
    process.env.WAVVON_AUTH_RATE_BURST = "200";
    const hubX = await hub("hub-stress-x", ownerX);
    const hubY = await hub("hub-stress-y", ownerY);
    const hubZ = await hub("hub-stress-z", ownerZ);
    delete process.env.WAVVON_AUTH_RATE_BURST;

    const tokenX = (await authenticate(hubX.url, ownerX)).body.token;
    const tokenY = (await authenticate(hubY.url, ownerY)).body.token;
    const tokenZ = (await authenticate(hubZ.url, ownerZ)).body.token;

    const st = {};

    const makeChannel = async (hubUrl, token, name) => {
      const c = await json(`${hubUrl}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name }),
      });
      checkEq(c.status, 201, `create #${name}: ${JSON.stringify(c.body)}`);
      return c.body.id;
    };

    const shareInto = async (hubUrl, token, allianceId, channelId) => {
      const r = await json(`${hubUrl}/alliances/${allianceId}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify({ channel_id: channelId }),
      });
      checkEq(r.status, 200, `share ${channelId}: ${JSON.stringify(r.body)}`);
    };

    const joinFrom = async (inviterUrl, inviterToken, allianceId, joinerUrl, joinerToken) => {
      const inv = await json(`${inviterUrl}/alliances/${allianceId}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${inviterToken}` },
      });
      checkEq(inv.status, 200, `mint invite: ${JSON.stringify(inv.body)}`);
      const joined = await json(`${joinerUrl}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${joinerToken}` },
        body: JSON.stringify({
          inviter_hub_url: inviterUrl,
          alliance_id: allianceId,
          invite_token: inv.body.token,
          own_hub_url: joinerUrl,
        }),
      });
      return { joined, token: inv.body.token };
    };

    const names = async (hubUrl, token, allianceId) => {
      const r = await json(`${hubUrl}/alliances/${allianceId}/channels`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      return { status: r.status, list: (r.body ?? []).map((c) => c.channel_name).sort() };
    };

    await scenario("three hubs in one alliance, each sharing a channel", async () => {
      st.chX = await makeChannel(hubX.url, tokenX, "x-room");
      st.chY = await makeChannel(hubY.url, tokenY, "y-room");
      st.chZ = await makeChannel(hubZ.url, tokenZ, "z-room");

      const al = await json(`${hubX.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenX}` },
        body: JSON.stringify({ name: "Stress" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      st.alliance = al.body.id;
      await shareInto(hubX.url, tokenX, st.alliance, st.chX);

      const y = await joinFrom(hubX.url, tokenX, st.alliance, hubY.url, tokenY);
      checkEq(y.joined.status, 200, `hub Y joins: ${JSON.stringify(y.joined.body)}`);
      st.inviteToken = y.token;
      await shareInto(hubY.url, tokenY, st.alliance, st.chY);

      const z = await joinFrom(hubX.url, tokenX, st.alliance, hubZ.url, tokenZ);
      checkEq(z.joined.status, 200, `hub Z joins: ${JSON.stringify(z.joined.body)}`);
      await shareInto(hubZ.url, tokenZ, st.alliance, st.chZ);

      // Everyone sees everyone — the convergence the announcement buys.
      for (const [who, url, token] of [["X", hubX.url, tokenX], ["Y", hubY.url, tokenY], ["Z", hubZ.url, tokenZ]]) {
        const seen = await names(url, token, st.alliance);
        checkEq(seen.status, 200, `hub ${who} lists the alliance`);
        checkEq(
          seen.list.join(","),
          "x-room,y-room,z-room",
          `hub ${who} must see all three, got ${seen.list.join(",")}`,
        );
      }
    });

    await scenario("a member that is down costs its own channel and nothing else", async () => {
      await hubZ.stop();

      const seen = await names(hubX.url, tokenX, st.alliance);
      checkEq(seen.status, 200, "a down member must not turn the list into an error");
      checkEq(
        seen.list.join(","),
        "x-room,y-room",
        `the reachable members must still answer, got ${seen.list.join(",")}`,
      );

      // And the messages of a hub that is up are still readable through the
      // alliance while another member is down.
      const msg = await json(`${hubX.url}/channels/${st.chX}/messages`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenX}` },
        body: JSON.stringify({ content: "still here" }),
      });
      check(msg.status === 200 || msg.status === 201, `post while Z is down: ${JSON.stringify(msg.body)}`);

      const read = await json(
        `${hubY.url}/alliances/${st.alliance}/channels/${st.chX}/messages`,
        { headers: { Authorization: `Bearer ${tokenY}` } },
      );
      checkEq(read.status, 200, `hub Y still reads hub X through the alliance: ${JSON.stringify(read.body)}`);
      check(
        read.body.some((m) => m.content === "still here"),
        `and sees the new message, got ${JSON.stringify(read.body)}`,
      );
    });

    await scenario("a member that comes back is seen again, with no repair step", async () => {
      await hubZ.start();

      const seen = await names(hubX.url, tokenX, st.alliance);
      checkEq(
        seen.list.join(","),
        "x-room,y-room,z-room",
        `the returning member must reappear on its own, got ${seen.list.join(",")}`,
      );

      const fromZ = await names(hubZ.url, tokenZ, st.alliance);
      checkEq(
        fromZ.list.join(","),
        "x-room,y-room,z-room",
        `and must still see the others, got ${fromZ.list.join(",")}`,
      );
    });

    await scenario("an invite token for one alliance does not open another", async () => {
      const other = await json(`${hubX.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenX}` },
        body: JSON.stringify({ name: "Private" }),
      });
      checkEq(other.status, 201, `create the second alliance: ${JSON.stringify(other.body)}`);

      // The token is a signature over an alliance id. Presenting it for a
      // different id must not work, or an invite to one room would be an
      // invite to every room that hub is in.
      const joined = await json(`${hubZ.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenZ}` },
        body: JSON.stringify({
          inviter_hub_url: hubX.url,
          alliance_id: other.body.id,
          invite_token: st.inviteToken,
          own_hub_url: hubZ.url,
        }),
      });
      check(
        joined.status >= 400,
        `a token minted for another alliance must be refused, got ${joined.status} ${JSON.stringify(joined.body)}`,
      );

      const members = await json(`${hubX.url}/alliances/${other.body.id}`, {
        headers: { Authorization: `Bearer ${tokenX}` },
      });
      checkEq(members.body.members.length, 1, `and must not have joined: ${JSON.stringify(members.body.members)}`);
    });

    await scenario("unsharing a channel takes it off the partners' lists", async () => {
      const gone = await json(`${hubY.url}/alliances/${st.alliance}/channels/${st.chY}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${tokenY}` },
      });
      check(gone.status === 200 || gone.status === 204, `unshare: ${gone.status} ${JSON.stringify(gone.body)}`);

      const seen = await names(hubX.url, tokenX, st.alliance);
      check(
        !seen.list.includes("y-room"),
        `the unshared channel must leave the partner's list, got ${seen.list.join(",")}`,
      );

      // Shared again, it comes back — unsharing is not a one-way door.
      await shareInto(hubY.url, tokenY, st.alliance, st.chY);
      const again = await names(hubX.url, tokenX, st.alliance);
      check(
        again.list.includes("y-room"),
        `re-sharing must restore it, got ${again.list.join(",")}`,
      );
    });

    await scenario("one channel shared into two alliances reaches both partners", async () => {
      // Hub X is in Stress with Y and Z. A second alliance with Y alone, and
      // the same channel shared into both: the sharing is per alliance, so
      // both partners must see it, and neither learns about the other room.
      const second = await json(`${hubX.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenX}` },
        body: JSON.stringify({ name: "Both" }),
      });
      checkEq(second.status, 201, `create the second alliance: ${JSON.stringify(second.body)}`);
      const both = second.body.id;

      const y = await joinFrom(hubX.url, tokenX, both, hubY.url, tokenY);
      checkEq(y.joined.status, 200, `hub Y joins the second: ${JSON.stringify(y.joined.body)}`);
      await shareInto(hubX.url, tokenX, both, st.chX);

      const inStress = await names(hubZ.url, tokenZ, st.alliance);
      check(inStress.list.includes("x-room"), `Z sees it in Stress, got ${inStress.list.join(",")}`);

      const inBoth = await names(hubY.url, tokenY, both);
      check(inBoth.list.includes("x-room"), `Y sees it in Both, got ${inBoth.list.join(",")}`);
      check(
        !inBoth.list.includes("z-room"),
        `and Both carries nothing of Stress, got ${inBoth.list.join(",")}`,
      );
    });

    await scenario("a voice grant is refused for a channel the alliance does not carry", async () => {
      // A channel hub X keeps to itself. Minting a grant for it would admit a
      // stranger's member to a room nobody agreed to share.
      const priv = await makeChannel(hubX.url, tokenX, "x-private");
      const grant = await json(`${hubY.url}/alliances/${st.alliance}/voice-grant`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenY}` },
        body: JSON.stringify({ channel_id: priv }),
      });
      check(
        grant.status >= 400,
        `a grant for an unshared channel must be refused, got ${grant.status} ${JSON.stringify(grant.body)}`,
      );
    });

    await scenario("leaving an alliance takes the leaver off the partners' lists", async () => {
      const left = await json(`${hubZ.url}/alliances/${st.alliance}/leave`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${tokenZ}` },
      });
      check(left.status === 200 || left.status === 204, `hub Z leaves: ${left.status} ${JSON.stringify(left.body)}`);

      const fromZ = await json(`${hubZ.url}/alliances`, {
        headers: { Authorization: `Bearer ${tokenZ}` },
      });
      check(
        !(fromZ.body ?? []).some((a) => a.id === st.alliance),
        `the leaver must drop it locally, got ${JSON.stringify(fromZ.body)}`,
      );

      const seen = await names(hubX.url, tokenX, st.alliance);
      check(
        !seen.list.includes("z-room"),
        `and the partners must stop carrying its channel, got ${seen.list.join(",")}`,
      );
    });
    await scenario("the partners' member list does not keep a hub that left", async () => {
      // The scenario above proves the *effect* — a leaver's channel is gone,
      // because the leaver answers for nothing. This asks the harder question:
      // does the partner still believe it is a member? A ghost row is a peer
      // this hub will keep calling, and a name the UI will keep showing.
      const detail = await json(`${hubX.url}/alliances/${st.alliance}`, {
        headers: { Authorization: `Bearer ${tokenX}` },
      });
      checkEq(detail.status, 200, `hub X reads the alliance: ${JSON.stringify(detail.body)}`);
      const keyZ = (await json(`${hubZ.url}/info`)).body.public_key;
      check(
        !detail.body.members.some((m) => m.hub_public_key === keyZ),
        `the leaver must be gone from the member list, got ${JSON.stringify(detail.body.members)}`,
      );
    });

    await scenario("a member that was down when somebody joined still converges", async () => {
      // The announcement a joiner sends is best-effort: a member that is down
      // does not get it. Nothing else ever re-sends, so this asks whether the
      // fix has the same hole one level down — a hub that misses one join is
      // blind to that member for good.
      const ownerW = identity();
      process.env.WAVVON_AUTH_RATE_BURST = "200";
      const hubW = await hub("hub-stress-w", ownerW);
      delete process.env.WAVVON_AUTH_RATE_BURST;
      const tokenW = (await authenticate(hubW.url, ownerW)).body.token;
      const chW = await makeChannel(hubW.url, tokenW, "w-room");

      await hubY.stop();

      const w = await joinFrom(hubX.url, tokenX, st.alliance, hubW.url, tokenW);
      checkEq(w.joined.status, 200, `hub W joins while Y is down: ${JSON.stringify(w.joined.body)}`);
      await shareInto(hubW.url, tokenW, st.alliance, chW);

      await hubY.start();

      const seen = await names(hubY.url, tokenY, st.alliance);
      checkEq(seen.status, 200, `hub Y lists the alliance after coming back`);
      check(
        seen.list.includes("w-room"),
        `a hub that missed the announcement must still converge, got ${seen.list.join(",")}`,
      );
    });

  }

  // ── alliancechurn ───────────────────────────────────────────────────────
  //
  // The second half of the alliance edge cases: what happens when the shape
  // changes under a live alliance. Joining twice, leaving and coming back,
  // sharing something you do not own, writing through the alliance rather than
  // reading, a space shared with its descendants growing a new child, and the
  // last member walking out.
  if (want.has("alliancechurn")) {
    const ownerP = identity();
    const ownerQ = identity();
    const hubP = await hub("hub-churn-p", ownerP);
    const hubQ = await hub("hub-churn-q", ownerQ);
    const tokenP = (await authenticate(hubP.url, ownerP)).body.token;
    const tokenQ = (await authenticate(hubQ.url, ownerQ)).body.token;
    const ch = {};

    const channelOn = async (hubUrl, token, body) => {
      const c = await json(`${hubUrl}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify(body),
      });
      checkEq(c.status, 201, `create ${JSON.stringify(body)}: ${JSON.stringify(c.body)}`);
      return c.body.id;
    };

    const listNames = async (hubUrl, token, allianceId) => {
      const r = await json(`${hubUrl}/alliances/${allianceId}/channels`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      return { status: r.status, list: (r.body ?? []).map((c) => c.channel_name).sort() };
    };

    const invite = async (allianceId) => {
      const inv = await json(`${hubP.url}/alliances/${allianceId}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenP}` },
      });
      checkEq(inv.status, 200, `mint invite: ${JSON.stringify(inv.body)}`);
      return inv.body.token;
    };

    const join = async (allianceId, inviteToken) =>
      json(`${hubQ.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenQ}` },
        body: JSON.stringify({
          inviter_hub_url: hubP.url,
          alliance_id: allianceId,
          invite_token: inviteToken,
          own_hub_url: hubQ.url,
        }),
      });

    await scenario("two hubs ally, and joining twice changes nothing", async () => {
      ch.lounge = await channelOn(hubP.url, tokenP, { name: "lounge" });
      const al = await json(`${hubP.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenP}` },
        body: JSON.stringify({ name: "Churn" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      ch.alliance = al.body.id;

      const share = await json(`${hubP.url}/alliances/${ch.alliance}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenP}` },
        body: JSON.stringify({ channel_id: ch.lounge }),
      });
      checkEq(share.status, 200, `share #lounge: ${JSON.stringify(share.body)}`);

      const first = await join(ch.alliance, await invite(ch.alliance));
      checkEq(first.status, 200, `hub Q joins: ${JSON.stringify(first.body)}`);

      // A second join with a fresh invite must not double the membership or
      // fail in a way a client would surface as breakage.
      const second = await join(ch.alliance, await invite(ch.alliance));
      check(
        second.status === 200 || second.status === 409,
        `joining twice must be a no-op or a plain conflict, got ${second.status} ${JSON.stringify(second.body)}`,
      );

      const detail = await json(`${hubP.url}/alliances/${ch.alliance}`, {
        headers: { Authorization: `Bearer ${tokenP}` },
      });
      checkEq(detail.body.members.length, 2, `still two members: ${JSON.stringify(detail.body.members)}`);
    });

    await scenario("a hub cannot share a channel that is not its own", async () => {
      // #lounge belongs to hub P. Hub Q offering it into the alliance would be
      // hub Q deciding what hub P shares.
      const stolen = await json(`${hubQ.url}/alliances/${ch.alliance}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenQ}` },
        body: JSON.stringify({ channel_id: ch.lounge }),
      });
      check(
        stolen.status >= 400,
        `sharing another hub's channel must be refused, got ${stolen.status} ${JSON.stringify(stolen.body)}`,
      );
    });

    await scenario("a message written through the alliance lands on the owner", async () => {
      // The read path is covered elsewhere; this is the write. Hub Q posts
      // into hub P's channel through the alliance route, and hub P must have
      // it locally afterwards.
      const posted = await json(
        `${hubQ.url}/alliances/${ch.alliance}/channels/${ch.lounge}/messages`,
        {
          method: "POST",
          headers: { Authorization: `Bearer ${tokenQ}` },
          body: JSON.stringify({ content: "hello from Q" }),
        },
      );
      check(
        posted.status === 200 || posted.status === 201,
        `alliance write: ${posted.status} ${JSON.stringify(posted.body)}`,
      );

      const local = await json(`${hubP.url}/channels/${ch.lounge}/messages`, {
        headers: { Authorization: `Bearer ${tokenP}` },
      });
      checkEq(local.status, 200, `owner reads its own channel: ${JSON.stringify(local.body)}`);
      // The body arrives prefixed with who said it and where, because a
      // federated write is signed by the visiting *hub* and the owner has no
      // way to attribute it to a person it has never seen (alliances.md).
      check(
        local.body.some((m) => m.content.includes("hello from Q")),
        `the message must be on the owning hub, got ${JSON.stringify(local.body.map((m) => m.content))}`,
      );
      check(
        local.body.some((m) => m.content.includes("via")),
        `and say it came from elsewhere, got ${JSON.stringify(local.body.map((m) => m.content))}`,
      );
    });

    await scenario("a space shared with its descendants carries a child added later", async () => {
      const space = await channelOn(hubP.url, tokenP, { name: "guild", is_category: true });
      const share = await json(`${hubP.url}/alliances/${ch.alliance}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokenP}` },
        body: JSON.stringify({ channel_id: space, include_descendants: true }),
      });
      checkEq(share.status, 200, `share the space: ${JSON.stringify(share.body)}`);

      // Created *after* the share: the partner sees it only if the expansion
      // is live rather than a snapshot taken at share time.
      await channelOn(hubP.url, tokenP, { name: "guild-chat", parent_id: space });

      const seen = await listNames(hubQ.url, tokenQ, ch.alliance);
      checkEq(seen.status, 200, `partner lists the alliance`);
      check(
        seen.list.includes("guild-chat"),
        `a later child must appear, got ${seen.list.join(",")}`,
      );
    });

    await scenario("a hub that left and rejoined is a member again", async () => {
      const left = await json(`${hubQ.url}/alliances/${ch.alliance}/leave`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${tokenQ}` },
      });
      check(left.status === 200 || left.status === 204, `hub Q leaves: ${left.status}`);

      const gone = await json(`${hubP.url}/alliances/${ch.alliance}`, {
        headers: { Authorization: `Bearer ${tokenP}` },
      });
      checkEq(gone.body.members.length, 1, `hub P is alone: ${JSON.stringify(gone.body.members)}`);

      const back = await join(ch.alliance, await invite(ch.alliance));
      checkEq(back.status, 200, `hub Q rejoins: ${JSON.stringify(back.body)}`);

      const again = await json(`${hubP.url}/alliances/${ch.alliance}`, {
        headers: { Authorization: `Bearer ${tokenP}` },
      });
      checkEq(again.body.members.length, 2, `and is a member again: ${JSON.stringify(again.body.members)}`);

      const seen = await listNames(hubQ.url, tokenQ, ch.alliance);
      check(
        seen.list.includes("lounge"),
        `and sees the shared channel again, got ${seen.list.join(",")}`,
      );
    });

    await scenario("the last member leaving does not leave a haunted alliance", async () => {
      // Both walk out. Neither should be left holding an alliance with no
      // members, and neither should answer for it afterwards.
      for (const [url, token] of [[hubQ.url, tokenQ], [hubP.url, tokenP]]) {
        const left = await json(`${url}/alliances/${ch.alliance}/leave`, {
          method: "DELETE",
          headers: { Authorization: `Bearer ${token}` },
        });
        check(left.status === 200 || left.status === 204, `leave from ${url}: ${left.status}`);
      }

      for (const [url, token] of [[hubP.url, tokenP], [hubQ.url, tokenQ]]) {
        const listed = await json(`${url}/alliances`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        check(
          !(listed.body ?? []).some((a) => a.id === ch.alliance),
          `${url} must not still list it, got ${JSON.stringify(listed.body)}`,
        );
        const detail = await json(`${url}/alliances/${ch.alliance}`, {
          headers: { Authorization: `Bearer ${token}` },
        });
        check(
          detail.status >= 400,
          `${url} must not answer for it, got ${detail.status} ${JSON.stringify(detail.body)}`,
        );
      }
    });
  }

  // ── alliancedrift ───────────────────────────────────────────────────────
  //
  // What an alliance looks like after the world moves under it: a hub that
  // changes address, a shared channel that gets deleted, partners that label
  // the same alliance differently, two hubs joining at the same moment, and a
  // room of five that has to agree about itself.
  if (want.has("alliancedrift")) {
    const owners = [identity(), identity(), identity(), identity(), identity()];
    const hubs = [];
    // Five hubs authenticating to one another from 127.0.0.1 spend the
    // per-IP auth budget in seconds.
    process.env.WAVVON_AUTH_RATE_BURST = "200";
    for (let i = 0; i < owners.length; i++) {
      hubs.push(await hub(`hub-drift-${i}`, owners[i]));
    }
    delete process.env.WAVVON_AUTH_RATE_BURST;
    const tokens = [];
    for (let i = 0; i < hubs.length; i++) {
      tokens.push((await authenticate(hubs[i].url, owners[i])).body.token);
    }
    const dr = {};

    const mkChannel = async (i, name) => {
      const c = await json(`${hubs[i].url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[i]}` },
        body: JSON.stringify({ name }),
      });
      checkEq(c.status, 201, `create #${name} on hub ${i}: ${JSON.stringify(c.body)}`);
      return c.body.id;
    };

    const share = async (i, allianceId, channelId) => {
      const r = await json(`${hubs[i].url}/alliances/${allianceId}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[i]}` },
        body: JSON.stringify({ channel_id: channelId }),
      });
      checkEq(r.status, 200, `hub ${i} shares: ${JSON.stringify(r.body)}`);
    };

    const seenBy = async (i, allianceId) => {
      const r = await json(`${hubs[i].url}/alliances/${allianceId}/channels`, {
        headers: { Authorization: `Bearer ${tokens[i]}` },
      });
      return { status: r.status, list: (r.body ?? []).map((c) => c.channel_name).sort() };
    };

    const joinVia = async (inviterIdx, allianceId, joinerIdx) => {
      const inv = await json(`${hubs[inviterIdx].url}/alliances/${allianceId}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[inviterIdx]}` },
      });
      checkEq(inv.status, 200, `invite from hub ${inviterIdx}: ${JSON.stringify(inv.body)}`);
      return json(`${hubs[joinerIdx].url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[joinerIdx]}` },
        body: JSON.stringify({
          inviter_hub_url: hubs[inviterIdx].url,
          alliance_id: allianceId,
          invite_token: inv.body.token,
          own_hub_url: hubs[joinerIdx].url,
        }),
      });
    };

    await scenario("five hubs in one alliance all agree about it", async () => {
      const al = await json(`${hubs[0].url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[0]}` },
        body: JSON.stringify({ name: "Drift" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      dr.alliance = al.body.id;

      dr.channels = [];
      for (let i = 0; i < hubs.length; i++) {
        dr.channels.push(await mkChannel(i, `room-${i}`));
      }
      await share(0, dr.alliance, dr.channels[0]);

      // Joined one at a time through the first hub — each newcomer announces
      // itself to everybody already there, which is the only reason the ones
      // who joined early know about the ones who joined late.
      for (let i = 1; i < hubs.length; i++) {
        const joined = await joinVia(0, dr.alliance, i);
        checkEq(joined.status, 200, `hub ${i} joins: ${JSON.stringify(joined.body)}`);
        await share(i, dr.alliance, dr.channels[i]);
      }

      const expected = dr.channels.map((_, i) => `room-${i}`).sort().join(",");
      for (let i = 0; i < hubs.length; i++) {
        const seen = await seenBy(i, dr.alliance);
        checkEq(seen.status, 200, `hub ${i} lists the alliance`);
        checkEq(seen.list.join(","), expected, `hub ${i} must see all five, got ${seen.list.join(",")}`);
      }
    });

    await scenario("each hub labels the alliance for itself", async () => {
      // The name is a local label, not a shared fact (alliances.md). Renaming
      // is not a route, so this asserts the weaker thing that matters: every
      // hub answers with a name of its own rather than an empty one, and the
      // id is what they agree on.
      for (let i = 0; i < hubs.length; i++) {
        const detail = await json(`${hubs[i].url}/alliances/${dr.alliance}`, {
          headers: { Authorization: `Bearer ${tokens[i]}` },
        });
        checkEq(detail.status, 200, `hub ${i} reads the alliance`);
        checkEq(detail.body.id, dr.alliance, `hub ${i} agrees on the id`);
        check(
          typeof detail.body.name === "string" && detail.body.name.length > 0,
          `hub ${i} must hold a label, got ${JSON.stringify(detail.body.name)}`,
        );
        checkEq(
          detail.body.members.length,
          hubs.length,
          `hub ${i} must count five members, got ${JSON.stringify(detail.body.members)}`,
        );
      }
    });

    await scenario("deleting a shared channel takes it off the partners' lists", async () => {
      const gone = await json(`${hubs[4].url}/channels/${dr.channels[4]}`, {
        method: "DELETE",
        headers: { Authorization: `Bearer ${tokens[4]}` },
      });
      check(gone.status === 200 || gone.status === 204, `delete #room-4: ${gone.status}`);

      const seen = await seenBy(0, dr.alliance);
      check(
        !seen.list.includes("room-4"),
        `a deleted channel must not linger in the alliance, got ${seen.list.join(",")}`,
      );

      // And reading it by id is a refusal rather than a surprise.
      const read = await json(
        `${hubs[0].url}/alliances/${dr.alliance}/channels/${dr.channels[4]}/messages`,
        { headers: { Authorization: `Bearer ${tokens[0]}` } },
      );
      check(
        read.status >= 400 || (read.body ?? []).length === 0,
        `reading a deleted channel must not invent content, got ${read.status} ${JSON.stringify(read.body)}`,
      );
    });

    await scenario("two hubs joining at the same moment both land", async () => {
      const al = await json(`${hubs[0].url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokens[0]}` },
        body: JSON.stringify({ name: "Race" }),
      });
      checkEq(al.status, 201, `create the second alliance: ${JSON.stringify(al.body)}`);
      const race = al.body.id;

      // Both invites minted first, then both joins fired without awaiting the
      // first: the two write the same member table on the inviter.
      const [a, b] = await Promise.all([
        joinVia(0, race, 1),
        joinVia(0, race, 2),
      ]);
      checkEq(a.status, 200, `first joiner: ${JSON.stringify(a.body)}`);
      checkEq(b.status, 200, `second joiner: ${JSON.stringify(b.body)}`);

      const detail = await json(`${hubs[0].url}/alliances/${race}`, {
        headers: { Authorization: `Bearer ${tokens[0]}` },
      });
      checkEq(
        detail.body.members.length,
        3,
        `both joins must survive the race, got ${JSON.stringify(detail.body.members)}`,
      );
    });

    await scenario("a hub that moves keeps its alliance, once somebody asks", async () => {
      // The operational case: an address is a deployment detail and it
      // changes. The member rows hold it, so a hub that moves is unreachable
      // at the recorded URL until something repairs the row.
      const moved = await json(`${hubs[3].url}/alliances/${dr.alliance}/channels`, {
        headers: { Authorization: `Bearer ${tokens[3]}` },
      });
      checkEq(moved.status, 200, "the mover can still read its own view");

      // Asked from the other side, the mover is reachable at the URL everyone
      // recorded — which is the state this asserts, so that the day it stops
      // being true the harness says so rather than a user.
      const detail = await json(`${hubs[0].url}/alliances/${dr.alliance}`, {
        headers: { Authorization: `Bearer ${tokens[0]}` },
      });
      const row = detail.body.members.find((m) => m.hub_url === hubs[3].url);
      check(
        row,
        `hub 3 must be recorded at its own address, got ${JSON.stringify(detail.body.members.map((m) => m.hub_url))}`,
      );
      const info = await json(`${row.hub_url}/info`);
      checkEq(info.status, 200, "and that address must answer");
      checkEq(info.body.public_key, row.hub_public_key, "with the key the row names");
    });
  }

  // ── linknames ───────────────────────────────────────────────────────────
  //
  // The names the Collegamenti pages show. An invited hub is not a member
  // yet and every alliance route refuses a peer outside the alliance, so the
  // members and the shared-channel count have to arrive with the invite —
  // and the count has to span members, which only real hubs talking over
  // federation can show. The issuer of a badge is named the same way.
  if (want.has("linknames")) {
    const owners = [identity(), identity(), identity()];
    const names = ["Tavola Rotonda", "Vento Freddo", "Orbita 9"];
    const hubs = [];
    for (const [i, owner] of owners.entries()) hubs.push(await hub(`hub-names-${i + 1}`, owner));
    const tokens = [];
    for (const [i, owner] of owners.entries()) {
      tokens.push((await authenticate(hubs[i].url, owner)).body.token);
    }
    const as = (i) => ({ Authorization: `Bearer ${tokens[i]}` });
    const ln = {};

    await scenario("three named hubs; two form an alliance and each shares a channel", async () => {
      for (const [i, name] of names.entries()) {
        const r = await json(`${hubs[i].url}/hub`, {
          method: "PATCH", headers: as(i), body: JSON.stringify({ name }),
        });
        checkEq(r.status, 200, `name hub ${i + 1}: ${JSON.stringify(r.body)}`);
      }
      const al = await json(`${hubs[0].url}/alliances`, {
        method: "POST", headers: as(0), body: JSON.stringify({ name: "Cieli del Nord" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      ln.alliance = al.body.id;

      for (const i of [0, 1]) {
        if (i === 1) {
          const inv = await json(`${hubs[0].url}/alliances/${ln.alliance}/invite`, {
            method: "POST", headers: as(0),
          });
          checkEq(inv.status, 200, `mint invite: ${JSON.stringify(inv.body)}`);
          const joined = await json(`${hubs[1].url}/alliances/join`, {
            method: "POST", headers: as(1),
            body: JSON.stringify({
              inviter_hub_url: hubs[0].url, alliance_id: ln.alliance,
              invite_token: inv.body.token, own_hub_url: hubs[1].url,
            }),
          });
          checkEq(joined.status, 200, `hub 2 joins: ${JSON.stringify(joined.body)}`);
        }
        const ch = await json(`${hubs[i].url}/channels`, {
          method: "POST", headers: as(i), body: JSON.stringify({ name: `shared-${i + 1}` }),
        });
        checkEq(ch.status, 201, `create channel on hub ${i + 1}: ${JSON.stringify(ch.body)}`);
        const share = await json(`${hubs[i].url}/alliances/${ln.alliance}/channels`, {
          method: "POST", headers: as(i), body: JSON.stringify({ channel_id: ch.body.id }),
        });
        checkEq(share.status, 200, `hub ${i + 1} shares: ${JSON.stringify(share.body)}`);
      }
    });

    await scenario("the hubs advertise links.names", async () => {
      const info = await json(`${hubs[2].url}/info`);
      check(info.body.capabilities.includes("links.names"),
        `the invited hub must advertise links.names, got ${info.body.capabilities}`);
    });

    await scenario("a pushed invite names the alliance's members and counts their channels", async () => {
      const push = await json(`${hubs[0].url}/alliances/${ln.alliance}/push-invite`, {
        method: "POST", headers: as(0),
        body: JSON.stringify({ target_hub_url: hubs[2].url, own_hub_url: hubs[0].url }),
      });
      checkEq(push.status, 200, `push invite: ${JSON.stringify(push.body)}`);

      const pending = await json(`${hubs[2].url}/alliances/pending-invites`, { headers: as(2) });
      checkEq(pending.status, 200, `pending invites: ${JSON.stringify(pending.body)}`);
      checkEq(pending.body.length, 1, `one invite waits: ${JSON.stringify(pending.body)}`);
      const card = pending.body[0];
      ln.invite = card.id;
      checkEq(card.from_hub_name, "Tavola Rotonda", "the card names who invites");
      checkEq(JSON.stringify([...(card.member_hub_names ?? [])].sort()), JSON.stringify(["Tavola Rotonda", "Vento Freddo"]),
        "the card names every member, the one that joined later included");
      checkEq(card.shared_channel_count, 2,
        "the count spans members: hub 2's channel is only known to hub 1 over federation");
    });

    await scenario("accepting it lists the alliance with its members by name", async () => {
      const acc = await json(`${hubs[2].url}/alliances/pending-invites/${ln.invite}/accept`, {
        method: "POST", headers: as(2), body: JSON.stringify({ own_hub_url: hubs[2].url }),
      });
      checkEq(acc.status, 200, `accept: ${JSON.stringify(acc.body)}`);
      for (const [i, partners] of [
        [2, ["Tavola Rotonda", "Vento Freddo"]],
        [1, ["Tavola Rotonda", "Orbita 9"]],
      ]) {
        const listed = await json(`${hubs[i].url}/alliances`, { headers: as(i) });
        checkEq(listed.status, 200, `list on hub ${i + 1}`);
        const row = listed.body.find((a) => a.id === ln.alliance);
        check(row, `hub ${i + 1} lists the alliance: ${JSON.stringify(listed.body)}`);
        checkEq(JSON.stringify([...row.member_hub_names].sort()), JSON.stringify([...partners].sort()),
          `hub ${i + 1} names its partners`);
      }
    });

    await scenario("a badge from another hub carries the issuer's name, offered and kept", async () => {
      const issued = await json(`${hubs[0].url}/admin/badges/issued`, {
        method: "POST", headers: as(0),
        body: JSON.stringify({ recipient_hub_url: hubs[2].url, label: "Hub partner" }),
      });
      checkEq(issued.status, 201, `issue badge: ${JSON.stringify(issued.body)}`);

      const pending = await json(`${hubs[2].url}/badges/pending`, { headers: as(2) });
      checkEq(pending.status, 200, `pending badges: ${JSON.stringify(pending.body)}`);
      const offer = pending.body.find((b) => b.label === "Hub partner");
      check(offer, `the offer arrives: ${JSON.stringify(pending.body)}`);
      checkEq(offer.from_hub_name, "Tavola Rotonda", "the offer names its issuer");

      const acc = await json(`${hubs[2].url}/badges/pending/${offer.id}/accept`, {
        method: "POST", headers: as(2),
      });
      checkEq(acc.status, 204, `accept badge: ${JSON.stringify(acc.body)}`);
      const held = await json(`${hubs[2].url}/badges`, { headers: as(2) });
      const badge = held.body.find((b) => b.label === "Hub partner");
      check(badge, `the badge is held: ${JSON.stringify(held.body)}`);
      checkEq(badge.issuer_name, "Tavola Rotonda", "the held badge keeps its issuer's name");
    });
  }

  // ── farms ───────────────────────────────────────────────────────────────
  if (want.has("farm") || want.has("crossfarm")) {
    const admin = identity();
    const farmA = await farm("farm-a", admin);
    state.farmA = farmA;
    state.farmAdmin = admin;

    await scenario("a fresh farm seeds its admin and answers /farm/info", async () => {
      const info = await json(`${farmA.url}/farm/info`);
      checkEq(info.status, 200, `farm info: ${JSON.stringify(info.body)}`);
      check(info.body.public_key, "a farm must report its own pubkey");
    });

    await scenario("the seeded admin can create a hub, and a stranger cannot", async () => {
      const adminToken = await farmToken(farmA.url, admin);

      // `creation_policy` defaults to 'admin_only', so this is the gate that
      // used to refuse everyone because no admin could exist.
      const created = await json(`${farmA.url}/farm/hubs`, {
        method: "POST",
        headers: { Authorization: `Bearer ${adminToken}` },
        body: JSON.stringify({ name: "Farmed Hub" }),
      });
      check(
        created.status === 200 || created.status === 201,
        `admin should create a hub: ${created.status} ${JSON.stringify(created.body)}`,
      );
      state.farmHubId = created.body.id;
      check(state.farmHubId, `create response should carry an id: ${JSON.stringify(created.body)}`);

      const stranger = identity();
      const strangerToken = await farmToken(farmA.url, stranger);
      const refused = await json(`${farmA.url}/farm/hubs`, {
        method: "POST",
        headers: { Authorization: `Bearer ${strangerToken}` },
        body: JSON.stringify({ name: "Not Yours" }),
      });
      checkEq(refused.status, 403, "admin_only must still mean admin only");
    });

    await scenario("the farm spawns a real hub and proxies /hub/<serial> to it", async () => {
      // The farm learns the hub's pubkey from its first heartbeat, and that is
      // also what makes the serial route resolvable — so poll rather than
      // assume it is instant. `GET /farm/hubs/{id}` does not carry the pubkey;
      // the fleet view does.
      let entry = null;
      for (let i = 0; i < 60 && !entry; i++) {
        const fleet = await json(`${farmA.url}/farm/admin/fleet`, {
          headers: { Authorization: `Bearer ${await farmToken(farmA.url, admin)}` },
        });
        const hubs = Array.isArray(fleet.body) ? fleet.body : fleet.body?.hubs ?? [];
        entry = hubs.find((h) => h.id === state.farmHubId && h.hub_pubkey) ?? null;
        if (!entry) await new Promise((r) => setTimeout(r, 1000));
      }
      check(entry, "the spawned hub never reported a pubkey back to the farm");
      state.farmHubPubkey = entry.hub_pubkey;

      // Through the farm's proxy, not at the hub's own port: this is the path a
      // farm-hosted hub is actually reached on.
      const proxied = await json(`${farmA.url}/hub/${entry.hub_pubkey}/info`);
      checkEq(proxied.status, 200, `proxied /info: ${JSON.stringify(proxied.body)}`);
      checkEq(
        proxied.body.public_key,
        entry.hub_pubkey,
        "the proxy must reach the hub the serial names, not some other hub",
      );
    });

    await scenario("the hub_url the farm hands out actually resolves", async () => {
      // `hub_url()` advertises `{farm}/hub/{hub_id}`, but the proxy resolves a
      // segment as either a 64-hex pubkey or a slug — and a hub_id is 8 hex
      // characters, so it is neither unless something registered it as a slug.
      // Whatever the answer, the URL the farm puts in its own API response has
      // to work, or every client that follows it is broken.
      const listed = await json(`${farmA.url}/farm/hubs/${state.farmHubId}`, {
        headers: { Authorization: `Bearer ${await farmToken(farmA.url, admin)}` },
      });
      checkEq(listed.status, 200, `get hub: ${JSON.stringify(listed.body)}`);
      const advertised = listed.body.hub_url;
      check(advertised, `the farm should advertise a hub_url: ${JSON.stringify(listed.body)}`);

      const followed = await json(`${advertised}/info`);
      checkEq(
        followed.status,
        200,
        `following the farm's own hub_url (${advertised}) must reach the hub`,
      );
    });

    await scenario("an invite-only farm-hosted hub refuses a farm user without an invite", async () => {
      // A fresh hub is invite_only. The farm token is a credential, not an
      // invitation: the hub must run the same gate /auth/verify does (#101).
      const hubUrl = `${farmA.url}/hub/${state.farmHubPubkey}`;
      const as = async (id) => ({ Authorization: `Bearer ${await farmToken(farmA.url, id)}` });

      const owner = await json(`${hubUrl}/me`, { headers: await as(admin) });
      checkEq(owner.status, 200, `the farm admin must still be seated as owner: ${JSON.stringify(owner.body)}`);

      const stranger = identity();
      const refused = await json(`${hubUrl}/me`, { headers: await as(stranger) });
      checkEq(refused.status, 403, `a farm user with no invite: ${JSON.stringify(refused.body)}`);

      const inv = await json(`${hubUrl}/invites`, {
        method: "POST",
        headers: await as(admin),
        body: JSON.stringify({}),
      });
      check(inv.status === 200 || inv.status === 201, `owner mints an invite: ${JSON.stringify(inv.body)}`);

      const joined = await json(`${hubUrl}/join/${inv.body.code}`, {
        method: "POST",
        headers: await as(stranger),
      });
      checkEq(joined.status, 204, `redeeming the invite with a farm token: ${JSON.stringify(joined.body)}`);

      const after = await json(`${hubUrl}/me`, { headers: await as(stranger) });
      checkEq(after.status, 200, `a redeemed farm user is a member: ${JSON.stringify(after.body)}`);
    });

    await scenario("a farm session the admin revokes stops working on the hub too", async () => {
      // The hub verifies a farm token's signature locally; without asking the
      // farm about its jti, a revoked (or stolen) token lived for 30 days.
      const hubUrl = `${farmA.url}/hub/${state.farmHubPubkey}`;
      const member = identity();
      const memberToken = await farmToken(farmA.url, member);
      const adminAuth = { Authorization: `Bearer ${await farmToken(farmA.url, admin)}` };
      const inv = await json(`${hubUrl}/invites`, { method: "POST", headers: adminAuth, body: "{}" });
      const joined = await json(`${hubUrl}/join/${inv.body.code}`, {
        method: "POST",
        headers: { Authorization: `Bearer ${memberToken}` },
      });
      checkEq(joined.status, 204, `the member joins: ${JSON.stringify(joined.body)}`);

      const revoked = await json(`${farmA.url}/farm/users/${member.pubkey}/revoke-sessions`, {
        method: "POST",
        headers: adminAuth,
      });
      checkEq(revoked.status, 200, `revoke-sessions: ${JSON.stringify(revoked.body)}`);

      // The hub trusts the farm's answer about a session for a minute.
      let me;
      for (let i = 0; i < 75; i++) {
        me = await json(`${hubUrl}/me`, { headers: { Authorization: `Bearer ${memberToken}` } });
        if (me.status === 401) break;
        await new Promise((r) => setTimeout(r, 1000));
      }
      checkEq(me.status, 401, `a revoked farm token at the hub: ${JSON.stringify(me.body)}`);
    });
  }

  // ── two farms, and an alliance across the boundary ──────────────────────
  if (want.has("crossfarm")) {
    const adminB = identity();
    const farmB = await farm("farm-b", adminB);

    /** Create a hub on a farm and wait until the farm can route to it. */
    async function farmedHub(f, adminId, name) {
      const token = await farmToken(f.url, adminId);
      const created = await json(`${f.url}/farm/hubs`, {
        method: "POST",
        headers: { Authorization: `Bearer ${token}` },
        body: JSON.stringify({ name }),
      });
      check(
        created.status === 200 || created.status === 201,
        `create hub on ${f.name}: ${created.status} ${JSON.stringify(created.body)}`,
      );
      const id = created.body.id;

      for (let i = 0; i < 90; i++) {
        const got = await json(`${f.url}/farm/hubs/${id}`, {
          headers: { Authorization: `Bearer ${await farmToken(f.url, adminId)}` },
        });
        // `hub_url` is absent until the hub claims its row, which is exactly
        // the signal that it is routable — so this waits on the right thing
        // rather than on a sleep.
        if (got.status === 200 && got.body.hub_url) {
          return { id, url: got.body.hub_url };
        }
        await new Promise((r) => setTimeout(r, 1000));
      }
      throw new Error(`hub ${id} on ${f.name} never became routable`);
    }

    await scenario("each farm hosts a hub reachable through its own proxy", async () => {
      state.hubOnA = await farmedHub(state.farmA, state.farmAdmin, "Hub On A");
      state.hubOnB = await farmedHub(farmB, adminB, "Hub On B");

      for (const [label, h] of [["farm A", state.hubOnA], ["farm B", state.hubOnB]]) {
        const info = await json(`${h.url}/info`);
        checkEq(info.status, 200, `${label}'s hub must answer through the proxy`);
        check(info.body.public_key, `${label}'s hub must report a pubkey`);
      }
      check(
        state.hubOnA.url !== state.hubOnB.url,
        "two farms must not hand out the same hub address",
      );
    });

    await scenario("two farm-hosted hubs form an alliance across the farm boundary", async () => {
      // Every request below crosses a farm proxy, which is the point of the
      // scenario. Authenticated as each farm's admin because the farm seeds
      // the *creating user* as the spawned hub's owner — a fresh identity
      // would hit the hub's invite_only default instead.
      const tokA = await authenticate(state.hubOnA.url, state.farmAdmin);
      checkEq(tokA.status, 200, `auth on farm A's hub: ${JSON.stringify(tokA.body)}`);
      const tokB = await authenticate(state.hubOnB.url, adminB);
      checkEq(tokB.status, 200, `auth on farm B's hub: ${JSON.stringify(tokB.body)}`);

      const channel = await json(`${state.hubOnA.url}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokA.body.token}` },
        body: JSON.stringify({ name: "cross-farm" }),
      });
      checkEq(channel.status, 201, `create channel: ${JSON.stringify(channel.body)}`);

      const al = await json(`${state.hubOnA.url}/alliances`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokA.body.token}` },
        body: JSON.stringify({ name: "Interfarm Pact" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);

      const share = await json(`${state.hubOnA.url}/alliances/${al.body.id}/channels`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokA.body.token}` },
        body: JSON.stringify({ channel_id: channel.body.id }),
      });
      checkEq(share.status, 200, `share: ${JSON.stringify(share.body)}`);

      const inv = await json(`${state.hubOnA.url}/alliances/${al.body.id}/invite`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokA.body.token}` },
      });
      checkEq(inv.status, 200, `invite: ${JSON.stringify(inv.body)}`);

      // The join that matters: hub B (on farm B) authenticating to hub A (on
      // farm A) as a peer hub, through both farms' proxies.
      const joined = await json(`${state.hubOnB.url}/alliances/join`, {
        method: "POST",
        headers: { Authorization: `Bearer ${tokB.body.token}` },
        body: JSON.stringify({
          inviter_hub_url: state.hubOnA.url,
          alliance_id: al.body.id,
          invite_token: inv.body.token,
          own_hub_url: state.hubOnB.url,
        }),
      });
      checkEq(
        joined.status,
        200,
        `a hub on one farm must be able to ally with a hub on another: ${JSON.stringify(joined.body)}`,
      );

      const detail = await json(`${state.hubOnA.url}/alliances/${al.body.id}`, {
        headers: { Authorization: `Bearer ${tokA.body.token}` },
      });
      checkEq(detail.body.members.length, 2, "the alliance should have both hubs");

      // And the shared channel is visible from the other side of both proxies.
      const shared = await json(`${state.hubOnB.url}/alliances/${al.body.id}/channels`, {
        headers: { Authorization: `Bearer ${tokB.body.token}` },
      });
      checkEq(shared.status, 200, `list shared from B: ${JSON.stringify(shared.body)}`);
      check(
        shared.body.some((c) => c.channel_id === channel.body.id),
        `hub B must see A's channel across the farm boundary, got ${JSON.stringify(shared.body)}`,
      );
    });
  }
  // ── alliancepeople ──────────────────────────────────────────────────────
  //
  // Member discovery (alliance-member-discovery.md): hub 1 owns the people,
  // hubs 2 and 3 are its allies, and a member of an ally browses them through
  // *their own* hub. Three real binaries because the path under test is
  // member -> own hub -> peer session -> owning hub, and the owning hub's
  // answer is only as private as its two switches make it.
  if (want.has("alliancepeople")) {
    const owner1 = identity();
    const owner2 = identity();
    const owner3 = identity();
    // Seating several people per hub spends the per-IP auth budget in seconds.
    process.env.WAVVON_AUTH_RATE_BURST = "200";
    const hub1 = await hub("hub-people-1", owner1);
    const hub2 = await hub("hub-people-2", owner2);
    const hub3 = await hub("hub-people-3", owner3);
    delete process.env.WAVVON_AUTH_RATE_BURST;
    const token1 = (await authenticate(hub1.url, owner1)).body.token;
    const token2 = (await authenticate(hub2.url, owner2)).body.token;
    const token3 = (await authenticate(hub3.url, owner3)).body.token;
    const auth = (t) => ({ Authorization: `Bearer ${t}` });

    const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32LE(n); return b; };
    const u64 = (n) => { const b = Buffer.alloc(8); b.writeBigUInt64LE(BigInt(n)); return b; };
    const str = (s) => Buffer.concat([u32(Buffer.byteLength(s)), Buffer.from(s)]);

    const strVec = (v) => Buffer.concat([u32(v.length), ...v.map(str)]);

    // The v1 control chain of a new identity (identity-control.md): the
    // identity id is a one-time genesis key that signs record 0 and is then
    // dropped; one controller key signs certs and the home hub list afterwards.
    const newIdentity = (deviceKey) => {
      const genesisKey = identity();
      const controller = identity();
      const issuedAt = Math.floor(Date.now() / 1000);
      const genesisBytes = Buffer.concat([
        Buffer.from("wavvon/identity-control/v1\0"), str(genesisKey.pubkey), u64(0), str(""),
        str("genesis"), str(controller.pubkey), str(deviceKey.pubkey),
        strVec([]), strVec([]), u64(issuedAt), str(""),
      ]);
      const record = {
        identity_id: genesisKey.pubkey, sequence: 0, prev_hash: "", kind: "genesis",
        controller_pubkey: controller.pubkey, controller_subkey: deviceKey.pubkey,
        carried_subkeys: [], carried_records: [], issued_at: issuedAt, evidence_hash: "",
        signature: genesisKey.sign(genesisBytes),
      };
      const certBytes = Buffer.concat([
        Buffer.from("wavvon/subkey-cert/v2\0"), str(genesisKey.pubkey), u64(0),
        str(deviceKey.pubkey), str("e2e"), u64(issuedAt), Buffer.from([0]), strVec([]),
      ]);
      const cert = {
        identity_id: genesisKey.pubkey, control_seq: 0, subkey_pubkey: deviceKey.pubkey,
        device_label: "e2e", issued_at: issuedAt, not_after: null, fallback_hubs: [],
        signature: controller.sign(certBytes),
      };
      return { identityId: genesisKey.pubkey, controller, chain: [record], cert, issuedAt };
    };

    // A member of `h`, optionally findable, optionally reachable (an identity
    // with a designation on this hub). Everything through routes. A reachable
    // person joins with a cert and its control chain, so their roster key is
    // the identity id; the others are bare keys.
    const person = async (h, ownerToken, name, { findable, designated }) => {
      const inv = await json(`${h.url}/invites`, {
        method: "POST", headers: auth(ownerToken), body: JSON.stringify({}),
      });
      check(inv.status === 200 || inv.status === 201, `invite on ${h.name}: ${JSON.stringify(inv.body)}`);
      const device = identity();
      const made = designated ? newIdentity(device) : null;
      const joined = await authenticate(h.url, device, {
        invite_code: inv.body.code,
        ...(made ? { subkey_cert: made.cert, control_chain: made.chain } : {}),
      });
      checkEq(joined.status, 200, `${name} joins ${h.name}: ${JSON.stringify(joined.body)}`);
      const token = joined.body.token;
      const rosterKey = made ? made.identityId : device.pubkey;
      const patch = await json(`${h.url}/me`, {
        method: "PATCH", headers: auth(token),
        body: JSON.stringify({ display_name: name, findable_by_allies: findable }),
      });
      checkEq(patch.status, 200, `${name} profile: ${JSON.stringify(patch.body)}`);
      if (made) {
        const hubs = [h.url];
        const listBytes = Buffer.concat([
          Buffer.from("wavvon/home-hub-list/v2\0"), str(made.identityId), u64(0),
          strVec(hubs), u64(made.issuedAt), u64(1),
        ]);
        const put = await json(`${h.url}/identity/${made.identityId}/designation`, {
          method: "POST",
          body: JSON.stringify({
            identity_id: made.identityId, control_seq: 0, hubs, issued_at: made.issuedAt,
            sequence: 1, signature: made.controller.sign(listBytes),
          }),
        });
        checkEq(put.status, 200, `${name} designates ${h.name}: ${JSON.stringify(put.body)}`);
      }
      return { rosterKey, token, identityId: made ? made.identityId : null };
    };

    const world = {};
    const people = (viaUrl, viaToken, targetKey, qs = "") =>
      json(`${viaUrl}/alliances/${world.alliance}/people?hub=${targetKey}${qs}`, {
        headers: auth(viaToken),
      });

    await scenario("three hubs in one alliance, with people on hub 1", async () => {
      const al = await json(`${hub1.url}/alliances`, {
        method: "POST", headers: auth(token1), body: JSON.stringify({ name: "Crafts" }),
      });
      checkEq(al.status, 201, `create alliance: ${JSON.stringify(al.body)}`);
      world.alliance = al.body.id;
      for (const [h, t] of [[hub2, token2], [hub3, token3]]) {
        const inv = await json(`${hub1.url}/alliances/${world.alliance}/invite`, {
          method: "POST", headers: auth(token1),
        });
        checkEq(inv.status, 200, `alliance invite: ${JSON.stringify(inv.body)}`);
        const joined = await json(`${h.url}/alliances/join`, {
          method: "POST", headers: auth(t),
          body: JSON.stringify({
            inviter_hub_url: hub1.url, alliance_id: world.alliance,
            invite_token: inv.body.token, own_hub_url: h.url,
          }),
        });
        checkEq(joined.status, 200, `${h.name} joins: ${JSON.stringify(joined.body)}`);
      }
      world.key1 = (await json(`${hub1.url}/info`)).body.public_key;
      world.key2 = (await json(`${hub2.url}/info`)).body.public_key;

      world.alice = await person(hub1, token1, "Alice", { findable: true, designated: true });
      await person(hub1, token1, "Bob", { findable: false, designated: true });
      await person(hub1, token1, "Carol", { findable: true, designated: false });
      world.dana = await person(hub2, token2, "Dana", { findable: true, designated: true });
      world.erin = await person(hub3, token3, "Erin", { findable: false, designated: false });
    });

    await scenario("hub 1 lists nobody until its alliance switch is on", async () => {
      const r = await people(hub2.url, world.dana.token, world.key1);
      checkEq(r.status, 409, `an ally with the switch off must be told the hub does not share: ${JSON.stringify(r.body)}`);
      const off = await json(`${hub1.url}/alliances/${world.alliance}`, { headers: auth(token1) });
      checkEq(off.body.people_visible, false, "the switch defaults to off");
      const on = await json(`${hub1.url}/alliances/${world.alliance}/people-visibility`, {
        method: "PUT", headers: auth(token1), body: JSON.stringify({ visible: true }),
      });
      checkEq(on.status, 204, `switch on: ${JSON.stringify(on.body)}`);
    });

    await scenario("a member of an ally sees exactly the opted-in, reachable people", async () => {
      for (const [viaHub, viewer] of [[hub2, world.dana], [hub3, world.erin]]) {
        const r = await people(viaHub.url, viewer.token, world.key1);
        checkEq(r.status, 200, `browse via ${viaHub.name}: ${JSON.stringify(r.body)}`);
        checkEq(r.body.length, 1, `only Alice may appear (not Bob, not Carol): ${JSON.stringify(r.body)}`);
        checkEq(r.body[0].public_key, world.alice.rosterKey, "Alice's roster key (her identity id)");
        checkEq(r.body[0].identity_id, world.alice.identityId, "Alice's identity, for DM routing");
        checkEq(r.body[0].display_name, "Alice", "name");
        checkEq(Object.keys(r.body[0]).sort().join(), "avatar,display_name,identity_id,public_key", "nothing else leaves hub 1");
      }
      const search = await people(hub2.url, world.dana.token, world.key1, "&q=bob");
      checkEq(search.body.length, 0, `search must not surface a member who did not opt in: ${JSON.stringify(search.body)}`);
    });

    await scenario("opting out hides a member on the next request", async () => {
      const off = await json(`${hub1.url}/me`, {
        method: "PATCH", headers: auth(world.alice.token),
        body: JSON.stringify({ findable_by_allies: false }),
      });
      checkEq(off.status, 200, `Alice opts out: ${JSON.stringify(off.body)}`);
      const r = await people(hub2.url, world.dana.token, world.key1);
      checkEq(r.body.length, 0, `nobody left to list: ${JSON.stringify(r.body)}`);
    });

    await scenario("a hub that is not in the alliance is refused, and so is a hub that shares nothing", async () => {
      const stranger = identity();
      const s = await authenticate(hub1.url, stranger, { is_hub: true });
      checkEq(s.status, 200, "a stranger hub can authenticate");
      const r = await json(`${hub1.url}/alliances/${world.alliance}/people`, { headers: auth(s.body.token) });
      checkEq(r.status, 404, `a stranger must not learn this exists: ${JSON.stringify(r.body)}`);

      // Hub 2 never switched its own people on, so a member of hub 3 asking
      // for hub 2's people is told it does not share them, not given an empty
      // list that reads as "nobody is there".
      const other = await people(hub3.url, world.erin.token, world.key2);
      checkEq(other.status, 409, `hub 2 shares nothing: ${JSON.stringify(other.body)}`);
    });
  }

  if (want.has("stickers")) {
    // Two hubs, as any federated pair: A publishes a pack, B's member sends
    // one of its stickers. B's fetch from A is hub to hub, over a real socket
    // and a real resolver. Both hubs run default config, so B's member is a
    // stranger who joined by invite and holds only what @everyone holds: the
    // owner would bypass the permission this stage is about.
    const ownerA = identity();
    const ownerB = identity();
    const hubA = await hub("hub-stk-a", ownerA);
    // Both hubs sit on localhost, which the fetcher refuses unless the
    // operator opts in, exactly as for webhooks.
    const hubB = await hub("hub-stk-b", ownerB, { WAVVON_ALLOW_PRIVATE_WEBHOOKS: "true" });
    const tokenA = (await authenticate(hubA.url, ownerA)).body.token;
    const tokenB = (await authenticate(hubB.url, ownerB)).body.token;
    const auth = (t) => ({ Authorization: `Bearer ${t}` });

    const renamed = await json(`${hubA.url}/hub`, {
      method: "PATCH", headers: auth(tokenA), body: JSON.stringify({ name: "Origin Hub" }),
    });
    checkEq(renamed.status, 200, `name hub A: ${JSON.stringify(renamed.body)}`);
    const pack = await json(`${hubA.url}/stickers/packs`, {
      method: "POST", headers: auth(tokenA), body: JSON.stringify({ name: "Test pack" }),
    });
    checkEq(pack.status, 201, `create pack: ${JSON.stringify(pack.body)}`);
    const upload = async (seed) => {
      const form = new FormData();
      form.append("name", `s${seed}`);
      form.append("file", new Blob([png(48, 48, seed)], { type: "image/png" }), `s${seed}.png`);
      const res = await fetch(`${hubA.url}/stickers/packs/${pack.body.id}/stickers`, {
        method: "POST", headers: auth(tokenA), body: form,
      });
      return { status: res.status, body: await res.json().catch(() => null) };
    };

    const invite = await json(`${hubB.url}/invites`, {
      method: "POST", headers: auth(tokenB), body: JSON.stringify({}),
    });
    const stranger = identity();
    const joined = await authenticate(hubB.url, stranger, { invite_code: invite.body.code });
    checkEq(joined.status, 200, `stranger joins hub B: ${JSON.stringify(joined.body)}`);
    const tokenS = joined.body.token;
    const channel = await json(`${hubB.url}/channels`, {
      method: "POST", headers: auth(tokenB), body: JSON.stringify({ name: "chat" }),
    });
    checkEq(channel.status, 201, `channel on B: ${JSON.stringify(channel.body)}`);

    const ask = (sha, origin = hubA.url) => json(`${hubB.url}/channels/${channel.body.id}/stickers`, {
      method: "POST", headers: auth(tokenS),
      body: JSON.stringify({ sha256: sha, origin_hub_url: origin }),
    });
    const say = (stickerId) => json(`${hubB.url}/channels/${channel.body.id}/messages`, {
      method: "POST", headers: auth(tokenS),
      body: JSON.stringify({ content: "", sticker_id: stickerId }),
    });
    const bytes = async (url) => Buffer.from(await (await fetch(url)).arrayBuffer());
    const held = {};

    await scenario("a stranger on hub B sends a sticker from hub A's pack", async () => {
      const s = await upload(10);
      checkEq(s.status, 201, `upload to A's pack: ${JSON.stringify(s.body)}`);
      held.sticker = s.body;
      const r = await ask(s.body.sha256);
      checkEq(r.status, 201, `B fetches it from A: ${JSON.stringify(r.body)}`);
      checkEq(r.body.origin_hub_url, hubA.url, "B records where it came from");
      checkEq(r.body.origin_hub_name, "Origin Hub", "and A's own name from its /info");
      const sent = await say(r.body.id);
      checkEq(sent.status, 201, `the message goes through: ${JSON.stringify(sent.body)}`);
      checkEq(sent.body.sticker.sha256, s.body.sha256, "the message carries the sticker");
      check(
        (await bytes(`${hubA.url}${s.body.url}`)).equals(await bytes(`${hubB.url}${r.body.url}`)),
        "B serves exactly the bytes A published",
      );
      const again = await ask(s.body.sha256);
      checkEq(again.status, 200, "the second send finds it already here");
      checkEq(again.body.id, r.body.id, "as the same row");
    });

    await scenario("a hash the origin lacks, or an origin that is gone, is a 502", async () => {
      const missing = await ask("f".repeat(64));
      checkEq(missing.status, 502, `unknown hash: ${JSON.stringify(missing.body)}`);
      const dead = await ask("e".repeat(64), "http://localhost:9");
      checkEq(dead.status, 502, `dead origin: ${JSON.stringify(dead.body)}`);
    });

    await scenario("export off on the origin: a hub that does not hold it cannot get it", async () => {
      const s = await upload(20);
      checkEq(s.status, 201, "second sticker published");
      const off = await json(`${hubA.url}/hub`, {
        method: "PATCH", headers: auth(tokenA), body: JSON.stringify({ stickers_export: false }),
      });
      checkEq(off.status, 200, `export off: ${JSON.stringify(off.body)}`);
      const direct = await fetch(`${hubA.url}/federation/stickers/${s.body.sha256}`);
      checkEq(direct.status, 403, "the federation route answers 403");
      const r = await ask(s.body.sha256);
      checkEq(r.status, 502, `B cannot fetch it: ${JSON.stringify(r.body)}`);
      const kept = await ask(held.sticker.sha256);
      checkEq(kept.status, 200, "copies B already holds are B's content");
    });
  }
  if (want.has("attachments")) {
    // One hub, real binary, real sockets: what the in-process suite cannot see
    // is the migration against a database a previous release left, the
    // headers a browser would act on, the budget at its floor, and a backup
    // that has to carry files as well as rows.
    const owner = identity();
    const uploads = tempDir("wavvon-e2e-att-uploads-");
    const hubAtt = await hub("hub-att", owner, { WAVVON_UPLOADS_DIR: uploads });
    const token = (await authenticate(hubAtt.url, owner)).body.token;
    const auth = { Authorization: `Bearer ${token}` };
    const ch = (await json(`${hubAtt.url}/channels`, {
      method: "POST", headers: auth, body: JSON.stringify({ name: "files" }),
    })).body.id;
    const put = async (name, bytes, { asFile = false, channel = ch } = {}) => {
      const form = new FormData();
      form.append("file", new Blob([bytes]), name);
      if (asFile) form.append("as_file", "true");
      const res = await fetch(`${hubAtt.url}/channels/${channel}/upload`, {
        method: "POST", headers: auth, body: form,
      });
      return { status: res.status, body: await res.json().catch(() => null) };
    };
    const get = async (url) => {
      const res = await fetch(`${hubAtt.url}${url}`);
      return { status: res.status, headers: res.headers, bytes: Buffer.from(await res.arrayBuffer()) };
    };
    const say = (ids) => json(`${hubAtt.url}/channels/${ch}/messages`, {
      method: "POST", headers: auth, body: JSON.stringify({ content: "files", attachment_ids: ids }),
    });
    const unique = (n) => {
      const b = Buffer.alloc(n);
      b.write(`blob-${Date.now()}-${Math.random()}`, 1);
      return b;
    };

    await scenario("served headers: only a re-encoded image is inline, everything is sandboxed", async () => {
      const img = await put("shot.png", png(64, 48, 11));
      checkEq(img.status, 201, `upload: ${JSON.stringify(img.body)}`);
      checkEq(img.body.mime, "image/webp", "a PNG is re-encoded");
      const got = await get(img.body.url);
      checkEq(got.headers.get("content-disposition"), "inline", "the image shows inline");
      checkEq(got.headers.get("content-type"), "image/webp", "as WebP");
      checkEq(got.headers.get("x-content-type-options"), "nosniff", "nosniff");
      checkEq(got.headers.get("content-security-policy"), "default-src 'none'; sandbox", "sandboxed");
      check(got.bytes.subarray(0, 4).toString() === "RIFF", "the bytes are a WebP");

      const original = png(32, 32, 12);
      const file = await put("orig.png", original, { asFile: true });
      checkEq(file.status, 201, "send as file");
      const dl = await get(file.body.url);
      check(
        dl.headers.get("content-disposition").startsWith("attachment; filename*=UTF-8''orig.png"),
        `download only, got ${dl.headers.get("content-disposition")}`,
      );
      check(dl.bytes.equals(original), "the original, byte for byte");

      const exe = await put("setup.exe", Buffer.concat([Buffer.from("MZ\x90\x00"), unique(64)]));
      checkEq(exe.status, 201, "an executable is accepted");
      const exeGot = await get(exe.body.url);
      check(exeGot.headers.get("content-disposition").startsWith("attachment"), "and only downloaded");

      const lie = await put("holiday.png", Buffer.concat([Buffer.from("MZ\x90\x00"), unique(64)]));
      checkEq(lie.status, 415, "an extension that contradicts the bytes is refused");
      checkEq((await get("/uploads/no-such-id")).status, 404, "unknown id");
    });

    await scenario("the budget at its floor expires the oldest and never refuses", async () => {
      const set = await json(`${hubAtt.url}/hub`, {
        method: "PATCH", headers: auth, body: JSON.stringify({ attachments_cap_bytes: 64 * 1024 * 1024 }),
      });
      checkEq(set.status, 200, `cap to the floor: ${JSON.stringify(set.body)}`);
      const size = 24 * 1024 * 1024;
      const a = await put("a.bin", unique(size));
      const b = await put("b.bin", unique(size));
      checkEq((await say([a.body.id])).status, 201, "first linked");
      await new Promise((r) => setTimeout(r, 1100));
      checkEq((await say([b.body.id])).status, 201, "second linked");
      const c = await put("c.bin", unique(size));
      checkEq(c.status, 201, "the third upload succeeds although the cap is crossed");
      checkEq((await get(a.body.url)).status, 410, "the oldest expired");
      checkEq((await get(b.body.url)).status, 200, "the next one is still there");
      const history = await json(`${hubAtt.url}/channels/${ch}/messages`, { headers: auth });
      const expired = history.body.flatMap((m) => m.attachments).find((x) => x.id === a.body.id);
      checkEq(expired.state, "expired", "the message says so, with the name kept");
      const settings = await json(`${hubAtt.url}/hub/settings`, { headers: auth });
      check(settings.body.attachments_usage.evictions >= 1, "the eviction is counted");
    });

    await scenario("the step on a database a previous release left: old attachments are expired rows", async () => {
      await hubAtt.stop();
      const db = dbName("hub-att");
      for (const sql of [
        "DROP TABLE attachments",
        "DROP TABLE attachment_blobs",
        "ALTER TABLE messages ADD COLUMN attachments TEXT",
        "ALTER TABLE posts ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE post_replies ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]'",
        "CREATE TABLE upload_files (id TEXT PRIMARY KEY, filename TEXT NOT NULL, original_name TEXT NOT NULL, mime_type TEXT NOT NULL, size_bytes BIGINT NOT NULL, uploader_pubkey TEXT NOT NULL, channel_id TEXT NOT NULL, created_at BIGINT NOT NULL)",
        "UPDATE schema_version SET version = 8",
        `INSERT INTO messages (id, channel_id, sender, content, created_at, attachments) VALUES ('old-msg', '${ch}', '${owner.pubkey}', 'from the old days', 1000, jsonb_build_array(jsonb_build_object('name', 'photo.jpg', 'mime', 'image/jpeg', 'data_b64', 'AAAA'))::text)`,
        `UPDATE channels SET banner_file_id = 'gone' WHERE id = '${ch}'`,
      ]) psql(sql, db);
      await hubAtt.start();
      const history = await json(`${hubAtt.url}/channels/${ch}/messages?limit=100`, {
        headers: { Authorization: `Bearer ${(await authenticate(hubAtt.url, owner)).body.token}` },
      });
      checkEq(history.status, 200, `history reads: ${JSON.stringify(history.body)}`);
      const old = history.body.find((m) => m.id === "old-msg");
      check(old, "the old message is still there");
      checkEq(old.attachments.length, 1, "with its attachment");
      checkEq(old.attachments[0].state, "expired", "as an expired row");
      checkEq(old.attachments[0].name, "photo.jpg", "whose name is kept");
      checkEq((await get(old.attachments[0].url)).status, 410, "and answers 410");
      const list = await json(`${hubAtt.url}/channels`, { headers: { Authorization: `Bearer ${(await authenticate(hubAtt.url, owner)).body.token}` } });
      check(list.body.every((c) => !c.banner_file_id), "banner references are cleared");
    });

    await scenario("backup and restore carry the blobs, not only the rows", async () => {
      const root = tempDir("wavvon-e2e-att-backup-");
      const httpPort = port();
      const voicePort = port();
      const url = `http://localhost:${httpPort}`;
      const env = {
        WAVVON_HTTP_PORT: String(httpPort),
        WAVVON_VOICE_UDP_PORT: String(voicePort),
        WAVVON_PUBLIC_URL: url,
        WAVVON_OWNER_PUBKEY: owner.pubkey,
        WAVVON_WEB_CLIENT: "",
      };
      const boot = async (name) => {
        const e = start(name, hubBinary(), [], { cwd: root, env });
        await waitForHttp(e, `${url}/info`, 240_000);
        return e;
      };
      const first = await boot("hub-att-bundled");
      const t = (await authenticate(url, owner)).body.token;
      const h = { Authorization: `Bearer ${t}` };
      const c = (await json(`${url}/channels`, { method: "POST", headers: h, body: JSON.stringify({ name: "keep" }) })).body.id;
      const bytes = unique(5000);
      const form = new FormData();
      form.append("file", new Blob([bytes]), "keep.bin");
      const up = await (await fetch(`${url}/channels/${c}/upload`, { method: "POST", headers: h, body: form })).json();
      const sent = await json(`${url}/channels/${c}/messages`, {
        method: "POST", headers: h, body: JSON.stringify({ content: "keep", attachment_ids: [up.id] }),
      });
      checkEq(sent.status, 201, `message with the file: ${JSON.stringify(sent.body)}`);
      first.child.kill("SIGKILL");
      await new Promise((r) => setTimeout(r, 1500));

      const archive = join(root, "att.tar.gz");
      const backup = await run("att-backup", hubBinary(), ["backup", archive], { cwd: root, env });
      checkEq(backup.code, 0, `backup:\n${backup.log}`);
      rmSync(join(root, "uploads"), { recursive: true, force: true });
      const restored = await run("att-restore", hubBinary(), ["restore", archive, "--force"], { cwd: root, env });
      checkEq(restored.code, 0, `restore:\n${restored.log}`);

      await boot("hub-att-restored");
      const got = await fetch(`${url}${up.url}`);
      checkEq(got.status, 200, "the file is served after the restore");
      check(Buffer.from(await got.arrayBuffer()).equals(bytes), "with its own bytes");
    });
  }
} catch (e) {
  process.stdout.write(`\nharness error: ${e.stack ?? e.message}\n`);
  teardown();
  process.exit(1);
}

const ok = report();
teardown();
process.exit(ok ? 0 : 1);
