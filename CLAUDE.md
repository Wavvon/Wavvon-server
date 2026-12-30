# CLAUDE.md

Guidance for Claude Code (claude.ai/code) working in this repository.

## What this repo is

The **Wavvon server** — a Rust workspace for a self-hosted, federated voice+text
community platform. This repo is self-contained: you can clone, build, test and
run a hub from it alone.

Sibling repos (you don't need them checked out):

| Repo | Contents |
|---|---|
| [Wavvon-clients](https://github.com/Wavvon/Wavvon-clients) | Web + desktop clients, shared TS packages, voice crate |
| [Wavvon-discovery](https://github.com/Wavvon/Wavvon-discovery) | Optional public hub directory site |
| [Wavvon-docs](https://github.com/Wavvon/Wavvon-docs) | Architecture wiki (70+ docs) + `openapi.yaml` |

**Read the wiki before grepping.** Start at
[docs/README.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/README.md)
for the reading order. Wiki links below point at that repo; clone it alongside
this one if you want them offline.

Commit to **`develop`**. See `CONTRIBUTING.md`.

---

## Commands

```bash
cargo check --workspace
cargo check --all-targets --workspace    # `check` alone does NOT compile tests
cargo clippy --all-targets --workspace   # NOTE: CI tracks `stable`, which may be AHEAD of yours
cargo fmt --all                          # required before every commit; CI gates on --check
cargo nextest run --workspace            # every test has a deadline; 4 threads, see
                                         # .config/nextest.toml (cargo install cargo-nextest)
cargo nextest run -p wavvon-hub          # single crate
cargo build --release

node e2e/run.mjs                         # end-to-end against the real binary
node e2e/run.mjs permissions             # one stage; see e2e/README.md
```

Hub CLI (binary at `target/release/wavvon-hub`) — `--help` is the source of
truth; `--doctor` is an option, not a subcommand:

```bash
./target/release/wavvon-hub setup        # interactive wizard: docker-compose.yml + .env
./target/release/wavvon-hub migrate      # apply DB migrations
./target/release/wavvon-hub --doctor     # pre-flight checks (ports, TLS, disk, DB mode)
./target/release/wavvon-hub admin stats  # admin <stats|users|channels|tokens|backup|restore>
./target/release/wavvon-hub admin users set-owner <pubkey>   # bootstrap ownership
./target/release/wavvon-hub backup FILE
./target/release/wavvon-hub restore FILE [--force]
./target/release/wavvon-hub db move --to URL     # copy the DB elsewhere; never switches mode
./target/release/wavvon-hub rotate-key
./target/release/wavvon-hub update [--check]     # Linux x86_64 only
```

The farm has an equivalent `migrate` subcommand. All binaries are configured
via `WAVVON_*` environment variables or a config file — see the
[hub operator guide](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/hub-operator-guide.md).
To get a hub running locally, use the **`run-hub`** skill in `.claude/skills/`.

---

## End-to-end, and why `cargo test` is not enough

`crates/hub/tests` builds its own `AppState` and starts no process, so it
cannot see migrations, bootstrap, config or the CLI. **`e2e/` runs the real
binary**, and every bug of that shape has been caught there — the first being
an invite gate that left two default hubs unable to federate at all, invisible
to the integration suite because it never wrote the setting.

Reach for it whenever a change touches admission defaults, the permission
model, federation, the bundled database, or anything an operator meets before
a route does. `e2e/README.md` has the stages and the two rules that keep them
honest: drive routes rather than the database, and run a new stage against the
**unfixed** build before trusting it green.

Flows needing a second checkout — the discovery site, a real browser from the
clients repo — are not here; they live in the monorepo that holds both.
Several hubs is not one of those: two hubs are two processes of one binary.

---

## Architecture

### `hub` — the community server

Entry: `crates/hub/src/main.rs` only dispatches the command line: each
subcommand (`--doctor`, `admin`, `migrate`/`backup`/`restore`/`db move`,
`update`, `rotate-key`) lives in its own module under `cli/`, and running the hub is
`serve.rs` -> `lib.rs` -> `server.rs`.

Axum HTTP + WebSocket (port 3000), WebRTC voice relay (str0m data channels) over UDP 3001
(voice transport v2 — the raw-UDP and `/voice/ws` relays it replaced are gone),
sqlx + Tantivy FTS. Handles: channels (text + voice + forum + banner + spawner),
messages, polls/events (incl. organizer staging), roles + role categories,
moderation, E2E DMs, federation (outbox DMs, alliances, federated ban lists),
apps (slash commands, mini-apps, hub events) and webhooks, soundboard,
and background workers for DM outbox delivery, ban-list sync, data retention
and cert maintenance. A hub also keeps the control chain of every identity it
is a home hub of (`identity_chain.rs`).

It is also a **home hub** for whoever designates it: `routes/identity.rs` holds
the personal axis — the controller-signed `HomeHubList` designation, the
control chain, the device registry (`subkey_certs`) and revocations, pairing's
short-lived state, and the user's encrypted prefs blob. A hub never designates
itself as anyone's home hub: every recovery and home-hub choice is signed by
the user. A DM accepted here is mirror-forwarded to the
recipient's other home hubs through the same outbox. See the wiki's
`home-hub.md`; the split from community-axis state is the two-axis rule below.

Layout under `crates/hub/src/`:
- `routes/` — one file per HTTP resource group
- `auth/` — Ed25519 challenge-response
- `federation/` — hub-to-hub HTTPS + WebSocket
- `state.rs` — `AppState`
- `permissions.rs` — role-based access control
- `capabilities.rs` — the feature-string list served by `GET /info`
- `db/migrations.rs` — schema: a frozen baseline, then numbered steps tracked in `schema_version`
- `db/version.rs` — minimum supported PostgreSQL server, checked before migrations

### `identity` — wire-format authority

Entry: `crates/identity/src/lib.rs`. Pure Rust, no async, no I/O.

**Apache-2.0, unlike the rest of this repo (AGPL-3.0)**, so third-party
clients and the Rust SDK can link it. Keep it that way: it may depend only on
permissively licensed crates, never on another crate of this workspace.

It is on crates.io. `release.yml` publishes it with each hub release when its
`version` is not there yet (trusted publishing, no token), so **bump the
crate's version when its public API or a wire format changes**, independently
of the hub's version; an unchanged version is skipped. It is packaged and
compiled in one job and published with `--no-verify` from another, so the
OIDC credential never sits beside a build.

The hub image carries no web client. `WAVVON_WEB_CLIENT` (and the `web_client`
key of `hub.toml`) names the one a hub hosts: with `https://` or `http://` it
is downloaded once and the copy kept under `web-client-cache/` (a changed value
downloads again), any other `<scheme>://` refuses to start, no scheme is a
path (a directory with `index.html`, or a `.tar.gz` of one), unset or empty
hosts nothing. `wavvon-hub setup` asks for it and `--doctor` reports it. Each
clients release publishes the address to copy; nothing in this repo pins a
clients version. An invite page (`/join/<code>`) lists the hosted client and
the entries the admin keeps in `invite_clients` (`/admin/invite-clients`).

Defines every signed envelope type: `ControlRecord` (genesis, transfer,
recovery), `HomeHubList`, `SubkeyCert`, `PairingOffer`, DM envelopes, prefs
blob, the recovery policy, request, guardian proofs and vouch
(`wavvon/recovery-request/v2` and friends), and more. Each has a versioned tag
(`b"wavvon/<name>/v1\0"`) and length-prefixed binary encoding. Also: the
recovery-phrase guardian factor (24 BIP39 words, a recovery factor and never
an identity), a pure-Rust WebAuthn verifier for passkey guardians, X25519 ECDH
from an Ed25519 seed for E2E DMs, AES-256-GCM, PoW helpers.

**Every client must match this crate byte-for-byte.** Test vectors are data in
`crates/identity/wire-vectors.json` (the one authority, also a release asset;
`tests/wire_vectors.rs` only loads and asserts it) and are mirrored in the clients
repo (TypeScript and desktop Rust), each asserting the same vectors. Changing an
envelope is a cross-repo operation — use the **`wire-format-change`** skill.

### `hub-env` — cross-process config keys

Entry: `crates/hub-env/src/lib.rs`. Dependency-free; holds only the **names** of
the `WAVVON_*` env keys that cross a process boundary, shared by hub, farm and
agent.

It exists because those names were string literals on both sides and drifted:
farm and agent spent months setting `WAVVON_HUB_DB` and `WAVVON_HUB_HTTP_PORT`,
names the hub has never read, so spawned hubs ignored their allocated port and
shared one database — silently. Never spell such a name as a literal.
`wavvon_hub::settings` has a test that sets every spawnable key and asserts it
reaches `Settings`.

### The rest

- **`farm`** — fleet control plane: hub lifecycle (spawn, monitor, stop), server registration, reverse-proxy to hub processes, farm-level SSO. Partially implemented; see the wiki's `farm-model.md` and `farm-impl.md`.
- **`agent`** — fleet worker node. Reverse-connects to farm over WebSocket, spawns and monitors local hub processes on its behalf. No HTTP surface.
- **`rate-limit`** — the per-IP token-bucket limiter, shared by hub and farm so the farm's auth and TOTP routes get the same budget as the hub's. The hub re-exports it as `wavvon_hub::rate_limit`.
- **`demo-seed`** — populates a running hub with realistic demo data for screenshots.

---

## Non-obvious constraints

**Every write a user sends is idempotent.** The client makes the UUID and the
hub adopts it as the id of the row. The same id from the same author in the
same place answers with what is stored: no second row, broadcast, notification
or count; an id that belongs to someone else, or somewhere else, is a 409. A
relay passes the id on. For any new write, ask what happens when the request
arrives twice, and test it. In the same way, a thing that refers to another
carries its id: never leave a client to match by text or by time.

**CI's clippy can be newer than yours, and it fails the build.** `build.yml`
uses `dtolnay/rust-toolchain@…  # stable`, so it picks up new lints the day
they land. A local toolchain a few weeks old gives a clean
`cargo clippy --workspace -- -D warnings` and a red pipeline — which has now
happened twice in a row, on `result_large_err` and then `result_unit_err`,
the second only reachable because fixing the first let clippy get past it.
`rustup update stable` before trusting a green local clippy run, and expect
the fix to be a real one: these lints have been right both times.

**Migrations: a frozen baseline, then numbered steps.** `baseline` in
`db/migrations.rs` is idempotent and runs on every start; it is frozen. Any
schema or data change is a new arm in `step` and a bump of
`SCHEMA_VERSION`. A step runs once, in a transaction, and the version it
reaches is recorded in `schema_version`. Never append to the baseline: a
one-shot data migration there runs on every boot, which is how the
voice-channel conversion kept turning a room an admin had switched back to
text into a voice room at each restart. A database newer than the binary is
refused before the baseline runs.

**Until 1.0 a step may be destructive** (`DROP`, `ALTER ... TYPE`, renames,
reshaping a table): take that when it gives the better schema. **From 1.0.0
steps are additive only, and that is absolute**: new tables, and new columns
that are nullable or carry a `DEFAULT`, so an older binary can still insert.
Removals wait for a major.

**PostgreSQL: one backend, a declared floor, a configurable pool.** PostgreSQL is
the only backend, and reopening that needs a new entry in the wiki's
`decisions.md` — the reasoning is recorded there. The hub declares a **minimum
server version** (`db/version.rs`, currently PG 14) and checks it *before*
migrations, so an old server gets a sentence instead of a half-applied schema; CI
runs the matrix against both ends of the supported range. Pool size is
`WAVVON_DB_MAX_CONNECTIONS` (default 5) on hub and farm — it caps concurrent
*queries*, not concurrent users, and the sum across hubs sharing one server must
stay under its `max_connections`.

**The hub bundles PostgreSQL, and the mode is chosen by absence.** With no
`WAVVON_DATABASE_URL` the hub starts and manages its own server
(`crates/hub/src/embedded_pg.rs`); with one, it uses that and never touches a
server it did not create. Installs are version-scoped
(`<data_root>/pg/<version>/`) and the previous major's binaries are never
deleted, because they are what can still read old data. On a major mismatch the
hub **refuses with instructions** rather than starting — half-migrating a data
directory is unrecoverable. `--doctor` reports which mode is active and where
the data lives; `backup`/`restore` go through the bundled `pg_dump`.

One live caveat: **bundled mode does not work on musl** (the archive's `initdb`
wants `libicuuc.so.74`, which no current Alpine ships, and its `libpq.so.5` also
wants krb5) even though the release still publishes musl targets advertising a
no-prerequisites path; a musl build refuses bundled mode up front. The glibc
archive is not dependency-free either — its `postgres` links `libxml2.so.2`,
and since the upstream rebuild of 2026-10-18 it needs **glibc 2.36** (Debian 12,
Ubuntu 24.04; not Ubuntu 22.04, which is why CI tests on 24.04) —
and `initdb` refuses to run as root, which is why the Docker image installs
`libxml2` and runs as the unprivileged `wavvon` user (uid 10001). Every
documented Docker path uses an external database, so nothing exercised the
image's bundled mode until that was found by hand.

The **major-upgrade path is walked end to end** as of 2026-09-10, across two
real majors, by `e2e-topology`'s `pgupgrade` stage: a hub carrying PostgreSQL
17 fills a genuine 17 data directory, takes a backup with its own binaries, the
18 hub refuses it, and 18's `pg_restore` reads 17's dump — coming back under
the same public key with the data intact and both version-scoped installs still
on disk. Reach for that stage before touching `embedded_pg.rs` or `db/dump.rs`:
it found two bugs on its first run that no in-process test could, because both
live in the sequence rather than in a function.

**A binary bundles exactly one archive, chosen at build time**, so the stage
needs a second one:
`POSTGRESQL_VERSION="=17.6.0" cargo build -p wavvon-hub --target-dir target-pg17`
(or point `E2E_OLD_HUB_BIN` elsewhere). That env var is also the answer to
"how do I test anything about two majors" in general.

**List endpoints paginate with one dialect:** an array plus `limit` and a keyset
cursor. No envelope, no offset paging, no second shape. A paginated endpoint also
needs a client that *pages* — raising a cap without one just moves the silent
truncation to a bigger number.

Adding a query parameter beside the paging keys? **Spell `limit` and `cursor`
out in the new struct; never `#[serde(flatten)]` in `PageQuery`.** `Query`
deserializes with `serde_urlencoded`, which hands a flattened struct every
value as a string and then fails to parse `limit` as an integer — and only
when `limit` or `cursor` is actually present, so the flattened version passes
every test that does not page. Filtering also belongs in the SQL, before
`LIMIT`: dropping rows from a fetched page hands back a short one, and a
client paging to exhaustion reads that as the end of the list.

**Adding a hub feature a client branches on? Add its capability string.**
`GET /info` carries `capabilities`, and clients decide what to render by testing
membership — never by comparing `version`. One sorted list in
`crates/hub/src/capabilities.rs`; add the line in the same commit that adds the
feature. This bites here more than elsewhere because each hub serves its own
baked-in web client and that client is multi-hub — the copy served by hub A talks
to hubs B and C, so there is no "client and server update together". Strings
never change spelling once published (that's a removal, and removals wait for a
major).

**Duplicate endpoints get folded, not versioned side by side.** Two route
families over one table means two half-specified behaviours that disagree —
`/moderation/channels/{id}/bans` and `/channels/{id}/bans` did exactly that and
silently erased ban reasons. `/channels/{id}/bans` is now the only channel-ban
API; `/channels/{id}/members` was deleted (it ignored its `channel_id` and
returned the `/users` rows).

**Silent fallthroughs are the bug class to watch for here.** Duplicated env-var
name literals let farm/agent configure hubs with keys the hub never read, and a
client's WebSocket enum matched unknown events as `Other => {}`, so four hub
features were simply absent with no symptom. Both cost months. When you add a
catch-all arm or a cross-process string, make the unknown case say something.

Two hub-side instances from 2026-09-07, both the "transient read as final"
variant: the DM outbox dropped an unparsable envelope with `.ok()` and
delivered the message hollow, recording it a success — and the naive fix
(propagate the error) would have parked the whole queue behind one bad row,
so the two failures are now distinguished, `Db` ending the pass and
`Unreadable` bouncing that row alone. The other was the demo client exiting on a
429 from the shared per-IP auth limiter while waiting to be invited, which
kept the clients' live workflow red for days.

Its 2026-09-10 shape: **one slot for a thing that has several.**
`ws_key_senders` was `HashMap<pubkey, sender>` with an unconditional insert on
connect and an unconditional remove on disconnect — so a second socket for the
same identity overwrote the first, and then the first socket's teardown removed
the entry the second had just written. The survivor was registered nowhere and
every targeted message to it was dropped silently; for voice that is no sender
key, so every datagram is discarded at the key lookup and the call is silent
while the roster, the transport and the relay all look right. Two tabs, a
paired device, or the overlap of an ordinary reconnect arranges it. The map is
now nested by `session_id`, which `app_sessions` and the screen-share teardown
next door had been doing all along, each with a comment saying why. **When you
add a per-user map, ask how many sockets one user has** — the answer is not
one, and the failure is quiet.

**The auth limiter is per IP and one login costs two requests** (three through a join link: `/join/{code}` shares the bucket so a code cannot be guessed for free) — a shared
address (office, school, CGNAT) spends the default budget on ordinary
arrivals, and to the person turned away it looks like a hub that will not have
them. `WAVVON_AUTH_RATE_BURST` / `WAVVON_AUTH_RATE_PER_SEC` exist for that;
the defaults are unchanged. If you are debugging "the client keeps landing on
the welcome screen", check for 429s before anything else.

**Leaving, a hub kick and a ban end membership the same way.** All three go
through `routes/moderation/exit.rs`: the name and what the person wrote stay,
and so do badges kept for good. Everything else the hub held for them goes:
profile, sessions, push subscriptions, DH key, RSVPs,
programs, webhooks, home-hub services, the membership certificate and
conditional badges. Only the event (`member.left`, `member.kicked`,
`member.banned`) and the ban row differ. Something new that a member owns on
the hub belongs in that cleanup too; a table left out of it outlives the
membership silently. A *voice* kick is different: it only takes someone out
of one room.

**Signing roles (identity-control.md).** The identity id is the public half of
a one-time genesis key, not derived from anything; the genesis key signs record
0 and is dropped. One master device holds the controller key. Genesis is signed
by the genesis key, a transfer by the **outgoing** controller, a recovery by the
**incoming** controller plus guardian evidence. Certs, the home-hub list,
revocations, idle policy and the recovery policy are signed by the controller;
a prefs blob by any linked device with its cert. Getting these roles backwards
is the bug class to watch for.

**Recovery runs at one home hub and is kept at all of them**
(`identity_recovery.rs`, `recovery_worker.rs`, `routes/recovery_*.rs`). The hub a
recovering device goes to is the *running hub*: it announces the request to the other
home hubs before its clock starts, and its worker (30 s pass) signs the `RecoveryVouch`
once K factors are proven, the wait has elapsed and head and policy are unchanged. A proof,
a cancel and the lock travel hub to hub (`/federation/recovery/...`); a hub that already
holds one forwards nothing, which ends the exchange. When every factor is proven the request
is *locked*: that hub refuses its cancel, a transfer and a new policy. One guardian is a valid
policy, and so is one a single hub could complete: those never lock
(`RecoveryPolicy::locks_when_all_proven`), because the cancel is then what stops a theft. A new head voids every
other open request, and a recovery also deletes the identity's certs and sessions. The
worker's `tick` takes `now`, so tests do not wait a day.

**Guardian factors are set up by the master device only** (`require_master` in
`routes/recovery_guardians.rs`: the session's device must be the head's controller subkey),
and a policy is refused unless this hub already holds what it must check itself: the
authenticator secret (`recovery_totp`, copied to every home hub by
`POST /federation/recovery-totp/{id}`), the passkey credential registered on the page at
`/recovery/passkey`, the friend's signed acceptance (`recovery_friend_guardians`). A code is
checked only at the hub running the request. The hub admin is a guardian through the permission
`identity.recovery.approve`.

**Two-axis state model.** Community-axis state (channels, messages, roles) lives
on community hubs. Personal-axis state (prefs, DM history, block/mute/ignore,
home hub list, custom themes, drafts) lives on the user's home hub(s). Don't mix
them.

**Identity is an id under a control chain, not an account.** No email,
password or username. The roster key of a user is the identity id; devices are
subkeys with certs the controller signed. Auth takes a subkey cert and the
`control_chain` it was issued under — see `resolve_canonical_identity` in
`crates/hub/src/auth/handlers.rs`; don't bypass it in endpoints that key off
user identity. A cert is judged against the higher of the presented chain and
the chain the hub holds, so a stale chain never revives a dead device. A key
with no cert (a hub, a peer, a program) stays its own canonical id.

**Resolving a device key to its identity: use `master_of`.** Clients register a
device cert when they *connect*, which is strictly earlier than the auth that
presents it, so `subkey_certs` is the only place the link exists for a while.
Anything that answers "which identity is this member?" goes through one
resolver.

---

## Tests

Integration tests in `crates/hub/tests/*_flow.rs` compile as **one binary** (`tests/main.rs` declares each file as a module, `autotests = false`), so the crate links once rather than once per file; a new test file needs its `mod` line there. They use `wavvon_test_server::TestServer` (crates/test-server, in-process)
against a **fresh, isolated PostgreSQL database per test**
(`common::create_test_db()` creates it via `PgPoolOptions` and runs the real
migrations). Set `TEST_DATABASE_URL` if your server isn't
`postgres://postgres:postgres@localhost:5432`. Locally,
`docker run -d -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:16-alpine`
suffices.

New endpoints need at minimum a happy-path and a rejection test.

A `PoolTimedOut` failure is almost always `max_connections` exhaustion under
parallelism, not a real fault — re-run the failing module (`-E 'test(/^voice_rtc_flow::/)'`), or lower
`test-threads` (`-j 2`). The nextest profile already caps it at 4.

**Every test has a deadline.** `.config/nextest.toml` kills a test after two
minutes. Plain `cargo test` has no timeout at all, and a test whose loop waits
on a parameter the hub stopped reading spun silently for 90 minutes before
anyone looked.

**A test that can skip itself must be unable to skip in CI.** Print
`WAVVON-TEST-SKIPPED:` and CI fails on it (`build.yml`); CI's nextest profile
shows the output of passing tests because the runner otherwise swallows it,
and the guard would grep a log that cannot contain what it looks for. Skips are
legitimate — `pg_dump` and a built `wavvon-hub` are not on every dev box — but a
green run that did not execute the test is worse than no test. A backup test
"passing" in 0.00s is what that looks like.

**A new config variant needs a test that executes it, not one that tests its
inputs.** `hub_isolation = 'schema'` shipped with unit tests over the URL it
builds and nothing that had ever started a hub behind one; the failure mode was
migrating into `public` and silently sharing it again. Enumerable config means
one end-to-end test per value.

---

## Conventions

- Code comments in **English**, and only when the WHY is non-obvious. Don't explain WHAT.
- No comments in GitHub Actions workflow files — explain the choice in the commit message or the docs.
- Design decisions go in the wiki's `decisions.md` (newest entry at the top: decision / alternatives / tradeoff / outcome). Mark superseded entries; don't delete them.
- Competitor references are allowed — factual, no logos, no disparagement.
