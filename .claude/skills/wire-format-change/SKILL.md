---
name: wire-format-change
description: Checklist for changing a signed envelope or the backup format — which repos implement it and must match byte-for-byte, the version-tag rule, and what "done" means. Use whenever touching crates/identity, an envelope layout, signing bytes, or the .wavvon-backup format.
---

# Changing a wire format

The signing bytes of every Wavvon envelope are implemented here and in each SDK,
and all of them must agree byte-for-byte. The clients hold none of their own:
the web client uses the JS SDK, the desktop shell the Rust SDK and this
repository's `wavvon-identity` crate. Getting this wrong doesn't produce a
compile error — it produces signatures one side rejects, in production, on
someone else's hub.

| Where | Repo | File |
|---|---|---|
| **Authority** | Wavvon-server (here) | `crates/identity/src/` |
| **Vectors (data)** | Wavvon-server (here) | `crates/identity/wire-vectors.json`, asserted by `tests/wire_vectors.rs` |
| JS SDK (the web client's implementation) | Wavvon-sdk-js | `src/auth.ts`, `identityWire.ts`, `dmCrypto.ts`, `prefsBlob.ts`, `backup.ts`; `test/conformance.test.ts` |
| Rust SDK (the desktop shell's) | Wavvon-sdk-rust | `src/`, on a pinned `wavvon-identity`; `tests/conformance.rs` |
| The other SDKs | Wavvon-sdk-{python,dotnet,go,java} | their conformance tests read the same JSON |
| Vendored vectors | Wavvon-clients | `wire-vectors/wire-vectors.json` + `wire-vectors/SOURCE` (the server commit) |
| Human-readable spec | Wavvon-docs | `docs/wire-format.md` |

The `.wavvon-backup` format follows the same discipline, but nothing in this
repository reads it: the JS SDK (`src/backup.ts`) and the Rust SDK
(`src/backup.rs`) implement it and assert one fixed vector.

**The vectors are data, with one authority.** Every expected output is in
`crates/identity/wire-vectors.json` (a string starting with `@` names a
fixture); no test spells one out. The file ships as a release asset, the SDKs
assert it, and Wavvon-clients holds a byte-identical copy refreshed only by its
`scripts/sync-wire-vectors.mjs [ref]`, which CI checks against this repo at the
commit recorded in `wire-vectors/SOURCE`.

## The rule that makes this safe

**Never change the layout under an existing version tag.** The tag
(`b"wavvon/<name>/v1\0"`) is part of the signing bytes. A changed layout needs a
**new tag** — `wavvon/subkey-cert/v2\0` — so an old verifier rejects the new
format cleanly instead of computing a different hash over the same bytes and
reporting "invalid signature" for a reason nobody can find.

Deployments are **not** synchronized. Every hub serves its own baked-in copy of
the web client, and that copy talks to other hubs. So at any moment there are
old verifiers and new signers in the same network. A new version must be
introduced additively: emit the old version until the floor moves, accept both.

## Order of operations

1. **Decide whether this needs a new version tag at all.** Adding a field to the layout does. Adding a new envelope type doesn't touch existing ones.
2. **Change `crates/identity/src/`** — the authority. Keep the encoding explicit and length-prefixed; don't reach for a serialization crate that could change its output between versions.
3. **Add vectors to `crates/identity/wire-vectors.json`** for the new version, using the fixed inputs the spec defines, and assert them in `tests/wire_vectors.rs`. Keep the old vectors — they're the proof v1 still round-trips. Land it on `develop` first: the clients sync from a commit.
4. **Update the spec** in Wavvon-docs `docs/wire-format.md`: the envelope layout section and the fixed inputs, so the SDKs have something to implement *against* rather than reading Rust.
5. **Implement it in the SDKs**, JS and Rust first since the clients run on them, asserting the new vector in each conformance test by computing it from the JSON inputs. Never paste expected hex into a test file. Then, in Wavvon-clients, pin both SDKs and run `node scripts/sync-wire-vectors.mjs [ref]` to vendor the new JSON.
6. **If a client must know whether a hub speaks the new version**, add a capability string in `crates/hub/src/capabilities.rs` in the same commit. Clients test membership; they never compare version numbers.
7. **Run every vector suite.** `cargo test -p wavvon-identity` here; `npm run check` in the JS SDK and `scripts/check` in the Rust SDK; in the clients repo `cargo test --workspace` and `node scripts/check-wire-vectors.mjs`.

## What "done" means

All vector suites green, the spec updated, the clients pinned to SDKs that have
the change, and — if it is observable to a client — a capability string added. A
change that has not reached every SDK is **not** done, and saying which are
outstanding is part of the deliverable, not a footnote.

If you cannot reach an SDK or the clients repo (not checked out, no permission),
stop and say exactly which pieces are outstanding and which files they live in.

> This checklist is duplicated in Wavvon-clients as the same skill, on purpose:
> each repo has to be usable alone. If you change one, change both.
