# wavvon-identity

The wire format of [Wavvon](https://github.com/Wavvon), a self-hosted,
federated voice and text community platform: every signed envelope a client,
bot or hub exchanges, the exact bytes each one signs, and the crypto they use.

- The identity: a stable id (the public half of a one-time genesis key) under
  a hash-linked control chain (genesis, transfer, recovery) held by one master
  device, with per-device subkey certificates and pairing.
- Recovery: the policy a user signs (guardians, threshold, wait), the request
  signed by the new controller, guardian proofs (phrase, TOTP, passkey with a
  pure-Rust WebAuthn verifier, friend, home-hub admin), vouches and cancels.
- Signing bytes for every envelope: control records, home-hub list,
  revocations, prefs blob, the v3 DM envelope, device DM keys, voice grants,
  the auth challenge, webhook deliveries.
- X25519 from an Ed25519 seed, AES-256-GCM, voice key wrap (to a device key) and packet seal,
  outgoing-webhook HKDF and HMAC.
- E2E DM crypto (`dm` module): the pairwise double-ratchet KDFs between
  device keys, the v3 envelope body and slot seals. `device` module: the
  signed device-key record, its retirement and idle policy.

Pure Rust, no async, no I/O. This crate is the authority the Wavvon hub uses;
every other implementation must match it byte for byte. The test vectors are
data, in `wire-vectors.json`, shipped with the crate and with each
[Wavvon-server](https://github.com/Wavvon/Wavvon-server) release.

The layout of each envelope is specified in
[wire-format.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/wire-format.md).
To write a bot or an app rather than reimplement the protocol, use
[wavvon-sdk](https://crates.io/crates/wavvon-sdk).

Licensed under Apache-2.0, unlike the rest of Wavvon-server (AGPL-3.0), so
that third-party clients and SDKs can link it.
