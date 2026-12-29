(function () {
  var params = new URLSearchParams(location.search);
  var what = document.getElementById("what");
  var go = document.getElementById("go");
  var status = document.getElementById("status");

  function b64uToBytes(s) {
    s = s.replace(/-/g, "+").replace(/_/g, "/");
    while (s.length % 4) s += "=";
    var raw = atob(s);
    var out = new Uint8Array(raw.length);
    for (var i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
    return out;
  }
  function toHex(buf) {
    return Array.prototype.map
      .call(new Uint8Array(buf), function (b) { return ("0" + b.toString(16)).slice(-2); })
      .join("");
  }
  function text(buf) {
    return new TextDecoder().decode(new Uint8Array(buf));
  }
  function say(msg) { status.textContent = msg; }
  async function json(url, init) {
    var r = await fetch(url, init);
    if (!r.ok) throw new Error((await r.text()) || r.statusText);
    return r.json();
  }
  function post(url, body) {
    return json(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(body),
    });
  }
  function assertionOf(cred) {
    var r = cred.response;
    return {
      credential_id_hex: toHex(cred.rawId),
      authenticator_data_hex: toHex(r.authenticatorData),
      client_data_json: text(r.clientDataJSON),
      signature_hex: toHex(r.signature),
    };
  }

  async function register(token) {
    var o = await json("/recovery/passkey/registrations/" + encodeURIComponent(token));
    var challenge = b64uToBytes(o.challenge);
    var created = await navigator.credentials.create({
      publicKey: {
        challenge: challenge,
        rp: { id: o.rp_id, name: o.rp_name },
        user: {
          id: b64uToBytes(o.user_handle),
          name: o.identity_id.slice(0, 8),
          displayName: "Wavvon recovery",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },
          { type: "public-key", alg: -8 },
          { type: "public-key", alg: -257 },
        ],
        authenticatorSelection: { residentKey: "preferred", userVerification: "preferred" },
        attestation: "none",
      },
    });
    var got = await navigator.credentials.get({
      publicKey: {
        challenge: challenge,
        rpId: o.rp_id,
        allowCredentials: [{ type: "public-key", id: created.rawId }],
        userVerification: "preferred",
      },
    });
    await post("/recovery/passkey/registrations/" + encodeURIComponent(token), {
      credential_id_hex: toHex(created.rawId),
      public_key_spki_hex: toHex(created.response.getPublicKey()),
      alg: created.response.getPublicKeyAlgorithm(),
      create_client_data_json: text(created.response.clientDataJSON),
      assertion: assertionOf(got),
    });
    say("Passkey registered. You can close this page and go back to Wavvon.");
  }

  async function prove(identity, request) {
    var base = "/identity/" + encodeURIComponent(identity) + "/recovery/requests/" + encodeURIComponent(request);
    var o = await json(base + "/passkey-options");
    var got = await navigator.credentials.get({
      publicKey: {
        challenge: b64uToBytes(o.challenge),
        rpId: o.rp_id,
        allowCredentials: o.allow_credentials.map(function (c) {
          return { type: "public-key", id: new Uint8Array(c.credential_id_hex.match(/../g).map(function (h) { return parseInt(h, 16); })) };
        }),
        userVerification: "preferred",
      },
    });
    var credentialId = toHex(got.rawId);
    var match = o.allow_credentials.filter(function (c) { return c.credential_id_hex === credentialId; })[0];
    if (!match) throw new Error("That passkey is not one of this identity's guardians at this hub");
    await post(base + "/proofs", {
      kind: "passkey",
      factor_id: match.factor_id,
      hub_pubkey: o.hub_pubkey,
      assertion: assertionOf(got),
    });
    say("Passkey proven. You can close this page and go back to Wavvon.");
  }

  async function lookup(token) {
    var base = "/recovery/passkey/lookups/" + encodeURIComponent(token);
    var o = await json(base);
    var got = await navigator.credentials.get({
      publicKey: {
        challenge: b64uToBytes(o.challenge),
        rpId: o.rp_id,
        userVerification: "preferred",
      },
    });
    var r = await post(base, { assertion: assertionOf(got) });
    if (!r.identity_ids || !r.identity_ids.length) {
      throw new Error("That passkey is not a recovery guardian of any identity at this hub");
    }
    say("Identity found. You can close this page and go back to Wavvon.");
  }

  var action;
  if (params.get("lookup")) {
    what.textContent = "Use your passkey to find the Wavvon identity it guards.";
    action = function () { return lookup(params.get("lookup")); };
  } else if (params.get("registration")) {
    what.textContent = "Register a passkey as a recovery guardian of your Wavvon identity.";
    action = function () { return register(params.get("registration")); };
  } else if (params.get("identity") && params.get("request")) {
    what.textContent = "Use your passkey to prove one guardian of a recovery.";
    action = function () { return prove(params.get("identity"), params.get("request")); };
  } else {
    what.textContent = "This page is opened from Wavvon.";
    return;
  }
  go.hidden = false;
  go.addEventListener("click", function () {
    go.disabled = true;
    say("Waiting for your passkey...");
    action().catch(function (e) {
      go.disabled = false;
      say("Failed: " + (e && e.message ? e.message : e));
    });
  });
})();
