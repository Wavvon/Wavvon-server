//! WebAuthn assertion verification in pure Rust (identity-recovery-guardians.md
//! §2): ES256, RS256 and EdDSA over the public key a browser reports as a
//! SubjectPublicKeyInfo DER (`AuthenticatorAttestationResponse.getPublicKey()`).
//! No OpenSSL; a passkey guardian's proof is re-checked by every peer.

use anyhow::{anyhow, bail, Context, Result};
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::wire::write_str;

/// COSE algorithm identifiers a credential may use.
pub const COSE_ES256: i32 = -7;
pub const COSE_EDDSA: i32 = -8;
pub const COSE_RS256: i32 = -257;

const ED25519_SPKI_PREFIX: [u8; 12] = [
    0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
];
const FLAG_USER_PRESENT: u8 = 0x01;

/// One passkey registered at one home hub. A passkey factor is one credential
/// per hub (WebAuthn binds a credential to a relying party), so a policy lists
/// several of these under one factor id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyCredential {
    /// The home hub this credential is registered at (its hub key).
    pub hub_pubkey: String,
    pub rp_id: String,
    pub credential_id_hex: String,
    /// COSE algorithm: -7 (ES256), -8 (EdDSA) or -257 (RS256).
    pub alg: i32,
    /// SubjectPublicKeyInfo DER, hex.
    pub public_key_hex: String,
}

impl PasskeyCredential {
    /// The policy's `public_data` entry for this credential:
    /// `hub_pubkey|rp_id|credential_id_hex|alg|public_key_hex`.
    pub fn to_datum(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}",
            self.hub_pubkey, self.rp_id, self.credential_id_hex, self.alg, self.public_key_hex
        )
    }

    pub fn from_datum(datum: &str) -> Result<Self> {
        let parts: Vec<&str> = datum.split('|').collect();
        let [hub_pubkey, rp_id, credential_id_hex, alg, public_key_hex] = parts.as_slice() else {
            bail!("a passkey datum has five parts");
        };
        Ok(Self {
            hub_pubkey: hub_pubkey.to_string(),
            rp_id: rp_id.to_string(),
            credential_id_hex: credential_id_hex.to_string(),
            alg: alg.parse().context("alg is not an integer")?,
            public_key_hex: public_key_hex.to_string(),
        })
    }
}

/// A WebAuthn `get()` response, as the browser returns it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebAuthnAssertion {
    pub credential_id_hex: String,
    pub authenticator_data_hex: String,
    /// `clientDataJSON` exactly as returned (its bytes are hashed).
    pub client_data_json: String,
    pub signature_hex: String,
}

impl WebAuthnAssertion {
    pub(crate) fn digest_bytes(&self) -> Vec<u8> {
        let mut buf = Vec::new();
        write_str(&mut buf, &self.credential_id_hex);
        write_str(&mut buf, &self.authenticator_data_hex);
        write_str(&mut buf, &self.client_data_json);
        write_str(&mut buf, &self.signature_hex);
        buf
    }
}

/// The challenge a passkey guardian signs: SHA-256 of the recovery request's
/// signing bytes.
pub fn webauthn_challenge(request_signing_bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(request_signing_bytes).into()
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
}

/// Verifies an assertion against one registered credential: the client data
/// names this challenge and a page served from the relying party, the
/// authenticator data is for the relying party and says the user was present,
/// and the signature over `authenticatorData || SHA-256(clientDataJSON)`
/// verifies under the credential's key.
pub fn verify_webauthn_assertion(
    credential: &PasskeyCredential,
    expected_challenge: &[u8; 32],
    assertion: &WebAuthnAssertion,
) -> Result<()> {
    if assertion.credential_id_hex != credential.credential_id_hex {
        bail!("assertion is for another credential");
    }
    let client: ClientData = serde_json::from_str(&assertion.client_data_json)
        .context("clientDataJSON is not valid JSON")?;
    if client.kind != "webauthn.get" {
        bail!("clientData type is not webauthn.get");
    }
    let challenge = URL_SAFE_NO_PAD
        .decode(client.challenge.trim_end_matches('='))
        .map_err(|_| anyhow!("challenge is not base64url"))?;
    if challenge != expected_challenge {
        bail!("challenge does not match the request");
    }
    if !origin_matches_rp(&client.origin, &credential.rp_id) {
        bail!("origin is not the relying party");
    }
    let auth_data = hex::decode(&assertion.authenticator_data_hex)
        .map_err(|_| anyhow!("authenticator data is not hex"))?;
    if auth_data.len() < 37 {
        bail!("authenticator data is too short");
    }
    if auth_data[..32] != Sha256::digest(credential.rp_id.as_bytes())[..] {
        bail!("rpIdHash is not the relying party's");
    }
    if auth_data[32] & FLAG_USER_PRESENT == 0 {
        bail!("user presence flag not set");
    }
    let mut signed = auth_data;
    signed.extend_from_slice(&Sha256::digest(assertion.client_data_json.as_bytes()));
    let signature =
        hex::decode(&assertion.signature_hex).map_err(|_| anyhow!("signature is not hex"))?;
    let spki =
        hex::decode(&credential.public_key_hex).map_err(|_| anyhow!("public key is not hex"))?;
    match credential.alg {
        COSE_ES256 => verify_es256(&spki, &signed, &signature),
        COSE_RS256 => verify_rs256(&spki, &signed, &signature),
        COSE_EDDSA => verify_eddsa(&spki, &signed, &signature),
        other => bail!("unsupported algorithm {other}"),
    }
}

/// True when the page that ran the ceremony was served from `rp_id` or one of
/// its subdomains, over https (or plain http on localhost).
fn origin_matches_rp(origin: &str, rp_id: &str) -> bool {
    let Some((scheme, rest)) = origin.split_once("://") else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    let host = authority.split(':').next().unwrap_or("");
    let scheme_ok = scheme == "https" || (scheme == "http" && host == "localhost");
    scheme_ok && !rp_id.is_empty() && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

fn verify_es256(spki: &[u8], message: &[u8], signature_der: &[u8]) -> Result<()> {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;
    let key = VerifyingKey::from_public_key_der(spki)
        .map_err(|_| anyhow!("not a P-256 SubjectPublicKeyInfo"))?;
    let signature =
        Signature::from_der(signature_der).map_err(|_| anyhow!("signature is not DER ECDSA"))?;
    key.verify(message, &signature)
        .map_err(|_| anyhow!("ES256 signature does not verify"))
}

fn verify_rs256(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    use rsa::pkcs1v15::{Signature, VerifyingKey};
    use rsa::pkcs8::DecodePublicKey;
    use rsa::signature::Verifier;
    let key = rsa::PublicKey::from_public_key_der(spki)
        .map_err(|_| anyhow!("not an RSA SubjectPublicKeyInfo"))?;
    let signature =
        Signature::try_from(signature).map_err(|_| anyhow!("malformed RSA signature"))?;
    VerifyingKey::<rsa::sha2::Sha256>::new(key)
        .verify(message, &signature)
        .map_err(|_| anyhow!("RS256 signature does not verify"))
}

fn verify_eddsa(spki: &[u8], message: &[u8], signature: &[u8]) -> Result<()> {
    if spki.len() != 44 || spki[..12] != ED25519_SPKI_PREFIX {
        bail!("not an Ed25519 SubjectPublicKeyInfo");
    }
    crate::verify_signature(&hex::encode(&spki[12..]), message, signature)
        .map_err(|_| anyhow!("EdDSA signature does not verify"))
}
