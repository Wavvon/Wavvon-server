use anyhow::{Context, Result};

use crate::auth::models::{ChallengeResponse, VerifyResponse};
use crate::routes::alliance_models::AllianceDetailResponse;
use crate::routes::dm_models::FederatedDmRequest;
use crate::routes::health::InfoResponse;
use wavvon_identity::Identity;

pub struct FederationClient {
    http: reqwest::Client,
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
