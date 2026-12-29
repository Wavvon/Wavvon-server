pub mod client;
pub mod handlers;

use crate::state::AppState;

/// A federation token for the hub at `url`, from the cache or freshly
/// obtained. Keyed by the URL: a token belongs to the server that issued it,
/// while the key a hub reports about itself over `/info` is only a claim --
/// keying by that let one address overwrite another hub's entry. `None`
/// means it could not be authenticated to, and the caller moves on.
pub async fn peer_token(state: &AppState, url: &str) -> Option<String> {
    if let Some(t) = state.peer_tokens.read().await.get(url).cloned() {
        return Some(t);
    }
    // One login at a time per hub: everything that asks at once when a session
    // is lost would log in on its own and use up the other hub's allowance.
    let turn = state
        .peer_logins
        .lock()
        .await
        .entry(url.to_string())
        .or_default()
        .clone();
    let _turn = turn.lock().await;
    if let Some(t) = state.peer_tokens.read().await.get(url).cloned() {
        return Some(t);
    }
    let t = state
        .federation_client
        .authenticate(url, &state.hub_identity)
        .await
        .ok()?;
    state
        .peer_tokens
        .write()
        .await
        .insert(url.to_string(), t.clone());
    Some(t)
}

/// Drop a cached token that stopped working -- the remote ended our session
/// (ban, leave, recovery) and nothing else would ever replace it. Only the
/// `refused` one: a slow answer must not drop the session that replaced it.
pub async fn forget_peer_token(state: &AppState, url: &str, refused: &str) {
    let mut tokens = state.peer_tokens.write().await;
    if tokens.get(url).is_some_and(|t| t == refused) {
        tokens.remove(url);
    }
}

/// POSTs `body` as JSON to `path` on the hub at `url`, authenticated as this
/// hub (peer session), retrying once with a fresh session when the cached one
/// was refused.
pub async fn post_authed<T: serde::Serialize>(
    state: &AppState,
    url: &str,
    path: &str,
    body: &T,
) -> anyhow::Result<()> {
    let base = url.trim_end_matches('/');
    for attempt in 0..2 {
        let token = peer_token(state, base)
            .await
            .ok_or_else(|| anyhow::anyhow!("cannot authenticate to {base}"))?;
        let resp = state
            .http_client
            .post(format!("{base}{path}"))
            .bearer_auth(&token)
            .json(body)
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await?;
        if resp.status() == reqwest::StatusCode::UNAUTHORIZED && attempt == 0 {
            forget_peer_token(state, base, &token).await;
            continue;
        }
        resp.error_for_status()?;
        return Ok(());
    }
    anyhow::bail!("{base} kept refusing this hub's session")
}
