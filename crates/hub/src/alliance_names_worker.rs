//! Keeps the names this hub records for its allies current. A member hub's
//! name is written once, when the alliance forms, and every label taken from
//! that row (a shared channel's hub, a relayed sticker's origin) kept the old
//! name after an ally renamed itself (Wavvon-server#723).

use std::sync::Arc;

use crate::state::AppState;

pub fn spawn(state: Arc<AppState>) {
    tokio::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_secs(90)).await;
        loop {
            refresh_ally_names(&state).await;
            tokio::time::sleep(std::time::Duration::from_secs(3600)).await;
        }
    });
}

/// Reads each ally's public `/info` and records its current name. An answer
/// under another key is not that ally (its address may have changed hands),
/// so it changes nothing; neither does a failure.
pub async fn refresh_ally_names(state: &AppState) {
    let own = state.hub_identity.public_key_hex();
    let allies: Vec<(String, String)> = sqlx::query_as(
        "SELECT DISTINCT hub_public_key, hub_url FROM alliance_members WHERE hub_public_key != $1",
    )
    .bind(&own)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default();

    for (key, url) in allies {
        let info = match state
            .http_client
            .get(format!("{}/info", url.trim_end_matches('/')))
            .timeout(std::time::Duration::from_secs(10))
            .send()
            .await
        {
            Ok(resp) if resp.status().is_success() => resp.json::<serde_json::Value>().await.ok(),
            _ => None,
        };
        let Some(info) = info else { continue };
        if info["public_key"].as_str() != Some(key.as_str()) {
            continue;
        }
        let Some(name) = info["name"]
            .as_str()
            .map(str::trim)
            .filter(|n| !n.is_empty())
        else {
            continue;
        };
        if let Err(e) = sqlx::query(
            "UPDATE alliance_members SET hub_name = $1 WHERE hub_public_key = $2 AND hub_name != $1",
        )
        .bind(name)
        .bind(&key)
        .execute(&state.db)
        .await
        {
            tracing::warn!("could not record an ally's name: {e}");
        }
    }
}
