//! Who owns the hub, as the operator configures it from outside: the
//! `owner_pubkey` setting and `admin users set-owner`.

use anyhow::Result;
use sqlx::PgPool;

/// The configured key this hub last seated. It is seated again only when the
/// operator changes it, so `set-owner` outlives the restarts after it.
const SEATED_KEY: &str = "owner_pubkey_seated";

fn normalized(key: &str) -> Option<String> {
    let key = key.trim().to_lowercase();
    (key.len() == 64 && key.chars().all(|c| c.is_ascii_hexdigit())).then_some(key)
}

/// Makes `key` the one owner. Returns the owner it replaced, if any.
async fn seat(conn: &mut sqlx::PgConnection, key: &str) -> Result<Option<String>> {
    let now = crate::auth::handlers::unix_timestamp();
    let previous: Option<String> = sqlx::query_scalar(
        "SELECT user_public_key FROM user_roles WHERE role_id = 'builtin-owner' LIMIT 1",
    )
    .fetch_optional(&mut *conn)
    .await?;
    sqlx::query(
        "INSERT INTO users (public_key, first_seen_at, is_member) VALUES ($1, $2, TRUE)
         ON CONFLICT (public_key) DO UPDATE SET is_member = TRUE",
    )
    .bind(key)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    sqlx::query("DELETE FROM user_roles WHERE role_id = 'builtin-owner'")
        .execute(&mut *conn)
        .await?;
    sqlx::query(
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ($1, 'builtin-owner', $2)",
    )
    .bind(key)
    .bind(now)
    .execute(&mut *conn)
    .await?;
    Ok(previous.filter(|p| p != key))
}

async fn remember(conn: &mut sqlx::PgConnection, key: &str) -> Result<()> {
    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ($1, $2)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(SEATED_KEY)
    .bind(key)
    .execute(conn)
    .await?;
    Ok(())
}

/// At start: seats the configured key, unless it is the one already seated by
/// an earlier start and somebody owns the hub.
pub async fn seat_configured(db: &PgPool, configured: &str) -> Result<()> {
    let Some(key) = normalized(configured) else {
        tracing::warn!("owner_pubkey is set but not a valid 64-char hex key; ignoring");
        return Ok(());
    };
    let mut tx = db.begin().await?;
    let owner: Option<String> = sqlx::query_scalar(
        "SELECT user_public_key FROM user_roles WHERE role_id = 'builtin-owner' LIMIT 1",
    )
    .fetch_optional(&mut *tx)
    .await?;
    let seated: Option<String> =
        sqlx::query_scalar("SELECT value FROM hub_settings WHERE key = $1")
            .bind(SEATED_KEY)
            .fetch_optional(&mut *tx)
            .await?;
    if owner.is_some() && seated.as_deref() == Some(&key) {
        if owner.as_deref() != Some(&key) {
            tracing::warn!(
                "WAVVON_OWNER_PUBKEY names an earlier owner; the owner set after it stays"
            );
        }
        return Ok(());
    }
    if owner.as_deref() != Some(&key) {
        seat(&mut tx, &key).await?;
        tracing::info!("Hub owner seeded from owner_pubkey: {}…", &key[..16]);
    }
    remember(&mut tx, &key).await?;
    tx.commit().await?;
    Ok(())
}

/// `admin users set-owner`: seats `key` over whatever `configured` says.
pub async fn set_by_hand(
    db: &PgPool,
    key: &str,
    configured: Option<&str>,
) -> Result<Option<String>> {
    let Some(key) = normalized(key) else {
        anyhow::bail!("Invalid pubkey: expected 64 hex characters");
    };
    let mut tx = db.begin().await?;
    let previous = seat(&mut tx, &key).await?;
    if let Some(configured) = configured.and_then(normalized) {
        remember(&mut tx, &configured).await?;
    }
    tx.commit().await?;
    Ok(previous)
}
