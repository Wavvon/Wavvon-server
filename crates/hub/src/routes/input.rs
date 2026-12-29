//! Small checks for caller-supplied values, so bad input answers a 4xx with a
//! sentence instead of reaching the database and coming back as a 500.

use axum::http::StatusCode;

pub type ApiError = (StatusCode, String);

pub const MAX_NAME_LEN: usize = 100;
pub const MAX_TALK_POWER: i64 = 1_000_000;

/// Trims `raw` and refuses it when empty or longer than [`MAX_NAME_LEN`].
pub fn clean_name(raw: &str, what: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() {
        return Err((StatusCode::BAD_REQUEST, format!("{what} cannot be empty")));
    }
    if name.chars().count() > MAX_NAME_LEN {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{what} must be {MAX_NAME_LEN} characters or fewer"),
        ));
    }
    Ok(name.to_string())
}

/// Refuses `value` when it has more than `max` characters (not bytes).
pub fn check_len(value: &str, max: usize, label: &str) -> Result<(), ApiError> {
    if value.chars().count() > max {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{label} must be {max} characters or fewer"),
        ));
    }
    Ok(())
}

pub fn require_pubkey_hex(key: &str) -> Result<(), ApiError> {
    if key.is_empty() || !key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err((
            StatusCode::BAD_REQUEST,
            "public key must be a hex string".to_string(),
        ));
    }
    Ok(())
}

pub fn require_talk_power(value: i64, what: &str) -> Result<(), ApiError> {
    if !(0..=MAX_TALK_POWER).contains(&value) {
        return Err((
            StatusCode::BAD_REQUEST,
            format!("{what} must be 0 to {MAX_TALK_POWER}"),
        ));
    }
    Ok(())
}

pub fn is_fk_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_foreign_key_violation())
}

pub fn is_unique_violation(e: &sqlx::Error) -> bool {
    matches!(e, sqlx::Error::Database(d) if d.is_unique_violation())
}

pub fn db_error(e: sqlx::Error) -> ApiError {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

pub async fn require_known_user(db: &sqlx::PgPool, key: &str) -> Result<(), ApiError> {
    require_pubkey_hex(key)?;
    let found: Option<i64> =
        sqlx::query_scalar("SELECT 1::BIGINT FROM users WHERE public_key = $1")
            .bind(key)
            .fetch_optional(db)
            .await
            .map_err(db_error)?;
    found
        .map(|_| ())
        .ok_or((StatusCode::NOT_FOUND, "User not found".to_string()))
}
