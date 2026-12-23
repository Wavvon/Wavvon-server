//! Control chain storage (`docs/docs/identity-control.md` §9): the chain of an
//! identity as this hub holds it. Whatever reaches the hub is verified first,
//! and the hub keeps the highest head it has seen from anyone.

use axum::http::StatusCode;
use sqlx::{PgPool, Row};
use wavvon_identity::{
    fork_winner, verify_control_chain, ControlChain, ControlRecord, ForkOutcome,
};

use crate::auth::handlers::unix_timestamp;

/// Records a chain may carry before the hub refuses to read it: a lifetime of
/// transfers and recoveries is a handful, this only bounds what a stranger can
/// make the hub verify.
pub const MAX_CHAIN_RECORDS: usize = 256;

/// What storing a chain did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Accepted {
    /// Nothing new: the hub already held this chain or a longer one.
    Unchanged,
    /// The head moved forward.
    Advanced,
    /// A fork settled in favour of the incoming record (a recovery over a
    /// transfer, or over a recovery with a higher hash): the stored tail was
    /// replaced.
    Replaced,
    /// Two valid transfers extend one head: an identity conflict. The hub
    /// keeps what it had.
    Conflict,
}

fn db_err(e: impl std::fmt::Display) -> (StatusCode, String) {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

/// The stored records of `identity_id`, in sequence order.
pub async fn load_records(
    db: &PgPool,
    identity_id: &str,
) -> Result<Vec<ControlRecord>, (StatusCode, String)> {
    let rows = sqlx::query(
        "SELECT record_json FROM identity_control WHERE identity_id = $1 ORDER BY sequence",
    )
    .bind(identity_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|r| {
            serde_json::from_str(&r.get::<String, _>("record_json"))
                .map_err(|e| db_err(format!("identity_control.record_json: {e}")))
        })
        .collect()
}

/// The verified chain this hub holds for `identity_id`, if any.
pub async fn load_chain(
    db: &PgPool,
    identity_id: &str,
) -> Result<Option<ControlChain>, (StatusCode, String)> {
    let records = load_records(db, identity_id).await?;
    if records.is_empty() {
        return Ok(None);
    }
    verify_control_chain(identity_id, &records)
        .map(Some)
        .map_err(|e| db_err(format!("stored chain no longer verifies: {e}")))
}

/// Like [`load_chain`], refusing when the hub has none.
pub async fn require_chain(
    db: &PgPool,
    identity_id: &str,
) -> Result<ControlChain, (StatusCode, String)> {
    load_chain(db, identity_id).await?.ok_or((
        StatusCode::CONFLICT,
        "This hub holds no control chain for that identity".to_string(),
    ))
}

/// Verifies `records` as a whole chain of `identity_id` (`400` when it does not).
pub fn verify_submitted(
    identity_id: &str,
    records: &[ControlRecord],
) -> Result<ControlChain, (StatusCode, String)> {
    if records.len() > MAX_CHAIN_RECORDS {
        return Err((StatusCode::BAD_REQUEST, "chain is too long".to_string()));
    }
    verify_control_chain(identity_id, records)
        .map_err(|e| (StatusCode::BAD_REQUEST, format!("Bad control chain: {e}")))
}

/// Combines a submitted run of records with what is stored: a run that starts
/// at sequence 0 is a whole chain, any other must extend the stored chain.
pub async fn assemble(
    db: &PgPool,
    identity_id: &str,
    submitted: Vec<ControlRecord>,
) -> Result<ControlChain, (StatusCode, String)> {
    let Some(first) = submitted.first() else {
        return Err((StatusCode::BAD_REQUEST, "no records".to_string()));
    };
    if first.sequence == 0 {
        return verify_submitted(identity_id, &submitted);
    }
    let mut stored = load_records(db, identity_id).await?;
    let start = first.sequence as usize;
    if stored.len() < start {
        return Err((
            StatusCode::CONFLICT,
            format!(
                "This hub's chain stops at {}, not before {start}",
                stored.len()
            ),
        ));
    }
    stored.truncate(start);
    stored.extend(submitted);
    verify_submitted(identity_id, &stored)
}

/// Stores a verified chain: appends what is new, settles a fork by
/// [`fork_winner`], and never moves backwards. Only the storage step:
/// `routes::identity::adopt_chain` is what a chain from outside goes through.
pub async fn accept_chain(
    db: &PgPool,
    chain: &ControlChain,
) -> Result<Accepted, (StatusCode, String)> {
    let stored = load_records(db, chain.identity_id()).await?;
    let incoming = chain.records();
    let common = stored
        .iter()
        .zip(incoming)
        .take_while(|(a, b)| a.hash().ok() == b.hash().ok())
        .count();

    let mut outcome = Accepted::Unchanged;
    if common < stored.len() && common < incoming.len() {
        match fork_winner(&stored[common], &incoming[common]) {
            Ok(ForkOutcome::KeepSecond) => {
                sqlx::query(
                    "DELETE FROM identity_control WHERE identity_id = $1 AND sequence >= $2",
                )
                .bind(chain.identity_id())
                .bind(common as i64)
                .execute(db)
                .await
                .map_err(db_err)?;
                outcome = Accepted::Replaced;
            }
            Ok(ForkOutcome::Conflict) => return Ok(Accepted::Conflict),
            _ => return Ok(Accepted::Unchanged),
        }
    } else if incoming.len() > stored.len() {
        outcome = Accepted::Advanced;
    }

    let have = if outcome == Accepted::Replaced {
        common
    } else {
        stored.len()
    };
    for record in incoming.iter().skip(have) {
        let json =
            serde_json::to_string(record).map_err(|e| db_err(format!("serialize record: {e}")))?;
        let hash = record
            .hash()
            .map_err(|e| db_err(format!("record hash: {e}")))?;
        sqlx::query(
            "INSERT INTO identity_control
                (identity_id, sequence, kind, record_json, record_hash, received_at)
             VALUES ($1, $2, $3, $4, $5, $6)
             ON CONFLICT (identity_id, sequence) DO NOTHING",
        )
        .bind(chain.identity_id())
        .bind(record.sequence as i64)
        .bind(record.kind.as_str())
        .bind(&json)
        .bind(&hash)
        .bind(unix_timestamp())
        .execute(db)
        .await
        .map_err(db_err)?;
    }
    Ok(outcome)
}
