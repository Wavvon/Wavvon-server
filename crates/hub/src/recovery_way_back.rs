//! The way back (`docs/docs/identity-recovery-flow.md` §4): for 30 days after a
//! transfer, a new policy, a new home hub list or the end of the membership, a
//! home hub keeps what a recovery needed before that change. A recovery made
//! from there must prove every guardian of that policy. It wins over what came
//! after it by the fork rule.

use serde::{Deserialize, Serialize};
use sqlx::{FromRow, PgPool, Row};
use wavvon_identity::{
    ControlChain, ControlKind, FactorKind, HomeHubList, RecoveryPolicy, RecoveryRequest,
};

use crate::identity_chain;
use crate::identity_recovery::{self as recovery, ApiErr};
use crate::state::AppState;

pub const WAY_BACK_SECS: i64 = 30 * 86_400;

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (
        axum::http::StatusCode::INTERNAL_SERVER_ERROR,
        format!("DB error: {e}"),
    )
}

/// A row of the private friend table, kept with the policy that commits to it.
#[derive(Debug, Clone, Serialize, Deserialize, FromRow)]
pub struct FriendRecord {
    pub commitment: String,
    pub friend_id: String,
    pub salt: String,
    pub friend_hubs_json: String,
    pub acceptance_json: String,
}

/// What a recovery off one record of the chain needs.
#[derive(Debug, Clone)]
pub struct WayBack {
    pub based_on_seq: u64,
    pub base_hash: String,
    pub policy: RecoveryPolicy,
    pub list: HomeHubList,
    pub friends: Vec<FriendRecord>,
}

/// The policy a request is judged by.
pub struct Basis {
    pub policy: RecoveryPolicy,
    /// The request starts before the last change: every guardian is needed.
    pub earlier: bool,
}

impl Basis {
    pub fn needed(&self) -> usize {
        if self.earlier {
            self.policy.factors.len()
        } else {
            self.policy.threshold as usize
        }
    }
}

/// What this hub would need for a recovery right now, or `None` when the head
/// carries no policy this hub holds. Read it before a change, and
/// [`remember`] it once the change is made.
pub async fn current(db: &PgPool, identity_id: &str) -> Result<Option<WayBack>, ApiErr> {
    let Some(chain) = identity_chain::load_chain(db, identity_id).await? else {
        return Ok(None);
    };
    let Some(policy) = recovery::load_policy(db, identity_id).await? else {
        return Ok(None);
    };
    let Some(list) = recovery::load_designation(db, identity_id).await? else {
        return Ok(None);
    };
    let policy_hash = policy.record_hash().map_err(db_err)?;
    if !chain.anchors_policy(&policy_hash) || chain.verify_home_hub_list(&list).is_err() {
        return Ok(None);
    }
    let friends = sqlx::query_as(
        "SELECT commitment, friend_id, salt, friend_hubs_json, acceptance_json
           FROM recovery_friend_guardians WHERE identity_id = $1 ORDER BY commitment",
    )
    .bind(identity_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    Ok(Some(WayBack {
        based_on_seq: chain.sequence(),
        base_hash: chain.head_hash().map_err(db_err)?,
        policy,
        list,
        friends,
    }))
}

/// Keeps `from` for 30 days. The first copy taken under one record and policy
/// stays, since a later one may already hold what replaced it; only its end
/// moves.
pub async fn remember(
    db: &PgPool,
    identity_id: &str,
    from: &WayBack,
    now: i64,
) -> Result<(), ApiErr> {
    let phrase_keys: Vec<&str> = from
        .policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Phrase)
        .filter_map(|f| f.public_data.first().map(String::as_str))
        .collect();
    sqlx::query(
        "INSERT INTO recovery_way_backs
            (identity_id, base_hash, policy_hash, based_on_seq, policy_json, list_json,
             friends_json, phrase_keys, until)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
         ON CONFLICT (identity_id, base_hash, policy_hash)
            DO UPDATE SET until = GREATEST(recovery_way_backs.until, excluded.until)",
    )
    .bind(identity_id)
    .bind(&from.base_hash)
    .bind(from.policy.record_hash().map_err(db_err)?)
    .bind(from.based_on_seq as i64)
    .bind(serde_json::to_string(&from.policy).map_err(db_err)?)
    .bind(serde_json::to_string(&from.list).map_err(db_err)?)
    .bind(serde_json::to_string(&from.friends).map_err(db_err)?)
    .bind(phrase_keys)
    .bind(now + WAY_BACK_SECS)
    .execute(db)
    .await
    .map_err(db_err)?;
    Ok(())
}

/// [`remember`]s what each identity has now, and answers those with a way back.
pub async fn keep_all(db: &PgPool, identity_ids: &[&str]) -> Result<Vec<String>, ApiErr> {
    let now = crate::auth::handlers::unix_timestamp();
    let mut out = Vec::new();
    for id in identity_ids {
        match current(db, id).await {
            Ok(Some(held)) => remember(db, id, &held, now).await?,
            Ok(None) => {}
            // A chain that no longer reads must not stop a ban or a leave.
            Err((_, e)) => tracing::warn!("no way back kept for {id}: {e}"),
        }
        if !kept(db, id).await?.is_empty() {
            out.push(id.to_string());
        }
    }
    Ok(out)
}

fn from_row(row: &sqlx::postgres::PgRow) -> Result<WayBack, ApiErr> {
    let parse = |e: serde_json::Error| db_err(format!("recovery_way_backs: {e}"));
    Ok(WayBack {
        based_on_seq: row.get::<i64, _>("based_on_seq") as u64,
        base_hash: row.get("base_hash"),
        policy: serde_json::from_str(&row.get::<String, _>("policy_json")).map_err(parse)?,
        list: serde_json::from_str(&row.get::<String, _>("list_json")).map_err(parse)?,
        friends: serde_json::from_str(&row.get::<String, _>("friends_json")).map_err(parse)?,
    })
}

/// Every way back kept for the identity, newest first, with its end.
async fn kept(db: &PgPool, identity_id: &str) -> Result<Vec<(WayBack, i64)>, ApiErr> {
    let rows = sqlx::query(
        "SELECT based_on_seq, base_hash, policy_json, list_json, friends_json, until
           FROM recovery_way_backs WHERE identity_id = $1
          ORDER BY based_on_seq DESC, until DESC",
    )
    .bind(identity_id)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|r| Ok((from_row(r)?, r.get("until"))))
        .collect()
}

/// Whether `chain` still goes through the record the way back starts from, and
/// nobody recovered from that very record already.
fn is_on(chain: &ControlChain, way: &WayBack) -> bool {
    let at = way.based_on_seq as usize;
    let records = chain.records();
    records
        .get(at)
        .is_some_and(|r| r.hash().is_ok_and(|h| h == way.base_hash))
        && records
            .get(at + 1)
            .is_none_or(|next| next.kind != ControlKind::Recovery)
}

#[derive(Serialize)]
pub struct EarlierView {
    pub based_on_seq: u64,
    pub policy: RecoveryPolicy,
    pub home_hubs: HomeHubList,
    /// Unix seconds: a request must be opened before this.
    pub until: i64,
}

/// The ways back a request can be opened from at `now`.
pub async fn usable(db: &PgPool, identity_id: &str, now: i64) -> Result<Vec<EarlierView>, ApiErr> {
    let Some(chain) = identity_chain::load_chain(db, identity_id).await? else {
        return Ok(Vec::new());
    };
    Ok(kept(db, identity_id)
        .await?
        .into_iter()
        .filter(|(way, until)| *until > now && is_on(&chain, way))
        .map(|(way, until)| EarlierView {
            based_on_seq: way.based_on_seq,
            policy: way.policy,
            home_hubs: way.list,
            until,
        })
        .collect())
}

/// What `req` is judged by: the policy the head carries when the request was
/// made against it and against the home hub list held, else a way back.
/// `opening` also asks that the way back has the request's list and that the
/// 30 days are not over; a request opened in time runs to its own end. One
/// already opened is judged through [`recovery::basis_of`].
pub async fn resolve(
    db: &PgPool,
    req: &RecoveryRequest,
    chain: &ControlChain,
    opening: Option<i64>,
) -> Result<Option<Basis>, ApiErr> {
    let id = &req.identity_id;
    if req.based_on_seq == chain.sequence() && chain.anchors_policy(&req.policy_hash) {
        if let Some(policy) = recovery::load_policy(db, id).await? {
            let same_list = recovery::load_designation(db, id)
                .await?
                .is_some_and(|l| l.record_hash().is_ok_and(|h| h == req.home_hubs_hash));
            if same_list && policy.record_hash().is_ok_and(|h| h == req.policy_hash) {
                return Ok(Some(Basis {
                    policy,
                    earlier: false,
                }));
            }
        }
    }
    for (way, until) in kept(db, id).await? {
        if way.based_on_seq == req.based_on_seq
            && way.policy.record_hash().is_ok_and(|h| h == req.policy_hash)
            && opening.is_none_or(|now| {
                until > now
                    && way
                        .list
                        .record_hash()
                        .is_ok_and(|h| h == req.home_hubs_hash)
            })
            && is_on(chain, &way)
        {
            return Ok(Some(Basis {
                policy: way.policy,
                earlier: true,
            }));
        }
    }
    Ok(None)
}

/// The policy a request names, whatever became of the request since: for
/// showing it and for telling the hubs it named.
pub async fn policy_of(
    db: &PgPool,
    req: &RecoveryRequest,
) -> Result<Option<RecoveryPolicy>, ApiErr> {
    if let Some(policy) = recovery::load_policy(db, &req.identity_id).await? {
        if policy.record_hash().is_ok_and(|h| h == req.policy_hash) {
            return Ok(Some(policy));
        }
    }
    Ok(kept(db, &req.identity_id)
        .await?
        .into_iter()
        .map(|(way, _)| way.policy)
        .find(|p| p.record_hash().is_ok_and(|h| h == req.policy_hash)))
}

/// The friend behind a commitment: from the table, else from a way back.
pub async fn friend(
    db: &PgPool,
    identity_id: &str,
    commitment: &str,
) -> Result<Option<FriendRecord>, ApiErr> {
    let row: Option<FriendRecord> = sqlx::query_as(
        "SELECT commitment, friend_id, salt, friend_hubs_json, acceptance_json
           FROM recovery_friend_guardians WHERE identity_id = $1 AND commitment = $2",
    )
    .bind(identity_id)
    .bind(commitment)
    .fetch_optional(db)
    .await
    .map_err(db_err)?;
    if row.is_some() {
        return Ok(row);
    }
    Ok(kept(db, identity_id)
        .await?
        .into_iter()
        .flat_map(|(way, _)| way.friends)
        .find(|f| f.commitment == commitment))
}

/// The identity stops being recoverable here under its current settings: the
/// policy goes, and what a way back needs stays until it ends. With none, all
/// of it goes at once.
pub async fn let_go(db: &PgPool, identity_id: &str) -> Result<(), ApiErr> {
    if kept(db, identity_id).await?.is_empty() {
        return recovery::forget_recovery(db, identity_id).await;
    }
    for table in [
        "recovery_policies",
        "recovery_phrase_keys",
        "recovery_friend_guardians",
        "recovery_passkey_registrations",
    ] {
        sqlx::query(&format!("DELETE FROM {table} WHERE identity_id = $1"))
            .bind(identity_id)
            .execute(db)
            .await
            .map_err(db_err)?;
    }
    recovery::void_stale(db, identity_id, None).await
}

/// After a recovery the policy, its friends and the home hub list are the ones
/// it carries, whatever was saved here in between. Not where the membership
/// ended.
pub async fn restore(state: &AppState, chain: &ControlChain) -> Result<(), ApiErr> {
    let db = &state.db;
    let id = chain.identity_id();
    let Some(evidence) = &chain.head().evidence else {
        return Ok(());
    };
    let way = kept(db, id)
        .await?
        .into_iter()
        .map(|(way, _)| way)
        .find(|w| {
            w.policy
                .record_hash()
                .is_ok_and(|h| h == evidence.request.policy_hash)
                && w.list
                    .record_hash()
                    .is_ok_and(|h| h == evidence.request.home_hubs_hash)
        });
    let held = recovery::load_policy(db, id).await?;
    let same = held.as_ref().is_some_and(|p| {
        p.record_hash()
            .is_ok_and(|h| h == evidence.request.policy_hash)
    });
    let member: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM users WHERE is_member
                          AND (public_key = $1 OR identity_id = $1))",
    )
    .bind(id)
    .fetch_one(db)
    .await
    .map_err(db_err)?;
    if !member {
        // Its membership ended: the chain is up to date, but this is not a
        // home hub again.
        sqlx::query("DELETE FROM home_hub_designations WHERE identity_id = $1")
            .bind(id)
            .execute(db)
            .await
            .map_err(db_err)?;
        return let_go(db, id).await;
    }
    let mut friends = Vec::new();
    for commitment in evidence
        .policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Friend)
        .flat_map(|f| &f.public_data)
    {
        friends.extend(friend(db, id, commitment).await?);
    }
    if !same && (held.is_some() || way.is_some()) {
        crate::routes::recovery_policy::store_policy(state, id, &evidence.policy).await?;
        sqlx::query("DELETE FROM recovery_friend_guardians WHERE identity_id = $1")
            .bind(id)
            .execute(db)
            .await
            .map_err(db_err)?;
    }
    for f in &friends {
        sqlx::query(
            "INSERT INTO recovery_friend_guardians
                (identity_id, commitment, friend_id, salt, friend_hubs_json, acceptance_json)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(id)
        .bind(&f.commitment)
        .bind(&f.friend_id)
        .bind(&f.salt)
        .bind(&f.friend_hubs_json)
        .bind(&f.acceptance_json)
        .execute(db)
        .await
        .map_err(db_err)?;
    }
    let live = recovery::load_designation(db, id)
        .await?
        .is_some_and(|l| chain.verify_home_hub_list(&l).is_ok());
    if !live {
        match way {
            Some(way) => recovery::store_designation(db, &way.list).await?,
            None => {
                sqlx::query("DELETE FROM home_hub_designations WHERE identity_id = $1")
                    .bind(id)
                    .execute(db)
                    .await
                    .map_err(db_err)?;
            }
        }
    }
    Ok(())
}

/// Drops the ways back that ended with no request running on them, and what
/// was kept only for them.
pub async fn purge(state: &AppState, now: i64) -> Result<(), ApiErr> {
    let db = &state.db;
    let ended: Vec<String> = sqlx::query_scalar(
        "DELETE FROM recovery_way_backs w
          WHERE w.until <= $1
            AND NOT EXISTS (SELECT 1 FROM recovery_requests r
                             WHERE r.identity_id = w.identity_id AND r.state = 'open'
                               AND r.policy_hash = w.policy_hash
                               AND r.based_on_seq = w.based_on_seq)
          RETURNING w.identity_id",
    )
    .bind(now)
    .fetch_all(db)
    .await
    .map_err(db_err)?;
    let own = state.public_url().await;
    for id in std::collections::BTreeSet::from_iter(ended) {
        let still_home = recovery::load_designation(db, &id).await?.is_some_and(|l| {
            l.hubs
                .iter()
                .any(|h| h.trim_end_matches('/') == own.trim_end_matches('/'))
        });
        if still_home
            || recovery::load_policy(db, &id).await?.is_some()
            || !kept(db, &id).await?.is_empty()
        {
            continue;
        }
        recovery::forget_recovery(db, &id).await?;
        sqlx::query(
            "DELETE FROM identity_control WHERE identity_id = $1
                AND NOT EXISTS (SELECT 1 FROM users WHERE is_member
                                  AND (public_key = $1 OR identity_id = $1))",
        )
        .bind(&id)
        .execute(db)
        .await
        .map_err(db_err)?;
    }
    Ok(())
}
