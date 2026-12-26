//! Guardian settings that are not a factor's own ceremony
//! (`docs/docs/identity-recovery-guardians.md` §2): the friend table, the
//! owner-only guardians view, the hub admin's queue, and a friend being asked
//! to approve.

use std::sync::Arc;

use axum::extract::{Path, State};
use axum::http::{HeaderMap, StatusCode};
use axum::Json;
use serde::{Deserialize, Serialize};
use sqlx::Row;
use wavvon_identity::{
    friend_commitment, verify_control_chain, ControlChain, FactorAttestation, FactorKind,
    FactorProof, GuardianAcceptance, PasskeyCredential, RecoveryPolicy,
};

use crate::auth::handlers::unix_timestamp;
use crate::auth::middleware::{AuthUser, PeerHub};
use crate::identity_chain;
use crate::identity_recovery::{self as recovery, ApiErr, StoredRequest};
use crate::permissions::{self, IDENTITY_RECOVERY_APPROVE};
use crate::recovery_way_back as way_back;
use crate::routes::recovery_requests::prove;
use crate::routes::recovery_totp::{self, TotpStatus};
use crate::state::AppState;

fn db_err(e: impl std::fmt::Display) -> ApiErr {
    (StatusCode::INTERNAL_SERVER_ERROR, format!("DB error: {e}"))
}

fn bad(msg: impl Into<String>) -> ApiErr {
    (StatusCode::BAD_REQUEST, msg.into())
}

const MAX_FRIENDS: usize = 50;
const MAX_FRIEND_HUBS: usize = 8;

/// The session must be the master device of `identity_id`: the device whose
/// subkey the head of the chain names as its own. Guardian settings are the
/// user's to choose, and a stolen slave must not change them.
pub(crate) async fn require_master(
    state: &AppState,
    headers: &HeaderMap,
    user: &AuthUser,
    identity_id: &str,
) -> Result<ControlChain, ApiErr> {
    if user.public_key != identity_id {
        return Err((
            StatusCode::FORBIDDEN,
            "Only the identity's own session may do this".to_string(),
        ));
    }
    let chain = identity_chain::require_chain(&state.db, identity_id).await?;
    let token = headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or_default();
    let device: Option<String> =
        sqlx::query_scalar("SELECT device_pubkey FROM sessions WHERE token = $1")
            .bind(token)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?
            .flatten();
    if device.as_deref() != Some(chain.head().controller_subkey.as_str()) {
        return Err((
            StatusCode::FORBIDDEN,
            "Only the master device may change guardians".to_string(),
        ));
    }
    Ok(chain)
}

/// Any device of the identity.
fn require_own(user: &AuthUser, identity_id: &str) -> Result<(), ApiErr> {
    if user.public_key != identity_id {
        return Err((
            StatusCode::FORBIDDEN,
            "Only the identity's own session may read this".to_string(),
        ));
    }
    Ok(())
}

// --- Friend table ---

#[derive(Serialize, Deserialize)]
pub struct FriendEntry {
    pub friend_id: String,
    /// Chosen by the master; the policy carries `SHA-256(salt || friend_id)`.
    pub salt: String,
    /// Where to find the friend's home hubs when this hub does not know them.
    #[serde(default)]
    pub friend_hubs: Vec<String>,
    /// The friend's consent to the role, signed by one of their devices.
    pub acceptance: GuardianAcceptance,
}

#[derive(Deserialize)]
pub struct FriendsBody {
    pub friends: Vec<FriendEntry>,
}

#[derive(Serialize)]
pub struct FriendRow {
    pub friend_id: String,
    pub salt: String,
    pub commitment: String,
    pub friend_hubs: Vec<String>,
    pub accepted_at: u64,
    /// What `put_friends` asks for: a device that recovered the identity has
    /// no other copy, and the table is written whole.
    pub acceptance: GuardianAcceptance,
}

/// `PUT /identity/{id}/recovery/friends`: the master replaces the private
/// friend table. Every entry carries the friend's acceptance, which this hub
/// verifies, so a friend who did not accept cannot be named. Write it to every
/// home hub, then sign the policy that carries the commitments.
pub async fn put_friends(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    headers: HeaderMap,
    Path(identity_id): Path<String>,
    Json(body): Json<FriendsBody>,
) -> Result<StatusCode, ApiErr> {
    require_master(&state, &headers, &user, &identity_id).await?;
    if body.friends.len() > MAX_FRIENDS {
        return Err(bad("too many friends"));
    }
    let mut rows = Vec::new();
    for f in &body.friends {
        if f.friend_hubs.len() > MAX_FRIEND_HUBS || f.friend_hubs.iter().any(|u| u.len() > 200) {
            return Err(bad("friend_hubs is too long"));
        }
        if f.salt.len() < 32 || f.salt.len() > 128 {
            return Err(bad("the salt is 16 to 64 bytes of hex"));
        }
        let commitment =
            friend_commitment(&f.salt, &f.friend_id).map_err(|e| bad(e.to_string()))?;
        let a = &f.acceptance;
        if a.identity_id != identity_id || a.friend_id != f.friend_id {
            return Err(bad("the acceptance is for another identity or friend"));
        }
        a.verify()
            .map_err(|e| bad(format!("Bad acceptance by {}: {e}", f.friend_id)))?;
        rows.push((commitment, f));
    }

    if let Some(held) = way_back::current(&state.db, &identity_id).await? {
        way_back::remember(&state.db, &identity_id, &held, unix_timestamp()).await?;
    }
    let mut tx = state.db.begin().await.map_err(db_err)?;
    sqlx::query("DELETE FROM recovery_friend_guardians WHERE identity_id = $1")
        .bind(&identity_id)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    for (commitment, f) in rows {
        sqlx::query(
            "INSERT INTO recovery_friend_guardians
                (identity_id, commitment, friend_id, salt, friend_hubs_json, acceptance_json)
             VALUES ($1, $2, $3, $4, $5, $6) ON CONFLICT DO NOTHING",
        )
        .bind(&identity_id)
        .bind(commitment)
        .bind(&f.friend_id)
        .bind(&f.salt)
        .bind(serde_json::to_string(&f.friend_hubs).map_err(|e| db_err(e.to_string()))?)
        .bind(serde_json::to_string(&f.acceptance).map_err(|e| db_err(e.to_string()))?)
        .execute(&mut *tx)
        .await
        .map_err(db_err)?;
    }
    tx.commit().await.map_err(db_err)?;
    Ok(StatusCode::OK)
}

async fn friend_rows(state: &AppState, identity_id: &str) -> Result<Vec<FriendRow>, ApiErr> {
    let rows = sqlx::query(
        "SELECT commitment, friend_id, salt, friend_hubs_json, acceptance_json
           FROM recovery_friend_guardians WHERE identity_id = $1 ORDER BY commitment",
    )
    .bind(identity_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    rows.iter()
        .map(|r| {
            let acceptance: GuardianAcceptance =
                serde_json::from_str(&r.get::<String, _>("acceptance_json"))
                    .map_err(|e| db_err(format!("acceptance_json: {e}")))?;
            Ok(FriendRow {
                friend_id: r.get("friend_id"),
                salt: r.get("salt"),
                commitment: r.get("commitment"),
                friend_hubs: serde_json::from_str(&r.get::<String, _>("friend_hubs_json"))
                    .unwrap_or_default(),
                accepted_at: acceptance.accepted_at,
                acceptance,
            })
        })
        .collect()
}

/// `GET /identity/{id}/recovery/friends`: the private table, for the
/// identity's own sessions only.
pub async fn get_friends(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(identity_id): Path<String>,
) -> Result<Json<Vec<FriendRow>>, ApiErr> {
    require_own(&user, &identity_id)?;
    Ok(Json(friend_rows(&state, &identity_id).await?))
}

// --- The guardians view ---

#[derive(Serialize)]
pub struct PasskeyHere {
    pub credential: PasskeyCredential,
    pub datum: String,
}

#[derive(Serialize)]
pub struct Guardians {
    pub policy: Option<RecoveryPolicy>,
    /// Every authenticator factor held here, with who else holds the secret.
    pub totp: Vec<TotpStatus>,
    /// The passkey credentials registered at this hub.
    pub passkeys: Vec<PasskeyHere>,
    pub friends: Vec<FriendRow>,
    /// This hub offers the admin guardian (capability `recovery.admin.guardian`).
    pub offers_admin_guardian: bool,
    /// How this hub's admins decide, in their words; `None` when they wrote
    /// nothing. Capability `recovery.admin.guardiantext`.
    pub admin_guardian_text: Option<String>,
    pub hub_pubkey: String,
}

/// `GET /identity/{id}/recovery/guardians`: what this hub holds for the
/// identity's guardians, for its own sessions. The TOTP entries carry the
/// `shared_with_every_home_hub` flag and the hubs holding the secret, which the
/// client turns into its warning.
pub async fn get_guardians(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(identity_id): Path<String>,
) -> Result<Json<Guardians>, ApiErr> {
    require_own(&user, &identity_id)?;
    let ids: Vec<String> = sqlx::query_scalar(
        "SELECT factor_id FROM recovery_totp WHERE identity_id = $1 ORDER BY created_at",
    )
    .bind(&identity_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut totp = Vec::new();
    for id in ids {
        if let Some(s) = recovery_totp::status(&state, &identity_id, &id).await? {
            totp.push(s);
        }
    }
    Ok(Json(Guardians {
        policy: recovery::load_policy(&state.db, &identity_id).await?,
        totp,
        passkeys: passkeys_here(&state, &identity_id).await?,
        friends: friend_rows(&state, &identity_id).await?,
        offers_admin_guardian: true,
        admin_guardian_text: crate::routes::hub::read_recovery_admin_text(&state.db).await,
        hub_pubkey: state.hub_identity.public_key_hex(),
    }))
}

pub(crate) async fn passkeys_here(
    state: &AppState,
    identity_id: &str,
) -> Result<Vec<PasskeyHere>, ApiErr> {
    let own = state.hub_identity.public_key_hex();
    let rows = sqlx::query(
        "SELECT credential_id_hex, rp_id, alg, public_key_hex FROM recovery_passkeys
          WHERE identity_id = $1 ORDER BY created_at",
    )
    .bind(identity_id)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    Ok(rows
        .iter()
        .map(|r| {
            let credential = PasskeyCredential {
                hub_pubkey: own.clone(),
                rp_id: r.get("rp_id"),
                credential_id_hex: r.get("credential_id_hex"),
                alg: r.get("alg"),
                public_key_hex: r.get("public_key_hex"),
            };
            PasskeyHere {
                datum: credential.to_datum(),
                credential,
            }
        })
        .collect())
}

/// What this hub requires of a policy beyond its shape: every factor it must
/// check itself is set up here. A friend must have accepted (the friend table
/// holds the commitment), a passkey must be registered at this hub, a TOTP
/// secret must be held here.
pub async fn check_factors_enrolled(
    state: &AppState,
    identity_id: &str,
    policy: &RecoveryPolicy,
) -> Result<(), ApiErr> {
    let own = state.hub_identity.public_key_hex();
    let refuse = |m: String| (StatusCode::UNPROCESSABLE_ENTITY, m);
    for f in &policy.factors {
        match f.kind {
            FactorKind::Friend => {
                let held: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM recovery_friend_guardians
                                     WHERE identity_id = $1 AND commitment = $2)",
                )
                .bind(identity_id)
                .bind(&f.public_data[0])
                .fetch_one(&state.db)
                .await
                .map_err(db_err)?;
                if !held {
                    return Err(refuse(
                        "A friend guardian must have accepted: write the friend table first"
                            .to_string(),
                    ));
                }
            }
            FactorKind::Passkey => {
                for datum in &f.public_data {
                    let cred =
                        PasskeyCredential::from_datum(datum).map_err(|e| bad(e.to_string()))?;
                    if cred.hub_pubkey != own {
                        continue;
                    }
                    let held: bool = sqlx::query_scalar(
                        "SELECT EXISTS (SELECT 1 FROM recovery_passkeys
                                         WHERE identity_id = $1 AND credential_id_hex = $2
                                           AND public_key_hex = $3 AND alg = $4 AND rp_id = $5)",
                    )
                    .bind(identity_id)
                    .bind(&cred.credential_id_hex)
                    .bind(&cred.public_key_hex)
                    .bind(cred.alg)
                    .bind(&cred.rp_id)
                    .fetch_one(&state.db)
                    .await
                    .map_err(db_err)?;
                    if !held {
                        return Err(refuse(
                            "The passkey credential for this hub is not registered here"
                                .to_string(),
                        ));
                    }
                }
            }
            FactorKind::Totp => {
                let held: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM recovery_totp
                                     WHERE identity_id = $1 AND factor_id = $2 AND state = 'active')",
                )
                .bind(identity_id)
                .bind(&f.factor_id)
                .fetch_one(&state.db)
                .await
                .map_err(db_err)?;
                if !held {
                    return Err(refuse(
                        "This hub does not hold the authenticator secret of that factor"
                            .to_string(),
                    ));
                }
            }
            FactorKind::Phrase | FactorKind::Admin => {}
        }
    }
    Ok(())
}

// --- Hub admin as a guardian ---

#[derive(Serialize)]
pub struct AdminItem {
    pub identity_id: String,
    pub request_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub device_label: String,
    pub opened_at: u64,
    pub wait_ends_at: Option<u64>,
    pub proven_factor_ids: Vec<String>,
    /// `approve`, `decline` or null.
    pub decision: Option<String>,
}

const ADMIN_QUEUE_LIMIT: i64 = 100;

/// `GET /admin/identity-recovery`: the open requests for which this hub's admin
/// is a guardian. Needs `identity.recovery.approve`.
pub async fn admin_queue(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
) -> Result<Json<Vec<AdminItem>>, ApiErr> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(IDENTITY_RECOVERY_APPROVE)?;
    let own = state.hub_identity.public_key_hex();
    let hashes: Vec<String> = sqlx::query_scalar(
        "SELECT request_hash FROM recovery_requests WHERE state = 'open'
          ORDER BY opened_at DESC LIMIT $1",
    )
    .bind(ADMIN_QUEUE_LIMIT)
    .fetch_all(&state.db)
    .await
    .map_err(db_err)?;
    let mut items = Vec::new();
    for hash in hashes {
        let Some(stored) = recovery::load_request_by_hash(&state.db, &hash).await? else {
            continue;
        };
        let Some(policy) = way_back::policy_of(&state.db, &stored.request).await? else {
            continue;
        };
        let proven: Vec<String> = recovery::load_proofs(&state.db, &hash)
            .await?
            .iter()
            .map(|p| p.factor_id().to_string())
            .collect();
        for f in policy
            .factors
            .iter()
            .filter(|f| f.kind == FactorKind::Admin && f.admin_hub.as_deref() == Some(own.as_str()))
        {
            let decision: Option<String> = sqlx::query_scalar(
                "SELECT decision FROM recovery_admin_decisions
                  WHERE request_hash = $1 AND factor_id = $2",
            )
            .bind(&hash)
            .bind(&f.factor_id)
            .fetch_optional(&state.db)
            .await
            .map_err(db_err)?;
            items.push(AdminItem {
                identity_id: stored.request.identity_id.clone(),
                request_id: stored.request.request_id.clone(),
                request_hash: hash.clone(),
                factor_id: f.factor_id.clone(),
                device_label: stored.request.device_label.clone(),
                opened_at: stored.request.opened_at,
                wait_ends_at: stored.wait_ends_at().map(|t| t as u64),
                proven_factor_ids: proven.clone(),
                decision,
            });
        }
    }
    Ok(Json(items))
}

#[derive(Deserialize)]
pub struct DecisionBody {
    pub factor_id: String,
    /// `approve` or `decline`.
    pub decision: String,
}

#[derive(Serialize)]
pub struct DecisionAnswer {
    pub decision: String,
    pub request: Option<recovery::RequestView>,
}

/// `POST /admin/identity-recovery/{request_hash}/decision`: this hub's admin
/// decides. An approval is a `FactorAttestation` signed with the hub key, kept
/// here and forwarded to every other home hub, the running hub included. A
/// decline is only recorded: it proves nothing.
pub async fn admin_decide(
    State(state): State<Arc<AppState>>,
    user: AuthUser,
    Path(request_hash): Path<String>,
    Json(body): Json<DecisionBody>,
) -> Result<Json<DecisionAnswer>, ApiErr> {
    permissions::user_permissions(&state.db, &user.public_key)
        .await?
        .require(IDENTITY_RECOVERY_APPROVE)?;
    if !matches!(body.decision.as_str(), "approve" | "decline") {
        return Err(bad("decision is approve or decline"));
    }
    let stored: StoredRequest = recovery::load_request_by_hash(&state.db, &request_hash)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No such request".to_string()))?;
    if !stored.is_open() {
        return Err((
            StatusCode::CONFLICT,
            format!("The request is {}", stored.state),
        ));
    }
    let identity_id = stored.request.identity_id.clone();
    let policy = way_back::policy_of(&state.db, &stored.request)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No recovery policy".to_string()))?;
    let own = state.hub_identity.public_key_hex();
    let is_ours = policy.factor(&body.factor_id).is_some_and(|f| {
        f.kind == FactorKind::Admin && f.admin_hub.as_deref() == Some(own.as_str())
    });
    if !is_ours {
        return Err(bad("That factor is not an admin guardian of this hub"));
    }

    let now = unix_timestamp();
    sqlx::query(
        "INSERT INTO recovery_admin_decisions
            (request_hash, factor_id, decision, decided_by, decided_at)
         VALUES ($1, $2, $3, $4, $5)
         ON CONFLICT (request_hash, factor_id) DO UPDATE SET
            decision = excluded.decision, decided_by = excluded.decided_by,
            decided_at = excluded.decided_at",
    )
    .bind(&request_hash)
    .bind(&body.factor_id)
    .bind(&body.decision)
    .bind(&user.public_key)
    .bind(now)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    if body.decision == "decline" {
        return Ok(Json(DecisionAnswer {
            decision: body.decision,
            request: None,
        }));
    }

    let attested_at = now as u64;
    let signature = hex::encode(
        state
            .hub_identity
            .sign(&FactorAttestation::signing_bytes(
                &identity_id,
                &request_hash,
                &body.factor_id,
                FactorKind::Admin,
                &own,
                attested_at,
            ))
            .to_bytes(),
    );
    let proof = FactorProof::Admin {
        attestation: FactorAttestation {
            identity_id: identity_id.clone(),
            request_hash,
            factor_id: body.factor_id,
            kind: FactorKind::Admin,
            hub_pubkey: own,
            attested_at,
            signature,
        },
    };
    let view = prove(&state, &identity_id, &stored.request.request_id, proof).await?;
    Ok(Json(DecisionAnswer {
        decision: body.decision,
        request: Some(view.0),
    }))
}

// --- A friend is asked ---

#[derive(Clone, Serialize, Deserialize)]
pub struct ApprovalRequest {
    pub friend_id: String,
    pub identity_id: String,
    pub request_id: String,
    pub request_hash: String,
    pub factor_id: String,
    pub salt: String,
    pub running_hub_url: String,
    pub device_label: String,
    pub opened_at: u64,
}

/// `POST /federation/recovery-approval-request`: the running hub tells this hub
/// that one of its members was named as a guardian. The member's devices hear
/// of it with `recovery_approval_requested`; their app fetches the request from
/// the running hub before it shows anything, so this message is only a hint.
pub async fn post_approval_request(
    State(state): State<Arc<AppState>>,
    _peer: PeerHub,
    Json(req): Json<ApprovalRequest>,
) -> Result<Json<serde_json::Value>, ApiErr> {
    let delivered = take_approval_request(&state, &req)
        .await?
        .ok_or((StatusCode::NOT_FOUND, "No such member here".to_string()))?;
    Ok(Json(serde_json::json!({ "delivered": delivered })))
}

/// The home hubs of a friend: from the designation this hub holds, else read
/// from the hubs the master named and verified against the friend's own chain.
/// When none of those answers with one, the hubs the master named themselves:
/// one that is down now is asked again later.
async fn friend_hubs(state: &AppState, friend_id: &str, hints: &[String]) -> Vec<String> {
    if let Ok(Some(list)) = recovery::load_designation(&state.db, friend_id).await {
        return list.hubs;
    }
    for hint in hints {
        let Ok(records) = state.federation_client.get_control(hint, friend_id).await else {
            continue;
        };
        let Ok(chain) = verify_control_chain(friend_id, &records) else {
            continue;
        };
        let Ok(Some(list)) = state
            .federation_client
            .get_designation(hint, friend_id)
            .await
        else {
            continue;
        };
        if chain.verify_home_hub_list(&list).is_ok() {
            return list.hubs;
        }
    }
    hints.to_vec()
}

/// Tells the members who decide admin approvals here (`identity.recovery.approve`,
/// the owner included) that a request names this hub's admin as a guardian.
/// A socket event and a push; nothing when the policy names no admin here.
pub async fn notify_admins(state: &Arc<AppState>, stored: &StoredRequest) {
    let identity_id = &stored.request.identity_id;
    let Ok(Some(policy)) = way_back::policy_of(&state.db, &stored.request).await else {
        return;
    };
    let own = state.hub_identity.public_key_hex();
    let factors: Vec<&str> = policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Admin && f.admin_hub.as_deref() == Some(own.as_str()))
        .map(|f| f.factor_id.as_str())
        .collect();
    if factors.is_empty() {
        return;
    }
    let deciders: Vec<String> = match sqlx::query_scalar(
        "SELECT DISTINCT user_public_key FROM member_roles
          WHERE role_id = $1
             OR role_id IN (SELECT role_id FROM role_permissions WHERE permission = $2)",
    )
    .bind(permissions::BUILTIN_OWNER_ROLE_ID)
    .bind(IDENTITY_RECOVERY_APPROVE)
    .fetch_all(&state.db)
    .await
    {
        Ok(v) => v,
        Err(e) => {
            tracing::warn!("could not list the recovery deciders: {e}");
            return;
        }
    };
    for pk in &deciders {
        for factor_id in &factors {
            let _ = state
                .send_to_user(
                    pk,
                    crate::routes::chat_models::WsServerMessage::RecoveryAdminDecisionNeeded {
                        identity_id: identity_id.clone(),
                        request_id: stored.request.request_id.clone(),
                        request_hash: stored.request_hash.clone(),
                        factor_id: (*factor_id).to_string(),
                        device_label: stored.request.device_label.clone(),
                        opened_at: stored.request.opened_at,
                    },
                )
                .await;
        }
    }
    crate::push::notify_members(state.clone(), deciders, "identity_recovery_admin");
}

/// Asks every friend guardian of the policy to approve a request this hub
/// runs. One with no known hub is not asked, and the master sees which factors
/// were proven.
pub async fn notify_friends(state: &Arc<AppState>, stored: &StoredRequest) {
    let identity_id = &stored.request.identity_id;
    let Ok(Some(policy)) = way_back::policy_of(&state.db, &stored.request).await else {
        return;
    };
    let own_url = state.public_url().await;
    for f in policy
        .factors
        .iter()
        .filter(|f| f.kind == FactorKind::Friend)
    {
        let Ok(Some(row)) = way_back::friend(&state.db, identity_id, &f.public_data[0]).await
        else {
            continue;
        };
        let friend_id = row.friend_id;
        let hints: Vec<String> = serde_json::from_str(&row.friend_hubs_json).unwrap_or_default();
        let msg = ApprovalRequest {
            friend_id: friend_id.clone(),
            identity_id: identity_id.clone(),
            request_id: stored.request.request_id.clone(),
            request_hash: stored.request_hash.clone(),
            factor_id: f.factor_id.clone(),
            salt: row.salt,
            running_hub_url: own_url.clone(),
            device_label: stored.request.device_label.clone(),
            opened_at: stored.request.opened_at,
        };
        let (here, elsewhere): (Vec<String>, Vec<String>) = friend_hubs(state, &friend_id, &hints)
            .await
            .into_iter()
            .partition(|url| url.trim_end_matches('/') == own_url);
        if !here.is_empty() {
            if let Err((_, e)) = take_approval_request(state, &msg).await {
                tracing::warn!("could not ask a friend guardian here: {e}");
            }
        }
        crate::identity_recovery::enqueue_approval(state, elsewhere, &msg);
    }
}

/// Requests kept for one friend; a new one past this drops the oldest.
const APPROVAL_REQUESTS_KEPT: i64 = 20;

/// Keeps a request for a member of this hub and tells the devices connected
/// now: how many heard it, or None when nobody here has that id.
async fn take_approval_request(
    state: &Arc<AppState>,
    msg: &ApprovalRequest,
) -> Result<Option<usize>, ApiErr> {
    let local: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM users WHERE public_key = $1)")
            .bind(&msg.friend_id)
            .fetch_one(&state.db)
            .await
            .map_err(db_err)?;
    if !local {
        return Ok(None);
    }
    let new = sqlx::query(
        "INSERT INTO recovery_approval_requests
            (friend_id, request_hash, identity_id, body_json, received_at)
         VALUES ($1, $2, $3, $4, $5) ON CONFLICT DO NOTHING",
    )
    .bind(&msg.friend_id)
    .bind(&msg.request_hash)
    .bind(&msg.identity_id)
    .bind(serde_json::to_string(msg).map_err(db_err)?)
    .bind(crate::auth::handlers::unix_timestamp())
    .execute(&state.db)
    .await
    .map_err(db_err)?
    .rows_affected()
        == 1;
    sqlx::query(
        "DELETE FROM recovery_approval_requests
          WHERE friend_id = $1 AND request_hash NOT IN
            (SELECT request_hash FROM recovery_approval_requests WHERE friend_id = $1
              ORDER BY received_at DESC, request_hash LIMIT $2)",
    )
    .bind(&msg.friend_id)
    .bind(APPROVAL_REQUESTS_KEPT)
    .execute(&state.db)
    .await
    .map_err(db_err)?;
    let delivered = state
        .send_to_user(&msg.friend_id, approval_event(msg.clone()))
        .await;
    if new {
        crate::push::notify_identity(state.clone(), msg.friend_id.clone(), "recovery_approval");
    }
    Ok(Some(delivered))
}

fn approval_event(msg: ApprovalRequest) -> crate::routes::chat_models::WsServerMessage {
    crate::routes::chat_models::WsServerMessage::RecoveryApprovalRequested {
        friend_id: msg.friend_id,
        identity_id: msg.identity_id,
        request_id: msg.request_id,
        request_hash: msg.request_hash,
        factor_id: msg.factor_id,
        salt: msg.salt,
        running_hub_url: msg.running_hub_url,
        device_label: msg.device_label,
        opened_at: msg.opened_at,
    }
}

/// What a member connecting now may have missed. The app drops the ones it
/// answered and the ones the running hub says are over.
pub async fn missed_approval_requests(
    db: &sqlx::PgPool,
    friend_id: &str,
) -> Vec<crate::routes::chat_models::WsServerMessage> {
    let rows: Vec<String> = sqlx::query_scalar(
        "SELECT body_json FROM recovery_approval_requests WHERE friend_id = $1 ORDER BY received_at",
    )
    .bind(friend_id)
    .fetch_all(db)
    .await
    .unwrap_or_default();
    rows.iter()
        .filter_map(|r| serde_json::from_str(r).ok())
        .map(approval_event)
        .collect()
}
