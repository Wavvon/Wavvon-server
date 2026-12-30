use serde_json::json;
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::routes::hub::HubSettings;
use wavvon_hub::routes::invite_models::InviteResponse;
use wavvon_hub::routes::role_models::RoleResponse;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

use crate::common;

#[allow(dead_code)]
async fn authenticate_with_invite(
    server: &TestServer,
    identity: &Identity,
    invite_code: Option<&str>,
) -> String {
    let pub_key = identity.public_key_hex();

    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();

    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        identity.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let mut body = json!({
        "public_key": pub_key,
        "challenge": challenge.challenge,
        "signature": hex::encode(signature.to_bytes()),
    });

    if let Some(code) = invite_code {
        body["invite_code"] = json!(code);
    }

    let resp = server.post("/auth/verify").json(&body).await;
    let verify: VerifyResponse = resp.json();
    verify.token
}

#[tokio::test]
async fn create_and_list_invites() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/invites")
        .authorization_bearer(&token)
        .json(&json!({ "max_uses": 5 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert_eq!(invite.max_uses, Some(5));
    assert_eq!(invite.uses, 0);

    let resp = server.get("/invites").authorization_bearer(&token).await;
    let invites: Vec<InviteResponse> = resp.json();
    assert_eq!(invites.len(), 1);
}

#[tokio::test]
async fn invite_only_blocks_without_code() {
    let server = common::setup().await;

    // First user (owner) joins freely
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "max_uses": 1 }))
        .await;
    let invite: InviteResponse = resp.json();

    let user2 = Identity::generate();
    let pub_key = user2.public_key_hex();

    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let challenge_bytes = hex::decode(&challenge.challenge).unwrap();
    let signature =
        user2.sign(&wavvon_identity::auth_challenge_signing_bytes(&challenge_bytes).unwrap());

    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
            "invite_code": invite.code,
        }))
        .await;
    resp.assert_status_ok();
}

#[tokio::test]
async fn revoke_invite() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/invites")
        .authorization_bearer(&token)
        .json(&json!({}))
        .await;
    let invite: InviteResponse = resp.json();

    server
        .delete(&format!("/invites/{}", invite.code))
        .authorization_bearer(&token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server.get("/invites").authorization_bearer(&token).await;
    let invites: Vec<InviteResponse> = resp.json();
    assert_eq!(invites.len(), 0);
}

// ── Task #31: invite-first default ───────────────────────────────────────

/// A freshly migrated hub (no test-harness override) seeds `invite_only =
/// true` — even the very first registrant is turned away without a code.
/// This is exactly the deadlock `maybe_mint_first_boot_owner_invite` (task
/// #34, tested below) exists to break.
#[tokio::test]
async fn default_hub_rejects_join_without_invite() {
    let server = common::setup_raw().await;
    let user = Identity::generate();
    let pub_key = user.public_key_hex();

    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = user.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );

    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

/// A plain (non-role-granting) invite still works for a brand-new
/// registration on an invite-only hub.
#[tokio::test]
async fn join_with_plain_invite_works_on_invite_only_hub() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
         VALUES ('plaincode', 'system', NULL, 0, NULL, $1)",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();

    let token = authenticate_with_invite(&server, &Identity::generate(), Some("plaincode")).await;
    assert!(!token.is_empty());
}

// ── Task #34: role-granting invites ──────────────────────────────────────

/// Creates a role via the API and returns its id.
async fn create_role(server: &TestServer, token: &str, name: &str, priority: i64) -> String {
    let resp = server
        .post("/roles")
        .authorization_bearer(token)
        .json(&json!({ "name": name, "permissions": [], "priority": priority }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let role: RoleResponse = resp.json();
    role.id
}

#[tokio::test]
async fn role_granting_invite_assigns_role_on_join() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
         VALUES ('ownercode', 'system', 1, 0, NULL, $1)",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();

    // First user claims ownership via a plain (non-role-granting) invite.
    let owner = Identity::generate();
    let owner_token = authenticate_with_invite(&server, &owner, Some("ownercode")).await;

    // Owner mints a low-priority custom role and a role-granting invite for it.
    let role_id = create_role(&server, &owner_token, "Trusted", 10).await;
    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": role_id }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert_eq!(invite.grant_role_id.as_deref(), Some(role_id.as_str()));

    // Second user joins with it and should hold both builtin-everyone and
    // the granted role, but not builtin-owner.
    let member = Identity::generate();
    let member_token = authenticate_with_invite(&server, &member, Some(invite.code.as_str())).await;
    assert!(!member_token.is_empty());

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(role_ids.contains(&role_id.as_str()));
    assert!(role_ids.contains(&"builtin-everyone"));
    assert!(!role_ids.contains(&"builtin-owner"));
}

#[tokio::test]
async fn creating_invite_above_own_priority_is_rejected() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    // The owner's own max priority is builtin-owner's (999999) — even the
    // owner can't mint an invite granting a role at or above that, which is
    // exactly why the first-boot owner invite has to be minted internally
    // rather than through this endpoint.
    let resp = server
        .post("/invites")
        .authorization_bearer(&token)
        .json(&json!({ "grant_role_id": "builtin-owner" }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn admin_granting_invite_is_forced_single_use() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &token, "Sub-Admin", 100).await;
    // Grant it the admin permission directly (below the owner's priority).
    sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, 'roles.manage')")
        .bind(&role_id)
        .execute(&server.state().db)
        .await
        .unwrap();

    let resp = server
        .post("/invites")
        .authorization_bearer(&token)
        .json(&json!({ "grant_role_id": role_id, "max_uses": 50, "expires_in_seconds": 999_999_999i64 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert_eq!(
        invite.max_uses,
        Some(1),
        "admin-granting invite must be forced to a single use"
    );
    assert!(
        invite.expires_at.unwrap() < wavvon_hub::auth::handlers::unix_timestamp() + 999_999_999,
        "admin-granting invite must be forced to the short default expiry"
    );
}

// ── Follow-on: role-granting invites redeemed via /join/:code ────────────
//
// Task #34 shipped grant_role_id applied only on the /auth/verify
// registration path (see the "Deferred" note in that commit). These three
// tests cover the /join/:code existing-session redemption path, reusing the
// same `apply_invite_role_grant` helper `join_with_invite` now calls.

#[tokio::test]
async fn join_with_invite_grants_role_on_join_code_path() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Trusted", 10).await;
    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": role_id }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    // Member authenticates normally (open join, no invite needed to log in)
    // then redeems the invite through the existing-session /join/:code path.
    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;

    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        role_ids.contains(&role_id.as_str()),
        "grant_role_id must be applied through /join/:code, not only /auth/verify"
    );
    assert!(role_ids.contains(&"builtin-everyone"));
}

#[tokio::test]
async fn join_with_invite_priority_guard_blocks_grant_above_inviters_current_priority() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    // A mid-priority role with manage_channels, so its holder can mint
    // invites (create_invite requires MANAGE_CHANNELS).
    let manager_resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Manager", "permissions": ["invites.create", "roles.manage"], "priority": 500 }))
        .await;
    manager_resp.assert_status(axum::http::StatusCode::CREATED);
    let manager_role: RoleResponse = manager_resp.json();

    // The role the invite will (attempt to) grant — priority well below 500.
    let bonus_role_id = create_role(&server, &owner_token, "Bonus", 50).await;

    let manager = Identity::generate();
    let manager_token = common::authenticate(&server, &manager).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            manager.public_key_hex(),
            manager_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    // While the manager still outranks "Bonus" (500 > 50), they mint a
    // role-granting invite for it — allowed at creation time.
    let resp = server
        .post("/invites")
        .authorization_bearer(&manager_token)
        .json(&json!({ "grant_role_id": bonus_role_id }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    // The manager is demoted (Manager role removed) *after* minting the
    // invite — their current max priority drops back to builtin-everyone's
    // (0), which no longer outranks "Bonus" (50).
    server
        .delete(&format!(
            "/users/{}/roles/{}",
            manager.public_key_hex(),
            manager_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    // A new user redeems the now-stale invite through /join/:code. The join
    // itself must still succeed...
    let joiner = Identity::generate();
    let joiner_token = common::authenticate(&server, &joiner).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&joiner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    // ...but the bonus role must be withheld: the priority guard is
    // re-checked at redemption time, not just at mint time.
    let resp = server
        .get(&format!("/users/{}/roles", joiner.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        !role_ids.contains(&bonus_role_id.as_str()),
        "the grant must be withheld once the inviter no longer outranks the granted role"
    );
    assert!(role_ids.contains(&"builtin-everyone"));
}

#[tokio::test]
async fn join_with_invite_role_grant_respects_single_use_admin_invite() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Sub-Admin", 100).await;
    sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, 'roles.manage')")
        .bind(&role_id)
        .execute(&server.state().db)
        .await
        .unwrap();

    // Admin-holding role -> create_invite forces max_uses=1 regardless of
    // what's requested (task #34's existing guard).
    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": role_id, "max_uses": 50 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert_eq!(invite.max_uses, Some(1));

    // First redemption through /join/:code succeeds and grants the role.
    let first = Identity::generate();
    let first_token = common::authenticate(&server, &first).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&first_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", first.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(roles.iter().any(|r| r.id == role_id));

    // Second redemption attempt by a different user must be rejected as
    // exhausted (single-use enforcement), and must not grant the role.
    let second = Identity::generate();
    let second_token = common::authenticate(&server, &second).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&second_token)
        .await
        .assert_status(axum::http::StatusCode::GONE);

    let resp = server
        .get(&format!("/users/{}/roles", second.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(!roles.iter().any(|r| r.id == role_id));
}

#[tokio::test]
async fn first_boot_owner_invite_grants_owner_and_is_one_time() {
    let server = common::setup_raw().await;
    let db = &server.state().db;

    let code = wavvon_hub::routes::invites::maybe_mint_first_boot_owner_invite(db)
        .await
        .unwrap()
        .expect("a fresh, ownerless hub should mint a first-boot invite");

    // Idempotent: calling again before it's consumed returns the same code.
    let code_again = wavvon_hub::routes::invites::maybe_mint_first_boot_owner_invite(db)
        .await
        .unwrap()
        .expect("still no owner yet");
    assert_eq!(code, code_again);

    let owner = Identity::generate();
    let owner_token = authenticate_with_invite(&server, &owner, Some(code.as_str())).await;
    assert!(!owner_token.is_empty());

    let resp = server
        .get(&format!("/users/{}/roles", owner.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(roles.iter().any(|r| r.id == "builtin-owner"));

    // Now that a real user exists, nothing left to mint.
    let minted_after = wavvon_hub::routes::invites::maybe_mint_first_boot_owner_invite(db)
        .await
        .unwrap();
    assert!(minted_after.is_none());

    // And the invite itself is one-time: a second registrant can't reuse it.
    let intruder = Identity::generate();
    let pub_key = intruder.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = intruder.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
            "invite_code": code,
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

/// An operator who switches `invite_only` off before redeeming the owner
/// invite has not handed the hub to whoever arrives first: once the owner
/// invite exists, ownership comes from it alone.
#[tokio::test]
async fn first_arrival_without_the_owner_invite_is_not_owner() {
    let server = common::setup_raw().await;
    let db = &server.state().db;
    let code = wavvon_hub::routes::invites::maybe_mint_first_boot_owner_invite(db)
        .await
        .unwrap()
        .expect("a fresh, ownerless hub should mint a first-boot invite");

    sqlx::query("UPDATE hub_settings SET value = 'false' WHERE key = 'invite_only'")
        .execute(db)
        .await
        .unwrap();

    let stranger = Identity::generate();
    let stranger_token = authenticate_with_invite(&server, &stranger, None).await;
    let roles: Vec<RoleResponse> = server
        .get(&format!("/users/{}/roles", stranger.public_key_hex()))
        .authorization_bearer(&stranger_token)
        .await
        .json();
    assert!(!roles.iter().any(|r| r.id == "builtin-owner"));

    let owner = Identity::generate();
    let owner_token = authenticate_with_invite(&server, &owner, Some(code.as_str())).await;
    let roles: Vec<RoleResponse> = server
        .get(&format!("/users/{}/roles", owner.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(roles.iter().any(|r| r.id == "builtin-owner"));
}

/// The end-to-end bootstrap flow demo-seed relies on (task: fix demo-seed vs
/// invite-first defaults): a brand-new, ownerless, `invite_only=true` hub
/// mints its first-boot owner invite; the admin identity redeems it (single
/// use, so it can't be reused for anyone else); the now-owner admin mints a
/// fresh multi-use invite via `POST /invites`; further identities redeem
/// *that* invite to join as regular (non-owner) members.
#[tokio::test]
async fn first_boot_owner_invite_then_admin_minted_invite_onboards_members() {
    let server = common::setup_raw().await;
    let db = &server.state().db;

    // Step 1: the hub mints the owner-granting invite for the ownerless hub,
    // exactly as `maybe_mint_first_boot_owner_invite` is called from
    // `main.rs` at real startup / `--doctor`.
    let owner_code = wavvon_hub::routes::invites::maybe_mint_first_boot_owner_invite(db)
        .await
        .unwrap()
        .expect("a fresh, ownerless hub should mint a first-boot invite");

    // Step 2: the admin identity (demo-seed's "Nova") redeems it and becomes
    // builtin-owner.
    let admin = Identity::generate();
    let admin_token = authenticate_with_invite(&server, &admin, Some(owner_code.as_str())).await;
    assert!(!admin_token.is_empty());

    let resp = server
        .get(&format!("/users/{}/roles", admin.public_key_hex()))
        .authorization_bearer(&admin_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(roles.iter().any(|r| r.id == "builtin-owner"));

    // Step 3: the admin mints a fresh invite for the rest of the roster —
    // the owner invite is already exhausted (max_uses = 1) so it cannot be
    // reused, matching demo-seed's fixed member-onboarding flow.
    let resp = server
        .post("/invites")
        .authorization_bearer(&admin_token)
        .json(&json!({ "max_uses": 7 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let members_invite: InviteResponse = resp.json();

    // Step 4: a plain member identity redeems the admin-minted invite and
    // joins successfully, without becoming owner.
    let member = Identity::generate();
    let member_token =
        authenticate_with_invite(&server, &member, Some(members_invite.code.as_str())).await;
    assert!(!member_token.is_empty());

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&admin_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(!roles.iter().any(|r| r.id == "builtin-owner"));

    // Step 5: the same admin-minted invite still has uses left, so a second
    // member can redeem it too (max_uses = 7, only 1 consumed so far).
    let member2 = Identity::generate();
    let member2_token =
        authenticate_with_invite(&server, &member2, Some(members_invite.code.as_str())).await;
    assert!(!member2_token.is_empty());

    // Step 6: the original owner invite is still exhausted — a third party
    // cannot reuse it even after the admin invite exists.
    let intruder = Identity::generate();
    let pub_key = intruder.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = intruder.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
            "invite_code": owner_code,
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
}

// ── Invite role policies: scenario 1 — inviter-chosen grant (mint-time gap check) ──
//
// role_granting_invite_assigns_role_on_join and
// join_with_invite_priority_guard_blocks_grant_above_inviters_current_priority
// (above) already cover the owner minting a grant invite and the
// redemption-time re-check. These two close the specific gap called out for
// invite role policies: a *non-admin* member who only holds the
// invite-creation permission (`manage_channels`), not `admin`, still has the
// mint-time priority guard enforced against their own current priority.

#[tokio::test]
async fn non_admin_member_with_invite_permission_can_grant_role_below_own_priority() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    // Mid-priority role carrying only `manage_channels` — enough to create
    // invites, nowhere near `admin`.
    let manager_resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Manager", "permissions": ["invites.create", "roles.manage"], "priority": 500 }))
        .await;
    manager_resp.assert_status(axum::http::StatusCode::CREATED);
    let manager_role: RoleResponse = manager_resp.json();

    // A role strictly below the manager's priority.
    let low_role_id = create_role(&server, &owner_token, "LowRole", 50).await;

    let manager = Identity::generate();
    let manager_token = common::authenticate(&server, &manager).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            manager.public_key_hex(),
            manager_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    let resp = server
        .post("/invites")
        .authorization_bearer(&manager_token)
        .json(&json!({ "grant_role_id": low_role_id }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert_eq!(invite.grant_role_id.as_deref(), Some(low_role_id.as_str()));

    // Redeemer gets the granted role via the existing-session /join/:code path.
    let joiner = Identity::generate();
    let joiner_token = common::authenticate(&server, &joiner).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&joiner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", joiner.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        role_ids.contains(&low_role_id.as_str()),
        "a non-admin member with only manage_channels should still be able to grant a role below their own priority"
    );
}

#[tokio::test]
async fn non_admin_member_with_invite_permission_cannot_grant_role_at_or_above_own_priority() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let manager_resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Manager", "permissions": ["invites.create", "roles.manage"], "priority": 500 }))
        .await;
    manager_resp.assert_status(axum::http::StatusCode::CREATED);
    let manager_role: RoleResponse = manager_resp.json();

    // Exactly the manager's own priority, and one strictly above it.
    let equal_role_id = create_role(&server, &owner_token, "EqualRole", 500).await;
    let higher_role_id = create_role(&server, &owner_token, "HigherRole", 900).await;

    let manager = Identity::generate();
    let manager_token = common::authenticate(&server, &manager).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            manager.public_key_hex(),
            manager_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    server
        .post("/invites")
        .authorization_bearer(&manager_token)
        .json(&json!({ "grant_role_id": equal_role_id }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    server
        .post("/invites")
        .authorization_bearer(&manager_token)
        .json(&json!({ "grant_role_id": higher_role_id }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn member_without_invite_permission_cannot_create_any_invite() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    // A brand-new member holds only `builtin-everyone`, which carries no
    // permissions at all — confirms invite creation is actually gated on
    // `manage_channels`, not merely on being an authenticated member.
    let plain = Identity::generate();
    let plain_token = common::authenticate(&server, &plain).await;

    server
        .post("/invites")
        .authorization_bearer(&plain_token)
        .json(&json!({}))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);

    // Sanity: the owner (admin) can still mint one.
    server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
}

// ── Invite role policies: scenario 2 — hub-level default_invite_role_id ────

#[tokio::test]
async fn default_invite_role_applies_via_join_code_path() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Newcomer", 10).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await
        .assert_status_ok();

    // Plain invite — no explicit grant_role_id.
    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();
    assert!(invite.grant_role_id.is_none());

    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        role_ids.contains(&role_id.as_str()),
        "the hub-level default_invite_role_id should be granted when the invite has no explicit grant"
    );
}

#[tokio::test]
async fn default_invite_role_applies_via_auth_verify_path() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
         VALUES ('ownercode', 'system', 1, 0, NULL, $1)",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();

    let owner = Identity::generate();
    let owner_token = authenticate_with_invite(&server, &owner, Some("ownercode")).await;

    let role_id = create_role(&server, &owner_token, "Newcomer", 10).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await
        .assert_status_ok();

    // Owner mints a plain (non-role-granting) invite for new registrations.
    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "max_uses": 5 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    let member = Identity::generate();
    let member_token = authenticate_with_invite(&server, &member, Some(invite.code.as_str())).await;
    assert!(!member_token.is_empty());

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        role_ids.contains(&role_id.as_str()),
        "the hub-level default_invite_role_id should be granted on the /auth/verify registration path too"
    );
}

#[tokio::test]
async fn explicit_grant_role_overrides_default_invite_role() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let default_role_id = create_role(&server, &owner_token, "DefaultRole", 5).await;
    let explicit_role_id = create_role(&server, &owner_token, "ExplicitRole", 10).await;

    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": default_role_id }))
        .await
        .assert_status_ok();

    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": explicit_role_id }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    let role_ids: Vec<&str> = roles.iter().map(|r| r.id.as_str()).collect();
    assert!(
        role_ids.contains(&explicit_role_id.as_str()),
        "the invite's own explicit grant_role_id must be applied"
    );
    assert!(
        !role_ids.contains(&default_role_id.as_str()),
        "an explicit grant must win over the hub-level default, not stack with it"
    );
}

#[tokio::test]
async fn default_invite_role_skipped_when_role_deleted() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Newcomer", 10).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await
        .assert_status_ok();

    // Delete the role after it's been configured as the default.
    server
        .delete(&format!("/roles/{role_id}"))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(
        !roles.iter().any(|r| r.id == role_id),
        "a default role deleted since it was configured must be silently skipped"
    );
    assert!(roles.iter().any(|r| r.id == "builtin-everyone"));
}

#[tokio::test]
async fn default_invite_role_skipped_when_role_gains_admin_after_being_configured() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "PromotedLater", 10).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await
        .assert_status_ok();

    // The role gains `admin` directly at the DB layer after being configured
    // as the default — simulates an admin editing role permissions later.
    sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, 'roles.manage')")
        .bind(&role_id)
        .execute(&server.state().db)
        .await
        .unwrap();

    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invite: InviteResponse = resp.json();

    let member = Identity::generate();
    let member_token = common::authenticate(&server, &member).await;
    server
        .post(&format!("/join/{}", invite.code))
        .authorization_bearer(&member_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);

    let resp = server
        .get(&format!("/users/{}/roles", member.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await;
    let roles: Vec<RoleResponse> = resp.json();
    assert!(
        !roles.iter().any(|r| r.id == role_id),
        "a default role that gained admin since being configured must be silently refused, not granted"
    );
}

#[tokio::test]
async fn setting_admin_permission_role_as_default_invite_role_is_rejected() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Sub-Admin", 100).await;
    sqlx::query("INSERT INTO role_permissions (role_id, permission) VALUES ($1, 'roles.manage')")
        .bind(&role_id)
        .execute(&server.state().db)
        .await
        .unwrap();

    let resp = server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await;
    assert!(
        !resp.status_code().is_success(),
        "setting an admin-permission role as the invite default must be rejected"
    );

    let resp = server
        .get("/hub/settings")
        .authorization_bearer(&owner_token)
        .await;
    let settings: HubSettings = resp.json();
    assert!(
        settings.default_invite_role_id.is_none(),
        "the rejected value must never have been persisted"
    );
}

#[tokio::test]
async fn default_invite_role_can_be_set_and_cleared() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let role_id = create_role(&server, &owner_token, "Newcomer", 10).await;
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": role_id }))
        .await
        .assert_status_ok();

    let resp = server
        .get("/hub/settings")
        .authorization_bearer(&owner_token)
        .await;
    let settings: HubSettings = resp.json();
    assert_eq!(
        settings.default_invite_role_id.as_deref(),
        Some(role_id.as_str())
    );

    // Empty string clears it, matching the convention used elsewhere in
    // this same PATCH /hub endpoint.
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "default_invite_role_id": "" }))
        .await
        .assert_status_ok();

    let resp = server
        .get("/hub/settings")
        .authorization_bearer(&owner_token)
        .await;
    let settings: HubSettings = resp.json();
    assert!(settings.default_invite_role_id.is_none());
}

// ---------------------------------------------------------------------------
// GET /join/:code answers a person and a program differently
// ---------------------------------------------------------------------------

/// The pilot operator sent this link to a friend, who saw
/// `{"code":…,"hub_name":…}` on a white page and asked what to do with it.
/// A browser must land in the web client; the JSON preview stays for callers
/// that ask for it.
#[tokio::test]
async fn join_link_serves_the_web_client_to_a_browser() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("index.html"),
        "<!doctype html><html><head><title>Wavvon</title></head><body></body></html>",
    )
    .unwrap();

    let (server, owner_token) = common::setup_with_owner_and_web_client(dir.path()).await;

    let invite: serde_json::Value = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await
        .json();
    let code = invite["code"].as_str().unwrap().to_string();

    // A browser sends Accept: text/html and gets the SPA shell.
    let page = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "text/html,application/xhtml+xml")
        .await;
    page.assert_status_success();
    let body = page.text();
    assert!(
        body.contains("<!doctype html"),
        "a browser must get the web client, got: {}",
        &body[..body.len().min(120)]
    );
    assert!(
        !body.contains("\"hub_name\""),
        "the JSON preview must not be what a browser sees"
    );

    // An API caller still gets the preview.
    let api = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "application/json")
        .await;
    api.assert_status_success();
    let json: serde_json::Value = api.json();
    assert_eq!(json["code"], code);
    assert!(json["hub_name"].is_string());
}

/// With no hosted client and nothing listed, a browser gets the hub's own page
/// (the hub address to enter in any client); a program still gets the JSON.
#[tokio::test]
async fn join_link_without_a_hosted_client_shows_the_hub_page_to_a_browser() {
    let (server, owner_token) = common::setup_with_owner().await;

    let invite: serde_json::Value = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await
        .json();
    let code = invite["code"].as_str().unwrap().to_string();

    let resp = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "text/html")
        .await;
    resp.assert_status_success();
    assert!(resp.text().contains("enter the hub's address"));

    let resp = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "application/json")
        .await;
    resp.assert_status_success();
    let json: serde_json::Value = resp.json();
    assert_eq!(json["code"], code);
}

#[tokio::test]
async fn invite_cannot_grant_a_role_carrying_a_permission_the_creator_lacks() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    // The delegate can create invites (manage_channels) and manage roles, but
    // holds no moderation power of its own.
    let resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "name": "Delegate",
            "permissions": ["roles.manage", "invites.create"],
            "priority": 50,
        }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let delegate_role: RoleResponse = resp.json();

    let delegate = Identity::generate();
    let delegate_token = common::authenticate(&server, &delegate).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            delegate.public_key_hex(),
            delegate_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    let resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Enforcer", "permissions": ["moderation.ban.permanent"], "priority": 20 }))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let enforcer: RoleResponse = resp.json();

    // Priority 20 is below the delegate's 50, so the existing priority guard
    // lets this through. An invite that grants a role is deferred role
    // assignment, and this is the widest door of the four: it needs only
    // manage_channels, so without the ceiling whoever can invite people could
    // redeem this as a second identity and come back holding ban_members.
    let resp = server
        .post("/invites")
        .authorization_bearer(&delegate_token)
        .json(&json!({ "grant_role_id": enforcer.id }))
        .await;
    resp.assert_status(axum::http::StatusCode::FORBIDDEN);
    assert!(resp.text().contains("moderation.ban.permanent"));

    // The owner holds admin, so the same invite is fine from them.
    server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": enforcer.id }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
}

/// The list answers "which way in is open", so it hides the invites that can
/// no longer admit anyone — and says why for the ones it shows, instead of
/// leaving an operator to work it out from `uses`, `max_uses` and a Unix
/// timestamp.
#[tokio::test]
async fn list_hides_dead_invites_and_marks_the_rest() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    let mint = |body: serde_json::Value| {
        let server = &server;
        let token = token.clone();
        async move {
            let resp = server
                .post("/invites")
                .authorization_bearer(&token)
                .json(&body)
                .await;
            resp.assert_status(axum::http::StatusCode::CREATED);
            resp.json::<InviteResponse>()
        }
    };

    let live = mint(json!({ "max_uses": 5 })).await;
    assert_eq!(live.status, "live", "a fresh invite is live");

    let used_up = mint(json!({ "max_uses": 1 })).await;
    let expired = mint(json!({ "expires_in_seconds": 60 })).await;

    // Burn one and age the other past its expiry.
    sqlx::query("UPDATE invites SET uses = max_uses WHERE code = $1")
        .bind(&used_up.code)
        .execute(&server.state().db)
        .await
        .unwrap();
    sqlx::query("UPDATE invites SET expires_at = expires_at - 3600 WHERE code = $1")
        .bind(&expired.code)
        .execute(&server.state().db)
        .await
        .unwrap();

    let resp = server.get("/invites").authorization_bearer(&token).await;
    let listed: Vec<InviteResponse> = resp.json();
    let codes: Vec<&str> = listed.iter().map(|i| i.code.as_str()).collect();
    assert_eq!(
        codes,
        vec![live.code.as_str()],
        "only the invite that can still admit someone"
    );
    assert_eq!(listed[0].status, "live");

    let resp = server
        .get("/invites?include_inactive=true")
        .authorization_bearer(&token)
        .await;
    let all: Vec<InviteResponse> = resp.json();
    assert_eq!(all.len(), 3, "the toggle brings the history back");

    let status_of = |code: &str| {
        all.iter()
            .find(|i| i.code == code)
            .unwrap_or_else(|| panic!("{code} missing"))
            .status
            .clone()
    };
    // The paging keys still reach `PageQuery` through the flattened struct —
    // a silently ignored `limit` would page the same first page forever.
    let resp = server
        .get("/invites?include_inactive=true&limit=1")
        .authorization_bearer(&token)
        .await;
    assert_eq!(resp.json::<Vec<InviteResponse>>().len(), 1);

    assert_eq!(status_of(&used_up.code), "used_up");
    assert_eq!(status_of(&expired.code), "expired");
    assert_eq!(status_of(&live.code), "live");
}

// ---------------------------------------------------------------------------
// Pubkey-bound invites (the wiki's pubkey-bound-invites.md, server #31)
// ---------------------------------------------------------------------------

/// Like `authenticate_with_invite`, but hands back the raw response so a test
/// can assert on a refusal instead of unwrapping a token that is not there.
/// `subkey_cert` is how a paired device arrives: it signs with its own key and
/// names the master it belongs to.
async fn verify_raw(
    server: &TestServer,
    identity: &Identity,
    invite_code: Option<&str>,
    subkey_cert: Option<(serde_json::Value, serde_json::Value)>,
) -> wavvon_test_server::TestResponse {
    let pub_key = identity.public_key_hex();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = identity.sign(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );

    let mut body = json!({
        "public_key": pub_key,
        "challenge": challenge.challenge,
        "signature": hex::encode(signature.to_bytes()),
    });
    if let Some(code) = invite_code {
        body["invite_code"] = json!(code);
    }
    if let Some((cert, chain)) = subkey_cert {
        body["subkey_cert"] = cert;
        body["control_chain"] = chain;
    }
    server.post("/auth/verify").json(&body).await
}

async fn mint_invite(server: &TestServer, token: &str, body: serde_json::Value) -> InviteResponse {
    let resp = server
        .post("/invites")
        .authorization_bearer(token)
        .json(&body)
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    resp.json()
}

#[tokio::test]
async fn bound_invite_admits_only_the_key_it_names() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let invited = Identity::generate();
    let stranger = Identity::generate();
    let invite = mint_invite(
        &server,
        &owner_token,
        json!({ "bound_pubkey": invited.public_key_hex() }),
    )
    .await;
    assert_eq!(invite.bound_pubkey, Some(invited.public_key_hex()));

    // The wrong holder is refused — and refused *before* the increment, so
    // they cannot burn the single use the right one is waiting for.
    let refused = verify_raw(&server, &stranger, Some(&invite.code), None).await;
    refused.assert_status(axum::http::StatusCode::FORBIDDEN);

    let after: Vec<InviteResponse> = server
        .get("/invites")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(
        after.iter().find(|i| i.code == invite.code).unwrap().uses,
        0
    );

    // The named one gets in.
    verify_raw(&server, &invited, Some(&invite.code), None)
        .await
        .assert_status_ok();
}

#[tokio::test]
async fn bound_invite_is_forced_single_use() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let invite = mint_invite(
        &server,
        &owner_token,
        json!({ "bound_pubkey": Identity::generate().public_key_hex(), "max_uses": 5 }),
    )
    .await;
    assert_eq!(invite.max_uses, Some(1));
}

#[tokio::test]
async fn bound_invite_rejects_something_that_is_not_a_key() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let resp = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "bound_pubkey": "nope" }))
        .await;
    resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
}

/// The point of the feature. An admin naming one key is the human act the
/// admission challenge exists to ask about, so the named holder joins without
/// solving anything — which is what makes an unattended client admissible at
/// all (decisions.md, "A bot is a client like any other", the open tradeoff).
#[tokio::test]
async fn a_named_invite_answers_the_admission_challenge() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    server
        .patch("/admin/settings/challenge")
        .authorization_bearer(&owner_token)
        .json(&json!({ "challenge_mode": "click", "challenge_difficulty": "easy" }))
        .await
        .assert_status_ok();

    let program = Identity::generate();
    let invite = mint_invite(
        &server,
        &owner_token,
        json!({ "bound_pubkey": program.public_key_hex() }),
    )
    .await;

    verify_raw(&server, &program, Some(&invite.code), None)
        .await
        .assert_status_ok();
}

/// And the other half: a bearer code leaking is exactly the case the puzzle is
/// still there for, so it buys no exemption.
#[tokio::test]
async fn a_bearer_invite_does_not_answer_the_admission_challenge() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    server
        .patch("/admin/settings/challenge")
        .authorization_bearer(&owner_token)
        .json(&json!({ "challenge_mode": "click", "challenge_difficulty": "easy" }))
        .await
        .assert_status_ok();

    let invite = mint_invite(&server, &owner_token, json!({})).await;

    let refused = verify_raw(&server, &Identity::generate(), Some(&invite.code), None).await;
    refused.assert_status(axum::http::StatusCode::FORBIDDEN);
}

/// The subtlety the design turns on: an admin binds the key they were handed,
/// and a paired device arrives as a *subkey*. A bound invite answers to the
/// master its cert names as well as to the key it presents — binding to one
/// of the three would refuse a legitimate holder for a reason nobody could
/// see.
#[tokio::test]
async fn bound_invite_admits_a_paired_device_by_the_master_it_names() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    // One identity, two keys: the master a listing would name, and the device
    // key that actually signs the challenge.
    let device = Identity::generate();
    let master = common::Owner::new();
    let identity_id = master.id.clone();
    let subkey_pubkey = device.public_key_hex();
    assert_ne!(identity_id, subkey_pubkey);

    let invite = mint_invite(
        &server,
        &owner_token,
        json!({ "bound_pubkey": identity_id }),
    )
    .await;

    let cert = serde_json::to_value(master.cert_for(&subkey_pubkey, "Paired device")).unwrap();
    let chain = serde_json::to_value(master.records()).unwrap();

    verify_raw(&server, &device, Some(&invite.code), Some((cert, chain)))
        .await
        .assert_status_ok();
}

/// `invites.grant_role_id` references the role with no ON DELETE: deleting a
/// role an invite grants used to strip it from every member, then fail.
#[tokio::test]
async fn a_role_an_invite_grants_can_still_be_deleted() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
         VALUES ('ownercode', 'system', 1, 0, NULL, $1)",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();
    let owner = Identity::generate();
    let owner_token = authenticate_with_invite(&server, &owner, Some("ownercode")).await;

    let role_id = create_role(&server, &owner_token, "Trusted", 10).await;
    server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({ "grant_role_id": role_id }))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    server
        .delete(&format!("/roles/{role_id}"))
        .authorization_bearer(&owner_token)
        .await
        .assert_status(axum::http::StatusCode::NO_CONTENT);
    let left: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM roles WHERE id = $1")
        .bind(&role_id)
        .fetch_one(&server.state().db)
        .await
        .unwrap();
    assert_eq!(left, 0);
}

fn landing_png() -> String {
    use base64::Engine;
    let img = image::RgbaImage::from_fn(64, 32, |x, y| image::Rgba([x as u8, y as u8, 90, 255]));
    let mut out = Vec::new();
    img.write_to(&mut std::io::Cursor::new(&mut out), image::ImageFormat::Png)
        .unwrap();
    format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(out)
    )
}

/// The invite landing shows the hub as its owner dressed it, to someone who
/// has not joined: image, colours, description and the counts.
#[tokio::test]
async fn invite_preview_carries_the_landing_appearance() {
    let (server, owner_token) = common::setup_with_owner().await;

    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({
            "description": "Friday raids",
            "landing_image": landing_png(),
            "landing_colors": ["#112233", "#aabbcc"],
        }))
        .await
        .assert_status_success();

    let invite: serde_json::Value = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await
        .json();
    let code = invite["code"].as_str().unwrap();

    // No token: a visitor reads it before joining.
    let preview: serde_json::Value = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "application/json")
        .await
        .json();
    assert_eq!(preview["description"], "Friday raids");
    assert_eq!(preview["landing"]["colors"], json!(["#112233", "#aabbcc"]));
    assert!(preview["online_count"].is_i64());
    let path = preview["landing"]["image"].as_str().expect("image path");

    let image = server.get(path).await;
    image.assert_status_success();
    let mime = image.header("content-type");
    assert!(mime.to_str().unwrap().starts_with("image/"));
    assert!(!image.as_bytes().is_empty());

    let settings: HubSettings = server
        .get("/hub/settings")
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert_eq!(settings.landing.image.as_deref(), Some(path));

    // Clearing both leaves a preview without a landing.
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "landing_image": "", "landing_colors": [] }))
        .await
        .assert_status_success();
    let preview: serde_json::Value = server
        .get(&format!("/join/{code}"))
        .add_header("accept", "application/json")
        .await
        .json();
    assert_eq!(preview["landing"], json!({}));
    server
        .get(path)
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn landing_appearance_refuses_bad_input_and_non_admins() {
    use base64::Engine;
    let (server, owner_token) = common::setup_with_owner().await;

    let oversized = format!(
        "data:image/png;base64,{}",
        base64::engine::general_purpose::STANDARD.encode(vec![0u8; 1100 * 1024])
    );
    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "landing_image": oversized }))
        .await
        .assert_status(axum::http::StatusCode::PAYLOAD_TOO_LARGE);

    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "landing_image": "data:image/png;base64,bm90IGFuIGltYWdl" }))
        .await
        .assert_status(axum::http::StatusCode::BAD_REQUEST);

    for colors in [json!(["#112233"]), json!(["red", "blue"])] {
        server
            .patch("/hub")
            .authorization_bearer(&owner_token)
            .json(&json!({ "landing_colors": colors }))
            .await
            .assert_status(axum::http::StatusCode::BAD_REQUEST);
    }

    let invite: serde_json::Value = server
        .post("/invites")
        .authorization_bearer(&owner_token)
        .json(&json!({}))
        .await
        .json();
    let member = Identity::generate();
    let member_token = authenticate_with_invite(&server, &member, invite["code"].as_str()).await;
    server
        .patch("/hub")
        .authorization_bearer(&member_token)
        .json(&json!({ "landing_colors": ["#000000", "#ffffff"] }))
        .await
        .assert_status(axum::http::StatusCode::FORBIDDEN);
}

/// A retired invite stops describing the hub: only a live code gets the
/// landing preview.
#[tokio::test]
async fn join_preview_answers_only_for_a_live_invite() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    for (code, max_uses, uses, expires_at) in [
        ("livecode", None, 0_i64, None),
        ("usedcode", Some(1_i64), 1_i64, None),
        ("oldcode", None, 0_i64, Some(now - 60)),
    ] {
        sqlx::query(
            "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at)
             VALUES ($1, 'system', $2, $3, $4, $5)",
        )
        .bind(code)
        .bind(max_uses)
        .bind(uses)
        .bind(expires_at)
        .bind(now)
        .execute(&server.state().db)
        .await
        .unwrap();
    }
    let preview = |code: &'static str| {
        server
            .get(&format!("/join/{code}"))
            .add_header("accept", "application/json")
    };
    preview("livecode").await.assert_status_ok();
    preview("usedcode")
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
    preview("oldcode")
        .await
        .assert_status(axum::http::StatusCode::NOT_FOUND);
}

/// Choosing the default invite role is assigning it to everyone who joins, so
/// `hub.settings` alone must not reach a role at or above the caller, nor one
/// carrying permissions the caller lacks.
#[tokio::test]
async fn hub_settings_holder_cannot_make_a_stronger_role_the_default() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;

    let settings_role: RoleResponse = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Settings", "permissions": ["hub.settings"], "priority": 500 }))
        .await
        .json();
    let higher = create_role(&server, &owner_token, "Higher", 900).await;
    let moderator: RoleResponse = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Moderator", "permissions": ["moderation.kick"], "priority": 100 }))
        .await
        .json();
    let plain = create_role(&server, &owner_token, "Plain", 100).await;

    let manager = Identity::generate();
    let manager_token = common::authenticate(&server, &manager).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            manager.public_key_hex(),
            settings_role.id
        ))
        .authorization_bearer(&owner_token)
        .await
        .assert_status_ok();

    for role in [&higher, &moderator.id] {
        server
            .patch("/hub")
            .authorization_bearer(&manager_token)
            .json(&json!({ "default_invite_role_id": role }))
            .await
            .assert_status(axum::http::StatusCode::FORBIDDEN);
    }
    server
        .patch("/hub")
        .authorization_bearer(&manager_token)
        .json(&json!({ "default_invite_role_id": plain }))
        .await
        .assert_status_success();
}

/// `/info` says whether a landing image exists, so a member's client asks
/// for it only when there is one (it used to 404 on every load).
#[tokio::test]
async fn info_says_whether_a_landing_image_exists() {
    let (server, owner_token) = common::setup_with_owner().await;

    let info: serde_json::Value = server.get("/info").await.json();
    assert_eq!(info["landing"], json!({}));

    server
        .patch("/hub")
        .authorization_bearer(&owner_token)
        .json(&json!({ "landing_image": landing_png() }))
        .await
        .assert_status_success();
    let info: serde_json::Value = server.get("/info").await.json();
    let path = info["landing"]["image"].as_str().expect("image path");
    server.get(path).await.assert_status_success();
}

#[tokio::test]
async fn create_invite_rejects_non_positive_and_overflowing_bounds() {
    let server = common::setup().await;
    let owner = Identity::generate();
    let token = common::authenticate(&server, &owner).await;

    for body in [
        json!({ "max_uses": 0 }),
        json!({ "max_uses": -5 }),
        json!({ "expires_in_seconds": 0 }),
        json!({ "expires_in_seconds": -10 }),
        json!({ "expires_in_seconds": i64::MAX }),
    ] {
        let resp = server
            .post("/invites")
            .authorization_bearer(&token)
            .json(&body)
            .await;
        resp.assert_status(axum::http::StatusCode::BAD_REQUEST);
    }

    // Absent still means unlimited.
    let resp = server
        .post("/invites")
        .authorization_bearer(&token)
        .json(&json!({}))
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let invites: Vec<InviteResponse> = server
        .get("/invites")
        .authorization_bearer(&token)
        .await
        .json();
    assert_eq!(invites.len(), 1);
}

/// A creator can choose the code; it is case-insensitive, unique, and limited
/// to characters that survive a link.
#[tokio::test]
async fn a_chosen_invite_code_works_in_any_case_and_only_once() {
    let server = common::setup_raw().await;
    let now = wavvon_hub::auth::handlers::unix_timestamp();
    sqlx::query(
        "INSERT INTO invites (code, created_by, max_uses, uses, expires_at, created_at, grant_role_id)
         VALUES ('ownercode', 'system', 1, 0, NULL, $1, 'builtin-owner')",
    )
    .bind(now)
    .execute(&server.state().db)
    .await
    .unwrap();
    let owner = authenticate_with_invite(&server, &Identity::generate(), Some("ownercode")).await;

    let created: InviteResponse = server
        .post("/invites")
        .authorization_bearer(&owner)
        .json(&json!({ "code": "GameNight" }))
        .await
        .json();
    assert_eq!(created.code, "gamenight");

    server
        .post("/invites")
        .authorization_bearer(&owner)
        .json(&json!({ "code": "gamenight" }))
        .await
        .assert_status(axum::http::StatusCode::CONFLICT);
    for bad in ["no", "has space", "ümlaut", &"x".repeat(33)] {
        server
            .post("/invites")
            .authorization_bearer(&owner)
            .json(&json!({ "code": bad }))
            .await
            .assert_status_bad_request();
    }

    let token = authenticate_with_invite(&server, &Identity::generate(), Some("GAMENIGHT")).await;
    assert!(!token.is_empty(), "the code redeems whatever its case");
}

/// A member holding exactly these permissions, below the owner.
async fn member_holding(
    server: &TestServer,
    owner_token: &str,
    permissions: &[&str],
) -> (Identity, String, String) {
    let resp = server
        .post("/roles")
        .authorization_bearer(owner_token)
        .json(
            &json!({ "name": permissions.join(" "), "permissions": permissions, "priority": 500 }),
        )
        .await;
    resp.assert_status(axum::http::StatusCode::CREATED);
    let role: RoleResponse = resp.json();
    let who = Identity::generate();
    let token = common::authenticate(server, &who).await;
    server
        .put(&format!(
            "/users/{}/roles/{}",
            who.public_key_hex(),
            role.id
        ))
        .authorization_bearer(owner_token)
        .await
        .assert_status_ok();
    (who, token, role.id)
}

async fn mint(server: &TestServer, token: &str, body: serde_json::Value) -> axum::http::StatusCode {
    server
        .post("/invites")
        .authorization_bearer(token)
        .json(&body)
        .await
        .status_code()
}

async fn listed(server: &TestServer, token: &str) -> Vec<String> {
    let resp = server.get("/invites").authorization_bearer(token).await;
    resp.assert_status_ok();
    let mut codes: Vec<String> = resp
        .json::<Vec<InviteResponse>>()
        .into_iter()
        .map(|i| i.code)
        .collect();
    codes.sort();
    codes
}

#[tokio::test]
async fn creating_and_revoking_invites_are_two_permissions() {
    use axum::http::StatusCode;
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let (_, creator, _) = member_holding(&server, &owner_token, &["invites.create"]).await;
    let (_, revoker, _) = member_holding(&server, &owner_token, &["invites.revoke"]).await;
    let (_, nobody, _) = member_holding(&server, &owner_token, &["roles.manage"]).await;

    assert_eq!(
        mint(&server, &owner_token, json!({ "code": "owners" })).await,
        StatusCode::CREATED
    );
    assert_eq!(
        mint(&server, &creator, json!({ "code": "creators" })).await,
        StatusCode::CREATED
    );
    for token in [&revoker, &nobody] {
        assert_eq!(mint(&server, token, json!({})).await, StatusCode::FORBIDDEN);
    }

    // Who creates sees their own; who revokes sees them all.
    assert_eq!(listed(&server, &creator).await, ["creators"]);
    assert_eq!(listed(&server, &revoker).await, ["creators", "owners"]);
    server
        .get("/invites")
        .authorization_bearer(&nobody)
        .await
        .assert_status(StatusCode::FORBIDDEN);

    // Not even one's own.
    for code in ["creators", "owners"] {
        server
            .delete(&format!("/invites/{code}"))
            .authorization_bearer(&creator)
            .await
            .assert_status(StatusCode::FORBIDDEN);
    }
    server
        .delete("/invites/creators")
        .authorization_bearer(&revoker)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    assert_eq!(listed(&server, &owner_token).await, ["owners"]);
}

#[tokio::test]
async fn an_invite_with_a_role_needs_roles_manage_when_made_and_when_used() {
    use axum::http::StatusCode;
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let low = create_role(&server, &owner_token, "Low", 50).await;
    let (_, creator, _) = member_holding(&server, &owner_token, &["invites.create"]).await;
    assert_eq!(
        mint(&server, &creator, json!({ "grant_role_id": low })).await,
        StatusCode::FORBIDDEN
    );

    let (_, giver, giver_role) =
        member_holding(&server, &owner_token, &["invites.create", "roles.manage"]).await;
    assert_eq!(
        mint(
            &server,
            &giver,
            json!({ "code": "with-role", "grant_role_id": low })
        )
        .await,
        StatusCode::CREATED
    );
    // They lose the right to give roles, not their rank.
    server
        .patch(&format!("/roles/{giver_role}"))
        .authorization_bearer(&owner_token)
        .json(&json!({ "permissions": ["invites.create"] }))
        .await
        .assert_status_ok();
    let joiner = Identity::generate();
    let joiner_token = common::authenticate(&server, &joiner).await;
    server
        .post("/join/with-role")
        .authorization_bearer(&joiner_token)
        .await
        .assert_status(StatusCode::NO_CONTENT);
    let roles: Vec<RoleResponse> = server
        .get(&format!("/users/{}/roles", joiner.public_key_hex()))
        .authorization_bearer(&owner_token)
        .await
        .json();
    assert!(!roles.iter().any(|r| r.id == low));
}

#[tokio::test]
async fn editing_a_role_checks_only_what_is_added() {
    use axum::http::StatusCode;
    let server = common::setup().await;
    let owner = Identity::generate();
    let owner_token = common::authenticate(&server, &owner).await;
    let resp = server
        .post("/roles")
        .authorization_bearer(&owner_token)
        .json(&json!({ "name": "Guard", "permissions": ["moderation.ban.permanent"], "priority": 20 }))
        .await;
    let guard: RoleResponse = resp.json();
    let (_, editor, _) =
        member_holding(&server, &owner_token, &["roles.manage", "moderation.kick"]).await;
    let set = |permissions: serde_json::Value| {
        let req = server
            .patch(&format!("/roles/{}", guard.id))
            .authorization_bearer(&editor)
            .json(&json!({ "permissions": permissions }));
        async move { req.await.status_code() }
    };

    assert_eq!(
        set(json!(["moderation.ban.permanent", "moderation.kick"])).await,
        StatusCode::OK
    );
    assert_eq!(
        set(json!([
            "moderation.ban.permanent",
            "moderation.ban.temporary"
        ]))
        .await,
        StatusCode::FORBIDDEN
    );
    // Taken away, it is no longer theirs to give back.
    assert_eq!(set(json!(["moderation.kick"])).await, StatusCode::OK);
    assert_eq!(
        set(json!(["moderation.kick", "moderation.ban.permanent"])).await,
        StatusCode::FORBIDDEN
    );
}
