use std::collections::HashMap;
use std::ops::Deref;
use std::sync::Arc;

use serde_json::json;
use sqlx::postgres::PgPoolOptions;
use sqlx::PgPool;
use tokio::sync::{broadcast, RwLock};
use wavvon_hub::auth::models::{ChallengeResponse, VerifyResponse};
use wavvon_hub::db;
use wavvon_hub::federation::client::FederationClient;
use wavvon_hub::server;
use wavvon_hub::state::AppState;
use wavvon_identity::Identity;
use wavvon_test_server::TestServer;

/// Base PostgreSQL URL for the test database server.
/// Override with the `TEST_DATABASE_URL` environment variable.
/// The default points at a local PostgreSQL instance with no password,
/// matching the GitHub Actions service container in build.yml.
fn base_db_url() -> String {
    std::env::var("TEST_DATABASE_URL")
        .unwrap_or_else(|_| "postgres://postgres:postgres@localhost:5432".to_string())
}

// ---------------------------------------------------------------------------
// Ephemeral database teardown
// ---------------------------------------------------------------------------
//
// Every test gets its own `wavvon_test_<uuid>` database via `create_test_db`.
// Historically nothing ever dropped these, and they piled up in the target
// PostgreSQL container indefinitely (thousands of stale databases have been
// observed, at one point exhausting the container's /dev/shm and crashing
// Postgres mid-suite).
//
// `TestDbGuard` (returned alongside the pool by `create_test_db`, and
// bundled into `TestHarness` for HTTP-level tests) drops the database when
// the last handle referencing it goes out of scope. Because `Drop` cannot
// be `async`, and the caller may already be inside a `#[tokio::test]`
// current-thread runtime (which cannot nest another `block_on`), teardown
// runs on a dedicated OS thread with its own throwaway Tokio runtime. This
// also means teardown fires on test panic/failure (unlike an explicit
// "please clean up" call at the end of a test, which is skipped on unwind).
//
// `DROP DATABASE ... WITH (FORCE)` (Postgres 13+) is used so a connection
// leaked from the test's own pool can't block cleanup.
//
// One-shot backlog sweep: if the target Postgres instance has accumulated a
// backlog of stale `wavvon_test_*` databases (e.g. from runs before this
// fix, or from a hard-killed test process), clear it with:
//
//   cargo test -p wavvon-hub --test db_sweep -- --ignored --nocapture
//
// or manually via psql:
//
//   psql -U postgres -c "SELECT 'DROP DATABASE IF EXISTS \"' || datname || '\" WITH (FORCE);' FROM pg_database WHERE datname LIKE 'wavvon_test_%'" -t | psql -U postgres

struct TestDbGuardInner {
    db_name: String,
    base_url: String,
}

impl Drop for TestDbGuardInner {
    fn drop(&mut self) {
        let db_name = self.db_name.clone();
        let base_url = self.base_url.clone();

        // Escape to a fresh OS thread so we can drive a throwaway runtime
        // to completion, regardless of what runtime (if any) is active on
        // the thread that's dropping us.
        let join_result = std::thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async move {
                let admin_pool = PgPoolOptions::new()
                    .max_connections(1)
                    .connect(&format!("{base_url}/postgres"))
                    .await?;
                sqlx::query(&format!(
                    "DROP DATABASE IF EXISTS \"{db_name}\" WITH (FORCE)"
                ))
                .execute(&admin_pool)
                .await?;
                Ok::<(), sqlx::Error>(())
            })
        })
        .join();

        match join_result {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                eprintln!(
                    "warning: failed to drop test database {}: {err}",
                    self.db_name
                );
            }
            Err(_) => {
                eprintln!(
                    "warning: teardown thread panicked while dropping test database {}",
                    self.db_name
                );
            }
        }
    }
}

/// Cheaply cloneable handle whose last drop tears down the ephemeral test
/// database. Hold on to it (even via `let _guard = ...`) for as long as the
/// pool/server backed by that database is in use.
#[derive(Clone)]
#[must_use = "dropping this immediately tears down the test database while it may still be in use"]
pub struct TestDbGuard(#[allow(dead_code)] Arc<TestDbGuardInner>);

/// Create a new, isolated PostgreSQL database for a single test, run
/// migrations against it, and return the pool together with a guard that
/// drops the database once the test (and anything sharing the guard) is
/// done with it.
///
/// The database name is derived from a UUID to ensure isolation across
/// parallel test runs.
pub async fn create_test_db() -> (PgPool, TestDbGuard) {
    let base_url = base_db_url();

    // Connect to the `postgres` maintenance database to issue CREATE DATABASE.
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&format!("{base_url}/postgres"))
        .await
        .expect("Failed to connect to PostgreSQL (admin)");

    let db_name = format!("wavvon_test_{}", uuid::Uuid::new_v4().simple());
    let template = migrated_template(&admin_pool, &base_url).await;

    sqlx::query(&format!(
        "CREATE DATABASE \"{db_name}\" TEMPLATE \"{template}\""
    ))
    .execute(&admin_pool)
    .await
    .expect("Failed to create test database");

    let guard = TestDbGuard(Arc::new(TestDbGuardInner {
        db_name: db_name.clone(),
        base_url: base_url.clone(),
    }));

    // Connect to the newly created test database. Kept small and given a
    // generous acquire timeout: under full-suite parallel load, dozens of
    // these pools exist at once against the same PostgreSQL server, and a
    // pool sized/timed for a single isolated test run was starving other
    // tests' `fetch_*` calls out of a connection within the default 30s,
    // producing sporadic pool-acquire-timeout failures that don't reproduce
    // when a test file is run alone.
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(std::time::Duration::from_secs(60))
        .connect(&format!("{base_url}/{db_name}"))
        .await
        .expect("Failed to connect to test database");

    // Fresh hubs now seed `invite_only = true` by default (task #31), but
    // the vast majority of this suite predates that and assumes open
    // registration — dozens of test files build their own harness directly
    // on top of this function (not just common::setup()). Force it back off
    // here, at the shared root, so every one of them keeps working. Tests
    // that specifically want the real invite-first default re-enable it
    // explicitly (see setup_raw() below).
    sqlx::query("UPDATE hub_settings SET value = 'false' WHERE key = 'invite_only'")
        .execute(&pool)
        .await
        .expect("reset invite_only for test database");

    (pool, guard)
}

/// The name of a database holding the migrated schema, built once and then
/// cloned by every test: `CREATE DATABASE ... TEMPLATE` copies files, which
/// is far cheaper than running every migration per test. The name carries a
/// fingerprint of the migrations source, so a changed schema builds a new
/// template. nextest runs each test in its own process, so creation is
/// serialised across processes with an advisory lock, and the template is
/// built under a temporary name and renamed only once complete.
async fn migrated_template(admin_pool: &PgPool, base_url: &str) -> String {
    use std::hash::{Hash, Hasher};
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    include_str!("../src/db/migrations.rs").hash(&mut hasher);
    let name = format!("wavvon_test_tpl_{:016x}", hasher.finish());

    let mut conn = admin_pool.acquire().await.expect("admin connection");
    sqlx::query("SELECT pg_advisory_lock(7272740)")
        .execute(&mut *conn)
        .await
        .expect("template lock");
    let exists: bool =
        sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM pg_database WHERE datname = $1)")
            .bind(&name)
            .fetch_one(&mut *conn)
            .await
            .expect("look up template");
    if !exists {
        let stale: Vec<String> = sqlx::query_scalar(
            "SELECT datname FROM pg_database WHERE datname LIKE 'wavvon_test_tpl_%'",
        )
        .fetch_all(&mut *conn)
        .await
        .expect("list old templates");
        for old in stale {
            sqlx::query(&format!("DROP DATABASE IF EXISTS \"{old}\" WITH (FORCE)"))
                .execute(&mut *conn)
                .await
                .expect("drop old template");
        }
        let building = format!("{name}_building");
        sqlx::query(&format!("CREATE DATABASE \"{building}\""))
            .execute(&mut *conn)
            .await
            .expect("create template");
        let pool = PgPoolOptions::new()
            .max_connections(1)
            .connect(&format!("{base_url}/{building}"))
            .await
            .expect("connect to template");
        db::migrations::run(&pool)
            .await
            .expect("Failed to run migrations on the template database");
        pool.close().await;
        sqlx::query(&format!(
            "ALTER DATABASE \"{building}\" RENAME TO \"{name}\""
        ))
        .execute(&mut *conn)
        .await
        .expect("publish template");
    }
    sqlx::query("SELECT pg_advisory_unlock(7272740)")
        .execute(&mut *conn)
        .await
        .expect("template unlock");
    name
}

/// A test database with **no schema at all**, plus its URL.
///
/// `create_test_db` migrates, which is what almost every test wants and
/// exactly what a `db move` destination must not be: the point of that
/// command's emptiness check is that writing into somebody else's hub merges
/// two communities, so a test needs a genuinely empty database to prove the
/// happy path and a migrated one to prove the refusal.
#[allow(dead_code)]
pub async fn create_bare_test_db() -> (PgPool, TestDbGuard, String) {
    let base_url = base_db_url();
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&format!("{base_url}/postgres"))
        .await
        .expect("Failed to connect to PostgreSQL (admin)");

    let db_name = format!("wavvon_test_{}", uuid::Uuid::new_v4().simple());
    sqlx::query(&format!("CREATE DATABASE \"{db_name}\""))
        .execute(&admin_pool)
        .await
        .expect("Failed to create test database");

    let guard = TestDbGuard(Arc::new(TestDbGuardInner {
        db_name: db_name.clone(),
        base_url: base_url.clone(),
    }));

    let url = format!("{base_url}/{db_name}");
    let pool = PgPoolOptions::new()
        .max_connections(3)
        .acquire_timeout(std::time::Duration::from_secs(60))
        .connect(&url)
        .await
        .expect("Failed to connect to test database");

    (pool, guard, url)
}

/// One-shot maintenance helper: drops every leftover `wavvon_test_*`
/// database on the target Postgres server. Safe to run at any time — each
/// test run uses a fresh UUID-derived name, so a backlog left behind by
/// earlier crashed/killed/pre-fix runs is always safe to clear.
///
/// Run explicitly with:
///   cargo test -p wavvon-hub --test db_sweep -- --ignored --nocapture
#[allow(dead_code)]
pub async fn sweep_stale_test_databases() -> usize {
    let base_url = base_db_url();
    let admin_pool = PgPoolOptions::new()
        .max_connections(1)
        .connect(&format!("{base_url}/postgres"))
        .await
        .expect("Failed to connect to PostgreSQL (admin)");

    let names: Vec<String> =
        sqlx::query_scalar("SELECT datname FROM pg_database WHERE datname LIKE 'wavvon_test_%'")
            .fetch_all(&admin_pool)
            .await
            .expect("Failed to list stale test databases");

    let mut dropped = 0usize;
    for name in names {
        let result = sqlx::query(&format!("DROP DATABASE IF EXISTS \"{name}\" WITH (FORCE)"))
            .execute(&admin_pool)
            .await;
        match result {
            Ok(_) => dropped += 1,
            Err(err) => eprintln!("warning: failed to drop stale test database {name}: {err}"),
        }
    }
    dropped
}

/// Wraps `wavvon_test_server::TestServer` together with the `TestDbGuard` for the
/// database backing it, so the database is torn down exactly when the
/// server (and everything derived from it) goes out of scope — including
/// on test panic. `Deref`s to `TestServer` so existing call sites that use
/// `server.get(...)`, `server.post(...)`, or pass `&server` around keep
/// working unchanged.
#[allow(dead_code)]
pub struct TestHarness {
    server: TestServer,
    _guard: TestDbGuard,
    /// Only populated by `setup()` / `setup_with_owner()`, which build the
    /// `AppState` themselves. Callers that hand-roll their own `AppState`
    /// and call `TestHarness::new` directly don't get one -- use `state()`
    /// only from tests that went through `setup()`.
    state: Option<Arc<AppState>>,
}

impl TestHarness {
    #[allow(dead_code)]
    pub fn new(server: TestServer, guard: TestDbGuard) -> Self {
        TestHarness {
            server,
            _guard: guard,
            state: None,
        }
    }

    /// Access the `AppState` backing this harness, for tests that need to
    /// drive a background-worker `tick()` directly rather than through HTTP.
    /// Panics if this harness wasn't built via `setup()`.
    #[allow(dead_code)]
    pub fn state(&self) -> &AppState {
        self.state
            .as_deref()
            .expect("TestHarness::state() requires a harness built via setup()")
    }
}

impl TestHarness {
    /// Same state as `state()`, as the `Arc` that dispatch-level code takes.
    #[allow(dead_code)]
    pub fn state_arc(&self) -> Arc<AppState> {
        self.state
            .clone()
            .expect("TestHarness::state_arc() requires a harness built via setup()")
    }
}

impl Deref for TestHarness {
    type Target = TestServer;

    fn deref(&self) -> &TestServer {
        &self.server
    }
}

/// Builds a `TestHarness` on top of an already-created (and migrated) test
/// database, without touching any hub_settings. Shared by [`setup`] (which
/// forces `invite_only` back off — see its doc comment) and [`setup_raw`]
/// (which doesn't, for tests that specifically exercise the invite-first
/// default from task #31).
async fn build_harness(db: PgPool, guard: TestDbGuard) -> TestHarness {
    build_harness_with_web_client(db, guard, None).await
}

/// Same harness, with an optional web client mounted. Only the join-link test
/// needs one: `GET /join/{code}` answers a browser with the client and a
/// program with JSON, and with no client configured there is nothing to serve.
async fn build_harness_with_web_client(
    db: PgPool,
    guard: TestDbGuard,
    web_client: Option<Arc<wavvon_hub::web_client::WebClientConfig>>,
) -> TestHarness {
    let state = Arc::new(base_state(db));
    let app = server::create_router_full(state.clone(), "*", false, web_client);
    TestHarness {
        server: TestServer::new(app),
        _guard: guard,
        state: Some(state),
    }
}

/// The canonical test `AppState`. Tests that vary a field use struct-update:
/// `AppState { cors_origins: x, ..common::base_state(db) }`.
#[allow(dead_code)]
pub fn base_state(db: PgPool) -> AppState {
    // Attachments write blobs; never into the crate directory.
    static UPLOADS: std::sync::OnceLock<tempfile::TempDir> = std::sync::OnceLock::new();
    UPLOADS.get_or_init(|| {
        let dir = tempfile::tempdir().unwrap();
        std::env::set_var("WAVVON_UPLOADS_DIR", dir.path());
        dir
    });
    let (chat_tx, _) = broadcast::channel(256);
    let (voice_event_tx, _) = broadcast::channel(16);

    AppState {
        hub_name: "test-hub".to_string(),
        hub_identity: Identity::generate(),
        db,
        pending_challenges: RwLock::new(HashMap::new()),
        ws_tickets: std::sync::Mutex::new(HashMap::new()),
        cert_portfolio_cache: RwLock::new(HashMap::new()),
        chat_tx,
        federation_client: FederationClient::new(),
        peer_tokens: RwLock::new(HashMap::new()),
        peer_logins: Default::default(),
        link_client: wavvon_hub::state::link_client(),
        allied: Default::default(),
        voice_channels: RwLock::new(HashMap::new()),
        voice_last_active: RwLock::new(HashMap::new()),
        voice_self_state: RwLock::new(HashMap::new()),
        whisper_target_pubkeys: RwLock::new(HashMap::new()),
        voice_sender_ids: RwLock::new(HashMap::new()),
        voice_next_sender_id: RwLock::new(HashMap::new()),
        voice_zones: RwLock::new(HashMap::new()),
        voice_udp_port: 0,
        canonical_url: Arc::new(RwLock::new(None)),
        voice_rtc: std::sync::OnceLock::new(),
        voice_event_tx,
        dm_tx: broadcast::channel(16).0,
        online_users: RwLock::new(std::collections::HashMap::new()),
        screen_shares: RwLock::new(HashMap::new()),
        remote_device_keys: RwLock::new(HashMap::new()),
        voice_device_records: RwLock::new(HashMap::new()),
        voice_device_chains: RwLock::new(HashMap::new()),
        app_sessions: RwLock::new(std::collections::HashMap::new()),
        http_client: reqwest::Client::new(),
        farm_url: None,
        cached_farm_pubkey: std::sync::Arc::new(tokio::sync::RwLock::new(None)),
        last_farm_pubkey_fetch: std::sync::Arc::new(tokio::sync::RwLock::new(0)),
        farm_session_checks: std::sync::Mutex::new(std::collections::HashMap::new()),
        video_channels: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        started_at: std::time::Instant::now(),
        whisper_target_defs: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        whisper_optouts: tokio::sync::RwLock::new(std::collections::HashSet::new()),
        voice_relay_active: tokio::sync::RwLock::new(std::collections::HashSet::new()),
        voice_outbound_loss: RwLock::new(HashMap::new()),
        staging_voice_grants: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        voice_talk_blocked: Default::default(),
        voice_pins: Default::default(),
        voice_pending_binds: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        ws_key_senders: tokio::sync::RwLock::new(std::collections::HashMap::new()),
        rate_limiters: Default::default(),
        sends: Default::default(),
        preview_cache: std::sync::Mutex::new(std::collections::HashMap::new()),
        search: std::sync::Arc::new(wavvon_hub::search::null_search::NullSearch),
        reindex_running: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
        owner_pubkey: None,
        apps_allow_camera: false,
        allow_private_webhooks: false,
        // The helpers here answer challenges with the unbound v1 form; the
        // bound form a running hub insists on has its own tests (auth_flow).
        accept_unbound_auth: true,
        metrics_enabled: false,
        lan_mode: false,
        lan_tls_mode: None,
        lan_fingerprint: None,
    }
}

/// The harness used by the vast majority of the suite. See
/// [`create_test_db`]'s doc comment: `invite_only` is already forced back
/// off there. Tests for the invite-only default itself, and for
/// invite/role-grant behavior, use [`setup_raw`] instead.
pub async fn setup() -> TestHarness {
    let (db, guard) = create_test_db().await;
    build_harness(db, guard).await
}

/// Like [`setup`], with `WAVVON_ALLOW_PRIVATE_WEBHOOKS` on, for tests whose
/// webhook receiver is a local http listener.
#[allow(dead_code)]
pub async fn setup_allowing_private_webhooks() -> TestHarness {
    let (db, guard) = create_test_db().await;
    let state = Arc::new(AppState {
        allow_private_webhooks: true,
        metrics_enabled: false,
        ..base_state(db)
    });
    let app = server::create_router_full(state.clone(), "*", false, None);
    TestHarness {
        server: TestServer::new(app),
        _guard: guard,
        state: Some(state),
    }
}

/// Like [`setup`], but re-enables `invite_only` so the hub is in the same
/// state a real fresh hub boots into (task #31). Use this for tests that
/// exercise the invite-first default or role-granting invites directly.
#[allow(dead_code)]
pub async fn setup_raw() -> TestHarness {
    let (db, guard) = create_test_db().await;
    sqlx::query("UPDATE hub_settings SET value = 'true' WHERE key = 'invite_only'")
        .execute(&db)
        .await
        .expect("re-enable invite_only for setup_raw");
    build_harness(db, guard).await
}

#[allow(dead_code)]
pub async fn authenticate(server: &TestServer, identity: &Identity) -> String {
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
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": hex::encode(signature.to_bytes()),
        }))
        .await;
    let verify: VerifyResponse = resp.json();
    verify.token
}

/// Clock used for every signed record the identity tests make.
#[allow(dead_code)]
pub const T0: u64 = 1_700_000_000;

/// Anything that holds an Ed25519 key a device signs with.
#[allow(dead_code)]
pub trait DeviceKey {
    fn pubkey(&self) -> String;
    fn sign_hex(&self, message: &[u8]) -> String;
}

impl DeviceKey for Identity {
    fn pubkey(&self) -> String {
        self.public_key_hex()
    }
    fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message).to_bytes())
    }
}

impl DeviceKey for wavvon_identity::DeviceSubkey {
    fn pubkey(&self) -> String {
        self.public_key_hex()
    }
    fn sign_hex(&self, message: &[u8]) -> String {
        hex::encode(self.sign(message).to_bytes())
    }
}

/// An identity as a test sees it: the id, the controller key and the chain.
/// `master_device` is the device the genesis names; tests that need another
/// signer issue a cert for any key with [`Owner::cert_for`].
#[allow(dead_code)]
pub struct Owner {
    pub id: String,
    pub controller: wavvon_identity::ControllerKey,
    pub chain: wavvon_identity::ControlChain,
    pub master_device: wavvon_identity::DeviceSubkey,
}

#[allow(dead_code)]
impl Owner {
    pub fn new() -> Self {
        let new = wavvon_identity::create_identity("master", T0, 0).unwrap();
        Self {
            id: new.identity_id.clone(),
            chain: wavvon_identity::ControlChain::from_genesis(new.genesis).unwrap(),
            controller: new.controller,
            master_device: new.subkey,
        }
    }

    pub fn records(&self) -> Vec<wavvon_identity::ControlRecord> {
        self.chain.records().to_vec()
    }

    /// A cert for `subkey` signed in the current era.
    pub fn cert_for(&self, subkey: &str, label: &str) -> wavvon_identity::SubkeyCert {
        wavvon_identity::SubkeyCert::issue(
            &self.controller,
            &self.id,
            self.chain.sequence(),
            subkey,
            label,
            T0,
            None,
            vec![],
        )
    }

    /// The master moves to a new device: a transfer record signed by the
    /// outgoing controller, carrying the old master device's cert alive.
    pub fn transfer(&self) -> Owner {
        self.transfer_with(&[])
    }

    /// `transfer`, carrying these linked devices over too.
    pub fn transfer_with(&self, linked: &[String]) -> Owner {
        let controller = wavvon_identity::ControllerKey::generate();
        let device = wavvon_identity::DeviceSubkey::generate("new master".into());
        let mut carried = vec![device.public_key_hex(), self.master_device.public_key_hex()];
        carried.extend_from_slice(linked);
        let record = wavvon_identity::ControlRecord::transfer(
            self.chain.head(),
            &self.controller,
            &controller.public_key_hex(),
            &device.public_key_hex(),
            carried,
            vec![],
            T0 + 1,
        )
        .unwrap();
        let mut chain = self.chain.clone();
        chain.push(record).unwrap();
        Owner {
            id: self.id.clone(),
            controller,
            chain,
            master_device: device,
        }
    }

    /// Saving guardians: the same device moves to a fresh controller key, and
    /// the record carries `records` by hash.
    pub fn anchor(&mut self, records: Vec<String>) {
        let controller = wavvon_identity::ControllerKey::generate();
        let device = self.master_device.public_key_hex();
        let record = wavvon_identity::ControlRecord::transfer(
            self.chain.head(),
            &self.controller,
            &controller.public_key_hex(),
            &device,
            vec![device.clone()],
            records,
            T0 + 1,
        )
        .unwrap();
        self.chain.push(record).unwrap();
        self.controller = controller;
    }

    pub fn master_cert(&self) -> wavvon_identity::SubkeyCert {
        self.cert_for(&self.master_device.public_key_hex(), "master")
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        self.controller.sign_hex(message)
    }
}

/// [`join`] that may be refused: the raw answer of `/auth/verify`.
#[allow(dead_code)]
pub async fn try_join(server: &TestServer, owner: &Owner) -> wavvon_test_server::TestResponse {
    let pub_key = owner.master_device.pubkey();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = owner.master_device.sign_hex(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": signature,
            "subkey_cert": owner.master_cert(),
            "control_chain": owner.records(),
        }))
        .await
}

/// Signs in as `device`, presenting `cert` and the chain `records`.
#[allow(dead_code)]
pub async fn authenticate_device(
    server: &TestServer,
    device: &dyn DeviceKey,
    cert: &wavvon_identity::SubkeyCert,
    records: &[wavvon_identity::ControlRecord],
) -> String {
    let pub_key = device.pubkey();
    let resp = server
        .post("/auth/challenge")
        .json(&json!({ "public_key": pub_key }))
        .await;
    let challenge: ChallengeResponse = resp.json();
    let signature = device.sign_hex(
        &wavvon_identity::auth_challenge_signing_bytes(&hex::decode(&challenge.challenge).unwrap())
            .unwrap(),
    );
    let resp = server
        .post("/auth/verify")
        .json(&json!({
            "public_key": pub_key,
            "challenge": challenge.challenge,
            "signature": signature,
            "subkey_cert": cert,
            "control_chain": records,
        }))
        .await;
    resp.assert_status_ok();
    let verify: VerifyResponse = resp.json();
    verify.token
}

/// The owner's master device signs in: the hub now knows the identity and
/// holds its chain.
#[allow(dead_code)]
pub async fn join(server: &TestServer, owner: &Owner) -> String {
    authenticate_device(
        server,
        &owner.master_device,
        &owner.master_cert(),
        &owner.records(),
    )
    .await
}

/// A harness whose hub serves a web client out of `dir`, plus an owner token.
/// `dir` must contain an `index.html`; the caller owns its lifetime (use a
/// tempdir that outlives the harness).
#[allow(dead_code)]
pub async fn setup_with_owner_and_web_client(
    dir: impl Into<std::path::PathBuf>,
) -> (TestHarness, String) {
    let cfg =
        wavvon_hub::web_client::WebClientConfig::load(dir).expect("web client dir should load");
    let (db, guard) = create_test_db().await;
    let server = build_harness_with_web_client(db, guard, Some(Arc::new(cfg))).await;
    let owner = Identity::generate();
    let token = authenticate(&server, &owner).await;
    (server, token)
}

#[allow(dead_code)]
pub async fn setup_with_owner() -> (TestHarness, String) {
    let server = setup().await;
    let owner = Identity::generate();
    let token = authenticate(&server, &owner).await;
    (server, token)
}

/// A /federation/dm payload with its signature set over the payload's own
/// fields, in the v2 form a sender's client signs: so the payload is the one
/// source of the id, time and members, and a test cannot sign one and send
/// another by accident.
#[allow(dead_code)]
pub fn signed_fed_dm(
    sign: impl Fn(&[u8]) -> [u8; 64],
    mut payload: serde_json::Value,
) -> serde_json::Value {
    let members: Vec<String> = payload["members"]
        .as_array()
        .map(|a| {
            a.iter()
                .filter_map(|m| m.as_str().map(str::to_string))
                .collect()
        })
        .unwrap_or_default();
    let bytes = wavvon_identity::federated_plaintext_dm_v2_signing_bytes(
        payload["conversation_id"].as_str().unwrap_or_default(),
        payload["conv_type"].as_str().unwrap_or_default(),
        payload["content"].as_str().unwrap_or_default(),
        payload["message_id"].as_str().unwrap_or_default(),
        payload["created_at"].as_i64().unwrap_or_default().max(0) as u64,
        &members,
    );
    payload["signature"] = serde_json::json!(hex::encode(sign(&bytes)));
    payload
}

/// The body of a plaintext DM a client sends: content, its v2 signature, and
/// the id and time it signed.
#[allow(dead_code)]
pub fn signed_dm_body(
    sender: &Identity,
    conversation_id: &str,
    conv_type: &str,
    content: &str,
    members: &[String],
) -> serde_json::Value {
    let message_id = uuid::Uuid::new_v4().to_string();
    let created_at = wavvon_hub::auth::handlers::unix_timestamp();
    let bytes = wavvon_identity::federated_plaintext_dm_v2_signing_bytes(
        conversation_id,
        conv_type,
        content,
        &message_id,
        created_at as u64,
        members,
    );
    serde_json::json!({
        "content": content,
        "plaintext_signature": hex::encode(sender.sign(&bytes).to_bytes()),
        "message_id": message_id,
        "created_at": created_at,
    })
}

/// Polls `check` until it holds, for up to five seconds, then panics with
/// `what`. For state the hub changes asynchronously (a WebSocket frame
/// processed, a closed socket torn down): a fixed sleep before the assertion
/// is too short on a loaded runner.
pub async fn eventually<F, Fut>(what: &str, mut check: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
    loop {
        if check().await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

/// Makes `url` the address of the hub behind `db`, and the home hub of
/// `keys`: a DM to someone with no home hub is refused (#753). The list is not
/// signed, so another hub that reads it does not believe it.
#[allow(dead_code)]
pub async fn home_here(db: &PgPool, url: &str, keys: &[&str]) {
    sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('hub_url', $1)
         ON CONFLICT (key) DO UPDATE SET value = excluded.value",
    )
    .bind(url)
    .execute(db)
    .await
    .unwrap();
    for key in keys {
        choose_home_hubs(db, key, &[url]).await;
    }
}

/// Records `hubs` as the home hubs of `key` on the hub behind `db`.
#[allow(dead_code)]
pub async fn choose_home_hubs(db: &PgPool, key: &str, hubs: &[&str]) {
    sqlx::query(
        "INSERT INTO home_hub_designations
            (identity_id, hubs_json, issued_at, sequence, signature, updated_at)
         VALUES (COALESCE((SELECT identity_id FROM users WHERE public_key = $1), $1),
                 $2, 1, 1, 'test', 1)
         ON CONFLICT (identity_id) DO NOTHING",
    )
    .bind(key)
    .bind(serde_json::to_string(hubs).unwrap())
    .execute(db)
    .await
    .unwrap();
}
