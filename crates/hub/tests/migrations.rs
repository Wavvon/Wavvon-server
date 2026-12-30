use wavvon_hub::db;

use crate::common;

#[tokio::test]
async fn migrations_idempotent_on_fresh_db() {
    let (pool, _guard) = common::create_test_db().await;

    // Running migrations again on an already-migrated database must not fail.
    // (create_test_db already ran migrations once; running them again exercises
    // the IF NOT EXISTS / DO NOTHING guards.)
    db::migrations::run(&pool).await.unwrap();

    // All expected columns exist on channels — query information_schema
    let names: Vec<String> = sqlx::query_scalar(
        "SELECT column_name FROM information_schema.columns \
         WHERE table_schema = 'public' AND table_name = 'channels'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();

    assert!(names.contains(&"id".to_string()));
    assert!(names.contains(&"name".to_string()));
    assert!(names.contains(&"created_by".to_string()));
    assert!(names.contains(&"parent_id".to_string()));
    assert!(names.contains(&"is_category".to_string()));
    assert!(names.contains(&"created_at".to_string()));
}

#[tokio::test]
async fn migrations_data_survives_rerun() {
    let (pool, _guard) = common::create_test_db().await;

    // Insert a user so the FK on channels.created_by is satisfied
    sqlx::query(
        "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ('user-anon', 1000000, 1000000)",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Insert a channel row to represent existing data
    sqlx::query(
        "INSERT INTO channels (id, name, created_by, created_at) VALUES ('ch-survives', 'general', 'user-anon', 1000000)",
    )
    .execute(&pool)
    .await
    .unwrap();

    // Running migrations again must not destroy existing data
    db::migrations::run(&pool).await.unwrap();

    let count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM channels WHERE id = 'ch-survives'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(count, 1, "channel row must survive migration rerun");
}

#[tokio::test]
async fn migrations_create_all_core_tables() {
    let (pool, _guard) = common::create_test_db().await;

    // Every table we expect to exist
    let expected = [
        "users",
        "sessions",
        "channels",
        "messages",
        "peers",
        "federated_channels",
        "federated_messages",
        "roles",
        "role_permissions",
        "user_roles",
        "bans",
        "mutes",
        "invites",
        "hub_settings",
        "alliances",
        "alliance_members",
        "alliance_shared_channels",
        "channel_bans",
        "voice_mutes",
        "channel_settings",
        "conversations",
        "conversation_members",
        "friends",
    ];

    for table in expected {
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.tables \
             WHERE table_schema = 'public' AND table_name = $1",
        )
        .bind(table)
        .fetch_one(&pool)
        .await
        .unwrap();

        assert_eq!(count, 1, "Table '{table}' should exist after migrations");
    }
}

/// The real server the suite runs against must satisfy the declared floor —
/// otherwise the floor is a claim nobody checks. Pairs with the unit tests in
/// `db::version`, which cover the comparison and the message.
#[tokio::test]
async fn test_database_meets_the_declared_minimum_version() {
    let (db, _guard) = common::create_test_db().await;
    wavvon_hub::db::version::ensure_supported(&db)
        .await
        .expect("CI/dev PostgreSQL is below the declared minimum");
}

/// Every `ADD COLUMN ... NOT NULL` must carry a `DEFAULT`.
///
/// This is what makes downgrading a hub survivable at the schema level. An
/// older binary does not know the columns a newer one added, so its INSERTs
/// omit them; a `NOT NULL` column with no default rejects every one of those
/// inserts and the old binary cannot write at all. With a default, the column
/// fills itself and the old binary keeps working against the newer schema.
///
/// Source-level on purpose: `information_schema` cannot tell a column added by
/// `ALTER TABLE` from one that was in the original `CREATE TABLE`, and the
/// latter are legitimately `NOT NULL` without a default (primary keys, and
/// every column a binary of that vintage already supplies).
///
/// It holds today by luck, not by rule. This is the rule.
#[test]
fn added_columns_never_require_a_value_an_older_binary_cannot_supply() {
    const SRC: &str = include_str!("../src/db/migrations.rs");

    let mut offenders = Vec::new();
    for (i, chunk) in SRC.split("ADD COLUMN").enumerate().skip(1) {
        // The column definition runs to the end of the statement or the next
        // column in the list — whichever comes first.
        let end = chunk
            .find([',', ';', '"'])
            .unwrap_or_else(|| chunk.len().min(200));
        let def = chunk[..end].to_uppercase();
        if def.contains("NOT NULL") && !def.contains("DEFAULT") {
            offenders.push(format!("#{i}: ADD COLUMN{}", &chunk[..end]));
        }
    }

    assert!(
        offenders.is_empty(),
        "these added columns are NOT NULL with no DEFAULT, which stops an older \
         binary inserting at all after an upgrade:\n{}",
        offenders.join("\n")
    );
}

#[tokio::test]
async fn membership_column_backfills_from_roles_and_drops_explicit_everyone_rows() {
    let (pool, _guard) = common::create_test_db().await;

    // Put the database back in its pre-`is_member` shape.
    for sql in [
        "DROP VIEW member_roles",
        "ALTER TABLE users DROP COLUMN is_member",
        "INSERT INTO users (public_key, first_seen_at) VALUES ('old-member', 1), ('old-granted', 1), ('old-stranger', 1)",
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ('old-member', 'builtin-everyone', 1), ('old-granted', 'builtin-owner', 1)",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }

    db::migrations::run(&pool).await.unwrap();

    let members: Vec<String> =
        sqlx::query_scalar("SELECT public_key FROM users WHERE is_member ORDER BY public_key")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(members, vec!["old-granted", "old-member"]);

    let everyone_rows: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM user_roles WHERE role_id = 'builtin-everyone'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(everyone_rows, 0, "the floor is implicit now");

    // A stranger handed a role later is not promoted by a restart.
    sqlx::query("INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ('old-stranger', 'builtin-owner', 2)")
        .execute(&pool)
        .await
        .unwrap();
    db::migrations::run(&pool).await.unwrap();
    let promoted: bool =
        sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = 'old-stranger'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(!promoted);
}

#[tokio::test]
async fn peers_admitted_as_members_are_demoted_once_and_people_are_spared() {
    let (pool, _guard) = common::create_test_db().await;

    for sql in [
        "INSERT INTO users (public_key, first_seen_at, is_member, display_name) VALUES
            ('hub-only', 1, TRUE, NULL), ('hub-person', 1, TRUE, 'Alice'), ('hub-owner', 1, TRUE, NULL),
            ('plain-member', 1, TRUE, NULL)",
        "INSERT INTO peers (public_key, name, url, added_at) VALUES
            ('hub-only', 'x', '', 1), ('hub-person', 'y', '', 1), ('hub-owner', 'z', '', 1)",
        "INSERT INTO user_roles (user_public_key, role_id, assigned_at) VALUES ('hub-owner', 'builtin-owner', 1)",
        "INSERT INTO sessions (token, public_key, created_at, scope) VALUES ('t1', 'hub-only', 1, 'member')",
        "DELETE FROM hub_settings WHERE key = 'peer_membership_cleanup_v1'",
        "ALTER TABLE users RENAME COLUMN identity_id TO master_pubkey",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }

    db::migrations::run(&pool).await.unwrap();

    let members: Vec<String> =
        sqlx::query_scalar("SELECT public_key FROM users WHERE is_member ORDER BY public_key")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(members, vec!["hub-owner", "hub-person", "plain-member"]);
    let scope: String = sqlx::query_scalar("SELECT scope FROM sessions WHERE token = 't1'")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(scope, "peer");

    // Once only: a later admission is not undone by a restart.
    sqlx::query("UPDATE users SET is_member = TRUE WHERE public_key = 'hub-only'")
        .execute(&pool)
        .await
        .unwrap();
    db::migrations::run(&pool).await.unwrap();
    let again: bool =
        sqlx::query_scalar("SELECT is_member FROM users WHERE public_key = 'hub-only'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(again);
}

#[tokio::test]
async fn schema_version_is_recorded() {
    let (pool, _guard) = common::create_test_db().await;

    let version: i32 = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(version, db::migrations::SCHEMA_VERSION);
}

/// A step runs once. Run on every boot, the voice-channel conversion turned a
/// room an admin had switched back to text into a voice room at each restart.
#[tokio::test]
async fn a_step_does_not_rerun_on_restart() {
    let (pool, _guard) = common::create_test_db().await;

    for sql in [
        "INSERT INTO users (public_key, first_seen_at) VALUES ('owner', 1)",
        "INSERT INTO channels (id, name, created_by, created_at, is_temporary, channel_type) \
         VALUES ('squad', 'Squad', 'owner', 1, TRUE, 'text')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }

    db::migrations::run(&pool).await.unwrap();

    let channel_type: String =
        sqlx::query_scalar("SELECT channel_type FROM channels WHERE id = 'squad'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(channel_type, "text", "step 1 already ran at creation");
}

/// A database that predates the marker runs every step once.
#[tokio::test]
async fn a_database_without_the_marker_runs_every_step() {
    let (pool, _guard) = common::create_test_db().await;

    // The shape of a database that predates the marker: the personal-axis
    // tables still key by `master_pubkey`, which step 54 renames.
    for table in [
        "users",
        "home_hub_designations",
        "subkey_certs",
        "subkey_revocations",
        "prefs_blobs",
        "pairing_offers",
        "device_keys",
        "device_retirements",
    ] {
        sqlx::query(&format!(
            "ALTER TABLE {table} RENAME COLUMN identity_id TO master_pubkey"
        ))
        .execute(&pool)
        .await
        .unwrap();
    }
    for sql in [
        "DROP TABLE schema_version",
        "INSERT INTO users (public_key, first_seen_at) VALUES ('owner', 1)",
        "INSERT INTO channels (id, name, created_by, created_at, is_temporary, channel_type) \
         VALUES ('squad', 'Squad', 'owner', 1, TRUE, 'text')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }

    db::migrations::run(&pool).await.unwrap();

    let channel_type: String =
        sqlx::query_scalar("SELECT channel_type FROM channels WHERE id = 'squad'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(channel_type, "voice");
}

/// An older binary must not run its baseline against a newer schema.
#[tokio::test]
async fn a_newer_database_is_refused_before_anything_runs() {
    let (pool, _guard) = common::create_test_db().await;

    sqlx::query("UPDATE schema_version SET version = $1")
        .bind(db::migrations::SCHEMA_VERSION + 1)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query("DROP TABLE friends")
        .execute(&pool)
        .await
        .unwrap();

    let err = db::migrations::run(&pool).await.unwrap_err().to_string();
    assert!(err.contains("newer"), "{err}");

    let friends: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.tables WHERE table_name = 'friends'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(friends, 0, "the baseline must not have run");
}

#[tokio::test]
async fn revoked_everyone_default_stays_revoked_after_restart() {
    let (pool, _guard) = common::create_test_db().await;

    sqlx::query(
        "DELETE FROM role_permissions WHERE role_id = 'builtin-everyone' AND permission = 'messages.send'",
    )
    .execute(&pool)
    .await
    .unwrap();

    // A restart runs the migrations again.
    db::migrations::run(&pool).await.unwrap();

    let granted: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM role_permissions WHERE role_id = 'builtin-everyone' AND permission = 'messages.send'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(granted, 0, "an admin's revocation must survive a restart");
}

#[tokio::test]
async fn fresh_db_grants_everyone_defaults() {
    let (pool, _guard) = common::create_test_db().await;
    let perms: Vec<String> = sqlx::query_scalar(
        "SELECT permission FROM role_permissions WHERE role_id = 'builtin-everyone'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert!(perms.contains(&"messages.send".to_string()));
    assert!(perms.contains(&"voice.join".to_string()));
}

#[tokio::test]
async fn step_7_drops_cleartext_attachments_of_encrypted_dms() {
    let (pool, _guard) = common::create_test_db().await;
    for (id, enc) in [("enc", true), ("plain", false)] {
        sqlx::query(
            "INSERT INTO dm_messages (id, conversation_id, sender, created_at, attachments, is_encrypted)
             VALUES ($1, 'c', 's', 0, '[{}]', $2)",
        )
        .bind(id)
        .bind(enc)
        .execute(&pool)
        .await
        .unwrap();
    }
    sqlx::query("UPDATE schema_version SET version = 6")
        .execute(&pool)
        .await
        .unwrap();
    db::migrations::run(&pool).await.unwrap();

    let kept: Vec<String> =
        sqlx::query_scalar("SELECT id FROM dm_messages WHERE attachments IS NOT NULL")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(kept, vec!["plain".to_string()]);
}

#[tokio::test]
async fn step_45_deletes_group_conversations_and_keeps_direct_ones() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ('a', 0, 0), ('b', 0, 0)",
        "INSERT INTO conversations (id, conv_type, created_at) VALUES ('dm', 'dm', 0), ('grp', 'group', 0)",
        "INSERT INTO conversation_members (conversation_id, public_key, joined_at)
         VALUES ('dm', 'a', 0), ('dm', 'b', 0), ('grp', 'a', 0), ('grp', 'b', 0)",
        "INSERT INTO dm_messages (id, conversation_id, sender, created_at)
         VALUES ('m-dm', 'dm', 'a', 0), ('m-grp', 'grp', 'a', 0)",
        "INSERT INTO dm_outbox (message_id, recipient_hub_url, next_attempt_at)
         VALUES ('m-dm', 'https://x', 0), ('m-grp', 'https://x', 0)",
        "UPDATE schema_version SET version = 44",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let convs: Vec<String> = sqlx::query_scalar("SELECT id FROM conversations")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(convs, vec!["dm".to_string()]);
    let messages: Vec<String> = sqlx::query_scalar("SELECT id FROM dm_messages")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(messages, vec!["m-dm".to_string()]);
    let queued: Vec<String> = sqlx::query_scalar("SELECT message_id FROM dm_outbox")
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(queued, vec!["m-dm".to_string()]);
    let members: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM conversation_members")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(members, 2);
}

#[tokio::test]
async fn step_46_shows_every_category_and_leaves_channels_inheriting() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ('a', 0, 0)",
        "INSERT INTO channels (id, name, created_by, is_category, created_at)
         VALUES ('cat', 'cat', 'a', TRUE, 0), ('chan', 'chan', 'a', FALSE, 0)",
        "UPDATE schema_version SET version = 45",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let rows: Vec<(String, Option<bool>)> =
        sqlx::query_as("SELECT id, default_shown FROM channels ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        rows,
        vec![("cat".to_string(), Some(true)), ("chan".to_string(), None)]
    );
}

#[tokio::test]
async fn step_9_turns_inline_and_forum_attachments_into_expired_rows() {
    let (pool, _guard) = common::create_test_db().await;
    // Put the database back where a hub of the previous release leaves it.
    for ddl in [
        "DROP TABLE attachments",
        "DROP TABLE attachment_blobs",
        "ALTER TABLE messages ADD COLUMN attachments TEXT",
        "ALTER TABLE posts ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]'",
        "ALTER TABLE post_replies ADD COLUMN attachments TEXT NOT NULL DEFAULT '[]'",
        "CREATE TABLE upload_files (id TEXT PRIMARY KEY, filename TEXT NOT NULL, original_name TEXT NOT NULL,
            mime_type TEXT NOT NULL, size_bytes BIGINT NOT NULL, uploader_pubkey TEXT NOT NULL,
            channel_id TEXT NOT NULL, created_at BIGINT NOT NULL)",
        "UPDATE schema_version SET version = 8",
        "INSERT INTO users (public_key, first_seen_at) VALUES ('u', 1)",
        "INSERT INTO channels (id, name, created_by, created_at, banner_file_id) VALUES ('ch', 'c', 'u', 1, 'old-file')",
        "INSERT INTO messages (id, channel_id, sender, content, created_at, attachments)
         VALUES ('m1', 'ch', 'u', 'hi', 5000, '[{\"name\":\"photo.jpg\",\"mime\":\"image/jpeg\",\"data_b64\":\"AAAA\"},{\"name\":\"b.txt\",\"mime\":\"text/plain\",\"data_b64\":\"AA\"}]'),
                ('m2', 'ch', 'u', 'broken', 6000, 'not json')",
        "INSERT INTO posts (id, channel_id, author_pubkey, title, body, created_at, last_activity_at, attachments)
         VALUES ('p1', 'ch', 'u', 't', 'b', 7, 7, '[{\"url\":\"https://x.example/f.pdf\",\"name\":\"f.pdf\",\"mime\":\"application/pdf\",\"size\":1}]')",
        "INSERT INTO post_replies (id, post_id, author_pubkey, body, created_at, attachments)
         VALUES ('r1', 'p1', 'u', 'b', 8, '[{\"url\":\"https://x.example/g.png\",\"name\":\"g.png\",\"mime\":\"image/png\",\"size\":1}]')",
    ] {
        sqlx::query(ddl).execute(&pool).await.unwrap_or_else(|e| panic!("{ddl}: {e}"));
    }

    db::migrations::run(&pool).await.unwrap();

    #[derive(sqlx::FromRow)]
    struct Row(
        String,
        Option<String>,
        Option<String>,
        Option<String>,
        i32,
        bool,
        bool,
        i64,
    );
    let rows: Vec<Row> = sqlx::query_as(
        "SELECT name, message_id, post_id, reply_id, position, expired_at IS NOT NULL,
                    sha256 IS NULL, created_at
             FROM attachments ORDER BY name",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let names: Vec<&str> = rows.iter().map(|r| r.0.as_str()).collect();
    assert_eq!(names, ["b.txt", "f.pdf", "g.png", "photo.jpg"]);
    assert!(rows.iter().all(|r| r.5 && r.6), "expired, and no blob");
    let photo = rows.iter().find(|r| r.0 == "photo.jpg").unwrap();
    assert_eq!((photo.1.as_deref(), photo.4, photo.7), (Some("m1"), 0, 5));
    assert_eq!(
        rows.iter().find(|r| r.0 == "f.pdf").unwrap().2.as_deref(),
        Some("p1")
    );
    assert_eq!(
        rows.iter().find(|r| r.0 == "g.png").unwrap().3.as_deref(),
        Some("r1")
    );

    for (table, col) in [
        ("messages", "attachments"),
        ("posts", "attachments"),
        ("post_replies", "attachments"),
    ] {
        let n: i64 = sqlx::query_scalar(
            "SELECT COUNT(*) FROM information_schema.columns
             WHERE table_schema = 'public' AND table_name = $1 AND column_name = $2",
        )
        .bind(table)
        .bind(col)
        .fetch_one(&pool)
        .await
        .unwrap();
        assert_eq!(n, 0, "{table}.{col} is gone");
    }
    let upload_files: Option<String> =
        sqlx::query_scalar("SELECT to_regclass('upload_files')::text")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(upload_files.is_none());
    let banner: Option<String> =
        sqlx::query_scalar("SELECT banner_file_id FROM channels WHERE id = 'ch'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert!(banner.is_none(), "banners must be uploaded again");

    // A restart must neither bring upload_files back nor repeat the step.
    db::migrations::run(&pool).await.unwrap();
    let again: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM attachments")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(again, 4);
}

#[tokio::test]
async fn step_28_removes_the_moderation_webhook_settings() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "UPDATE schema_version SET version = 27",
        "INSERT INTO hub_settings (key, value) VALUES ('moderation_webhook_url', 'https://x.example'), ('moderation_webhook_secret', 's')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM hub_settings WHERE key LIKE 'moderation_webhook%'",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn step_29_grants_emoji_to_every_role_holding_hub_appearance() {
    let (pool, _guard) = common::create_test_db().await;

    for sql in [
        "INSERT INTO roles (id, name, priority, created_at) VALUES ('r-look', 'Look', 1, 1)",
        "INSERT INTO roles (id, name, priority, created_at) VALUES ('r-other', 'Other', 1, 1)",
        "INSERT INTO role_permissions (role_id, permission) VALUES ('r-look', 'hub.appearance')",
        "INSERT INTO role_permissions (role_id, permission) VALUES ('r-other', 'hub.settings')",
        "UPDATE schema_version SET version = 28",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let holders: Vec<String> = sqlx::query_scalar(
        "SELECT role_id FROM role_permissions WHERE permission = 'emojis.manage' AND role_id LIKE 'r-%'",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(holders, vec!["r-look".to_string()]);
}

#[tokio::test]
async fn step_31_folds_the_share_policies_into_overwrites_on_the_base_role() {
    let (pool, _guard) = common::create_test_db().await;

    for sql in [
        "ALTER TABLE alliance_shared_channels
           ADD COLUMN forum_remote_write TEXT NOT NULL DEFAULT 'replies_only',
           ADD COLUMN voice_remote_join TEXT NOT NULL DEFAULT 'allowed'",
        "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ('u', 1, 1)",
        "INSERT INTO alliances (id, name, created_by, created_at) VALUES ('al', 'Al', 'u', 1)",
        "INSERT INTO channels (id, name, created_by, created_at, channel_type) VALUES
           ('c-voice-open', 'v1', 'u', 1, 'voice'),
           ('c-voice-shut', 'v2', 'u', 1, 'voice'),
           ('c-forum-none', 'f1', 'u', 1, 'forum'),
           ('c-forum-posts', 'f2', 'u', 1, 'forum'),
           ('c-locked', 'locked', 'u', 1, 'text')",
        "INSERT INTO alliance_shared_channels
           (alliance_id, channel_id, shared_at, forum_remote_write, voice_remote_join) VALUES
           ('al', 'c-voice-open', 1, 'replies_only', 'allowed'),
           ('al', 'c-voice-shut', 1, 'replies_only', 'none'),
           ('al', 'c-forum-none', 1, 'none', 'allowed'),
           ('al', 'c-forum-posts', 1, 'posts_and_replies', 'allowed'),
           ('al', 'c-locked', 1, 'replies_only', 'allowed')",
        "INSERT INTO channel_permission_overwrites (channel_id, role_id, permission, allow, created_at)
           VALUES ('c-locked', 'builtin-everyone', 'messages.read', FALSE, 1)",
        "UPDATE schema_version SET version = 30",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    async fn grant(pool: &sqlx::PgPool, channel: &str, permission: &str) -> Option<bool> {
        sqlx::query_scalar(
            "SELECT allow FROM channel_alliance_overwrites
             WHERE channel_id = $1 AND role_id = 'alleati-al' AND permission = $2",
        )
        .bind(channel)
        .bind(permission)
        .fetch_optional(pool)
        .await
        .unwrap()
    }

    assert_eq!(grant(&pool, "c-voice-open", "voice.join").await, Some(true));
    assert_eq!(
        grant(&pool, "c-voice-open", "messages.read").await,
        Some(true)
    );
    assert_eq!(
        grant(&pool, "c-voice-shut", "voice.join").await,
        Some(false)
    );
    assert_eq!(
        grant(&pool, "c-forum-none", "messages.send").await,
        Some(false)
    );
    assert_eq!(
        grant(&pool, "c-forum-none", "forum.posts.create").await,
        Some(false)
    );
    assert_eq!(
        grant(&pool, "c-forum-posts", "forum.posts.create").await,
        Some(true)
    );
    assert_eq!(
        grant(&pool, "c-voice-open", "forum.posts.create").await,
        None
    );
    // A channel @everyone could not read stays closed to the alliance.
    assert_eq!(grant(&pool, "c-locked", "messages.read").await, None);

    let columns: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM information_schema.columns
         WHERE table_name = 'alliance_shared_channels'
           AND column_name IN ('forum_remote_write', 'voice_remote_join')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(columns, 0, "the policy columns are dropped");

    db::migrations::run(&pool).await.unwrap();
}

#[tokio::test]
async fn step_40_turns_the_hub_wide_widget_into_one_saved_widget() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "UPDATE schema_version SET version = 39",
        "INSERT INTO hub_settings (key, value) VALUES ('widget_mode', 'voice'), ('widget_invite_code', 'abc123')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let (name, mode, invite): (String, String, Option<String>) =
        sqlx::query_as("SELECT name, mode, invite_code FROM widgets")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(
        (name.as_str(), mode.as_str(), invite.as_deref()),
        ("Widget", "voice", Some("abc123"))
    );
    let (theme, max_names, banner): (String, i32, bool) =
        sqlx::query_as("SELECT theme, max_names, show_banner FROM widgets")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!((theme.as_str(), max_names, banner), ("light", 10, false));
    let left: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM hub_settings WHERE key IN ('widget_mode', 'widget_invite_code')",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(left, 0);
}

#[tokio::test]
async fn step_40_creates_no_widget_when_the_old_one_was_off() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "UPDATE schema_version SET version = 39",
        "INSERT INTO hub_settings (key, value) VALUES ('widget_mode', 'off'), ('widget_invite_code', 'abc123')",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();
    let widgets: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM widgets")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!(widgets, 0);
    let left: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM hub_settings WHERE key LIKE 'widget_%'")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(left, 0);
}

async fn restore_single_theme_table(pool: &sqlx::PgPool, package: &[u8], preview: Option<&[u8]>) {
    for sql in [
        "DROP TABLE hub_themes",
        "CREATE TABLE hub_theme (
            id           BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
            sha256       TEXT NOT NULL,
            package      BYTEA NOT NULL,
            preview      BYTEA,
            preview_mime TEXT,
            uploaded_by  TEXT NOT NULL,
            uploaded_at  BIGINT NOT NULL
        )",
        "UPDATE schema_version SET version = 40",
    ] {
        sqlx::query(sql).execute(pool).await.unwrap();
    }
    sqlx::query(
        "INSERT INTO hub_theme (id, sha256, package, preview, preview_mime, uploaded_by, uploaded_at)
         VALUES (TRUE, 'abc123', $1, $2, 'image/png', 'owner-key', 1700000000)",
    )
    .bind(package)
    .bind(preview)
    .execute(pool)
    .await
    .unwrap();
}

#[tokio::test]
async fn step_41_turns_the_single_hub_theme_into_the_first_one_in_use() {
    use std::io::Write;
    let manifest = r##"{"format":"wavvon.theme","version":1,"name":"Sakura","colors":{"dark":{"--accent":"#ff8fb1"}}}"##;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    w.start_file("theme.json", zip::write::SimpleFileOptions::default())
        .unwrap();
    w.write_all(manifest.as_bytes()).unwrap();
    let package = w.finish().unwrap().into_inner();

    let (pool, _guard) = common::create_test_db().await;
    restore_single_theme_table(&pool, &package, Some(b"png")).await;
    db::migrations::run(&pool).await.unwrap();

    let (name, sha, in_use, uploaded, updated, has_preview): (
        String,
        String,
        bool,
        i64,
        i64,
        bool,
    ) = sqlx::query_as(
        "SELECT name, sha256, in_use, uploaded_at, updated_at, preview IS NOT NULL FROM hub_themes",
    )
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(name, "Sakura");
    assert_eq!(sha, "abc123");
    assert!(in_use && has_preview);
    assert_eq!((uploaded, updated), (1700000000, 1700000000));
    let old: Option<String> = sqlx::query_scalar("SELECT to_regclass('hub_theme')::TEXT")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert!(old.is_none(), "the single-row table is dropped");
    db::migrations::run(&pool).await.unwrap();
}

#[tokio::test]
async fn step_41_keeps_an_unreadable_theme_under_a_fallback_name() {
    let (pool, _guard) = common::create_test_db().await;
    restore_single_theme_table(&pool, b"not a zip", None).await;
    db::migrations::run(&pool).await.unwrap();
    let (name, in_use): (String, bool) = sqlx::query_as("SELECT name, in_use FROM hub_themes")
        .fetch_one(&pool)
        .await
        .unwrap();
    assert_eq!((name.as_str(), in_use), ("Hub theme", true));
}

#[tokio::test]
async fn at_most_one_hub_theme_is_in_use() {
    let (pool, _guard) = common::create_test_db().await;
    let insert = |id: &'static str| {
        let pool = pool.clone();
        async move {
            sqlx::query(
                "INSERT INTO hub_themes (id, name, sha256, package, in_use, uploaded_by, uploaded_at, updated_at)
                 VALUES ($1, 'T', 'h', 'x', TRUE, 'k', 1, 1)",
            )
            .bind(id)
            .execute(&pool)
            .await
        }
    };
    insert("a").await.unwrap();
    assert!(insert("b").await.is_err());
}

#[tokio::test]
async fn step_70_lets_whoever_may_join_an_allied_room_share_in_it() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "INSERT INTO users (public_key, first_seen_at, last_seen_at) VALUES ('u', 1, 1)",
        "INSERT INTO alliances (id, name, created_by, created_at) VALUES ('al', 'Al', 'u', 1)",
        "INSERT INTO channels (id, name, created_by, created_at) VALUES
           ('open', 'v1', 'u', 1), ('shut', 'v2', 'u', 1)",
        "INSERT INTO channel_alliance_overwrites
           (channel_id, alliance_id, role_id, permission, allow, created_at) VALUES
           ('open', 'al', 'alleati-al', 'voice.join', TRUE, 1),
           ('shut', 'al', 'alleati-al', 'voice.join', FALSE, 1)",
        "ALTER TABLE messages DROP COLUMN author_hub",
        "ALTER TABLE alliances ADD COLUMN people_visible BOOLEAN NOT NULL DEFAULT FALSE",
        "ALTER TABLE users ADD COLUMN findable_by_allies BOOLEAN NOT NULL DEFAULT FALSE",
        "UPDATE schema_version SET version = 69",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let granted: Vec<(String, String)> = sqlx::query_as(
        "SELECT channel_id, permission FROM channel_alliance_overwrites
         WHERE allow ORDER BY permission",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    let of_open = |p: &str| ("open".to_string(), p.to_string());
    assert_eq!(
        granted,
        ["voice.camera", "voice.join", "voice.screen_share"].map(of_open)
    );
    let columns: Vec<String> = sqlx::query_scalar(
        "SELECT column_name::TEXT FROM information_schema.columns
         WHERE column_name IN ('author_hub', 'people_visible', 'findable_by_allies')
           AND table_name IN ('messages', 'alliances', 'users')",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(columns, ["author_hub"]);
}

#[tokio::test]
async fn step_71_splits_the_invite_permission_for_roles_and_programs() {
    let (pool, _guard) = common::create_test_db().await;
    for sql in [
        "INSERT INTO roles (id, name, priority, created_at) VALUES ('r-inv', 'Inv', 1, 1)",
        "INSERT INTO role_permissions (role_id, permission) VALUES ('r-inv', 'invites.manage')",
        "UPDATE schema_version SET version = 70",
    ] {
        sqlx::query(sql).execute(&pool).await.unwrap();
    }
    db::migrations::run(&pool).await.unwrap();

    let held: Vec<String> = sqlx::query_scalar(
        "SELECT permission FROM role_permissions WHERE role_id = 'r-inv' ORDER BY permission",
    )
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(held, ["invites.create", "invites.revoke"]);
}
