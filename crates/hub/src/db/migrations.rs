// Schema history: a baseline, then numbered steps.
//
// `baseline` is the schema as of 2026-08-20 plus everything appended to it
// until 2026-10-27, when the version marker landed. It is idempotent and runs
// on every start, exactly as the whole file used to. **It is frozen**: a
// schema or data change from now on is a new numbered step in `step`, never
// an edit to the baseline, and `SCHEMA_VERSION` moves with it. The one edit
// it takes is a deletion: dropping a table the baseline creates means
// removing its CREATE here, or the next start recreates it, and dropping it
// in a step.
//
// Each step runs once, in its own transaction, and records the version it
// reached. That is what a one-shot data migration needs: run on every boot,
// the voice-channel conversion (step 1) turned a room an admin had switched
// back to text into a voice room again at each restart. And a database newer
// than the binary is refused before anything touches it, so an older hub
// started on an upgraded database stops with a sentence instead of running
// its own baseline, DROPs included, against a schema it does not know.
//
// **Until 1.0 a step may be destructive**: DROP, ALTER ... TYPE, renames.
// **From 1.0.0 steps are additive only** (new tables, new nullable or
// defaulted columns), and that rule is absolute: a hub in the field cannot be
// asked to `DROP DATABASE`. Removals wait for a major.

use crate::permissions::{
    ALL_PERMISSIONS, EVENTS_CREATE, FORUM_POSTS_CREATE, MESSAGES_READ, MESSAGES_SEND, VOICE_CAMERA,
    VOICE_JOIN, VOICE_SCREEN_SHARE,
};
use anyhow::{bail, Result};
use sqlx::{PgConnection, PgPool};

/// The schema version this binary migrates to: the number of the last step.
pub const SCHEMA_VERSION: i32 = 71;

pub async fn run(pool: &PgPool) -> Result<()> {
    // Single-row table; the CHECK keeps it that way.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS schema_version (
            id      BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
            version INTEGER NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    let found: i32 = sqlx::query_scalar("SELECT version FROM schema_version")
        .fetch_optional(pool)
        .await?
        .unwrap_or(0);
    check_not_newer(found)?;

    baseline(pool).await?;
    if found == 0 {
        seed_everyone_defaults(pool).await?;
    }

    for version in found + 1..=SCHEMA_VERSION {
        let mut tx = pool.begin().await?;
        step(version, &mut tx).await?;
        sqlx::query(
            "INSERT INTO schema_version (id, version) VALUES (TRUE, $1)
             ON CONFLICT (id) DO UPDATE SET version = EXCLUDED.version",
        )
        .bind(version)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;
        tracing::info!(version, "Applied schema step");
    }

    tracing::info!("Database migrations complete");
    Ok(())
}

fn check_not_newer(found: i32) -> Result<()> {
    if found > SCHEMA_VERSION {
        bail!(
            "this database is at schema version {found}, newer than the {SCHEMA_VERSION} \
             wavvon-hub {} knows. It was upgraded by a newer hub; run that version, \
             or restore a backup taken before the upgrade.",
            env!("CARGO_PKG_VERSION"),
        );
    }
    Ok(())
}

async fn step(version: i32, conn: &mut PgConnection) -> Result<()> {
    match version {
        // Voice lives in voice channels (decisions.md). The rooms that can only
        // ever have been voice rooms convert themselves: temporary rooms
        // (spawned and squad rooms) and the AFK channel. Every other channel
        // stays text until an admin switches it, keeping its chat.
        1 => {
            sqlx::query(
                "UPDATE channels SET channel_type = 'voice'
                 WHERE channel_type = 'text' AND is_category = FALSE
                   AND (is_temporary = TRUE
                        OR id = (SELECT value FROM hub_settings WHERE key = 'afk_channel_id'))",
            )
            .execute(conn)
            .await?;
        }
        // "Trust this device" tokens: no client ever minted one, and a client
        // already signs in silently with the key it holds. `alliances.peers`
        // gated the retired manual peering route; a role still holding it
        // would fail validation on every later edit.
        2 => {
            sqlx::query("DROP TABLE IF EXISTS device_tokens")
                .execute(&mut *conn)
                .await?;
            sqlx::query("DELETE FROM role_permissions WHERE permission = 'alliances.peers'")
                .execute(&mut *conn)
                .await?;
            sqlx::query(
                "DELETE FROM channel_permission_overwrites WHERE permission = 'alliances.peers'",
            )
            .execute(conn)
            .await?;
        }
        // Ban-evasion flag (decisions.md, "A ban stays on the identity; an IP is a
        // signal, never a wall"). Every table holds a keyed hash, never an
        // address. `ip_sightings` is the last hash each identity was seen from,
        // swept after a week; a ban copies it into `ban_ip_flags` for the hub's
        // window; a new identity arriving from a flagged hash is seated pending
        // with an `admission_flags` row naming the banned identity it matched.
        3 => {
            for ddl in [
                "CREATE TABLE IF NOT EXISTS ip_sightings (
                    public_key TEXT PRIMARY KEY,
                    ip_hash    TEXT NOT NULL,
                    seen_at    BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS ban_ip_flags (
                    ip_hash       TEXT NOT NULL,
                    banned_pubkey TEXT NOT NULL,
                    expires_at    BIGINT NOT NULL,
                    PRIMARY KEY (ip_hash, banned_pubkey)
                )",
                "CREATE TABLE IF NOT EXISTS admission_flags (
                    public_key     TEXT PRIMARY KEY REFERENCES users(public_key) ON DELETE CASCADE,
                    matched_pubkey TEXT NOT NULL,
                    flagged_at     BIGINT NOT NULL
                )",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        // Join forms (join-forms.md): the survey tables carry two forms told
        // apart by `purpose`, the onboarding survey and the pre-join
        // application. Questions gain help text and the limits the new kinds
        // need; a multi-select answer keeps its choices in a table of its own,
        // since `survey_answers` holds one choice per question. An application
        // response records its decision, which starts its deletion clock.
        4 => {
            for ddl in [
                "ALTER TABLE surveys ADD COLUMN IF NOT EXISTS purpose TEXT NOT NULL DEFAULT 'onboarding'",
                "ALTER TABLE survey_questions ADD COLUMN IF NOT EXISTS help TEXT",
                "ALTER TABLE survey_questions ADD COLUMN IF NOT EXISTS multiline BOOLEAN NOT NULL DEFAULT FALSE",
                "ALTER TABLE survey_questions ADD COLUMN IF NOT EXISTS max_len INTEGER",
                "ALTER TABLE survey_questions ADD COLUMN IF NOT EXISTS min_choices INTEGER",
                "ALTER TABLE survey_questions ADD COLUMN IF NOT EXISTS max_choices INTEGER",
                "ALTER TABLE survey_responses ADD COLUMN IF NOT EXISTS decided_at BIGINT",
                "ALTER TABLE survey_responses ADD COLUMN IF NOT EXISTS rejection_reason TEXT",
                "ALTER TABLE survey_responses ADD COLUMN IF NOT EXISTS rejected BOOLEAN NOT NULL DEFAULT FALSE",
                "CREATE TABLE IF NOT EXISTS survey_answer_choices (
                    response_id TEXT NOT NULL REFERENCES survey_responses(id) ON DELETE CASCADE,
                    question_id TEXT NOT NULL,
                    choice_id   TEXT NOT NULL,
                    PRIMARY KEY (response_id, question_id, choice_id)
                )",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        // A session remembers the device key that signed in, since its
        // `public_key` is the canonical identity (the master, for a paired
        // device) and a revocation names the device. Sessions issued before
        // this have no device on record, so those of anyone who has ever
        // revoked a device are dropped; their clients sign in again.
        5 => {
            sqlx::query("ALTER TABLE sessions ADD COLUMN IF NOT EXISTS device_pubkey TEXT")
                .execute(&mut *conn)
                .await?;
            sqlx::query(
                "DELETE FROM sessions WHERE public_key IN (
                    SELECT u.public_key FROM users u
                    JOIN subkey_revocations r ON r.master_pubkey = u.master_pubkey)",
            )
            .execute(conn)
            .await?;
        }
        // Masquerade: the name and avatar a bridge or webhook shows on one
        // message, as JSON {name, avatar_url}.
        6 => {
            sqlx::query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS masquerade TEXT")
                .execute(conn)
                .await?;
        }
        // Attachments stored in clear beside an encrypted DM envelope, from
        // clients that sent them outside the ciphertext. Clients no longer
        // show them; they were never meant to be readable here.
        7 => {
            sqlx::query(
                "UPDATE dm_messages SET attachments = NULL
                 WHERE is_encrypted AND attachments IS NOT NULL",
            )
            .execute(conn)
            .await?;
        }
        // Stickers (stickers.md, sticker-storage.md). `sha256` is the hash of
        // the normalized WebP, so one image is one row however often it is
        // sent. `pack_id` decides pack sticker or cached copy. The grant is a
        // one-time seed, not baseline: the baseline would hand it back to
        // @everyone on every start after an admin revoked it (#246).
        8 => {
            for ddl in [
                "CREATE TABLE IF NOT EXISTS sticker_packs (
                    id         TEXT PRIMARY KEY,
                    name       TEXT NOT NULL,
                    created_by TEXT NOT NULL,
                    created_at BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS stickers (
                    id              TEXT PRIMARY KEY,
                    sha256          TEXT NOT NULL UNIQUE,
                    name            TEXT NOT NULL,
                    mime            TEXT NOT NULL,
                    size_bytes      BIGINT NOT NULL,
                    width           INTEGER NOT NULL,
                    height          INTEGER NOT NULL,
                    pack_id         TEXT REFERENCES sticker_packs(id) ON DELETE SET NULL,
                    origin_hub_url  TEXT,
                    origin_hub_name TEXT,
                    uploader        TEXT NOT NULL,
                    created_at      BIGINT NOT NULL,
                    last_used_at    BIGINT NOT NULL,
                    removed_at      BIGINT,
                    evicted_at      BIGINT
                )",
                "CREATE INDEX IF NOT EXISTS idx_stickers_pack ON stickers(pack_id)",
                "CREATE TABLE IF NOT EXISTS sticker_blocklist (
                    sha256     TEXT PRIMARY KEY,
                    blocked_by TEXT NOT NULL,
                    reason     TEXT,
                    created_at BIGINT NOT NULL
                )",
                "ALTER TABLE messages ADD COLUMN IF NOT EXISTS sticker_id TEXT REFERENCES stickers(id)",
                "CREATE INDEX IF NOT EXISTS idx_messages_sticker ON messages(sticker_id)
                 WHERE sticker_id IS NOT NULL",
                "INSERT INTO role_permissions (role_id, permission)
                 SELECT 'builtin-everyone', 'stickers.external'
                 WHERE EXISTS (SELECT 1 FROM roles WHERE id = 'builtin-everyone')
                 ON CONFLICT (role_id, permission) DO NOTHING",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        // Attachments on disk (attachments.md). Existing inline and forum
        // attachments become expired rows, name kept and no blob: nothing is
        // converted (alpha, no backward compatibility). The old columns and
        // `upload_files` go, and banners must be uploaded again. Irreversible.
        9 => {
            for ddl in [
                "CREATE TABLE IF NOT EXISTS attachment_blobs (
                    sha256         TEXT PRIMARY KEY,
                    kind           TEXT NOT NULL,
                    mime           TEXT NOT NULL,
                    size_bytes     BIGINT NOT NULL,
                    width          INTEGER,
                    height         INTEGER,
                    created_at     BIGINT NOT NULL,
                    last_linked_at BIGINT NOT NULL
                )",
                "CREATE INDEX IF NOT EXISTS idx_attachment_blobs_linked
                    ON attachment_blobs(last_linked_at)",
                "CREATE TABLE IF NOT EXISTS attachments (
                    id         TEXT PRIMARY KEY,
                    sha256     TEXT REFERENCES attachment_blobs(sha256) ON DELETE SET NULL,
                    name       TEXT NOT NULL,
                    uploader   TEXT NOT NULL,
                    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    message_id TEXT REFERENCES messages(id) ON DELETE CASCADE,
                    post_id    TEXT REFERENCES posts(id) ON DELETE CASCADE,
                    reply_id   TEXT REFERENCES post_replies(id) ON DELETE CASCADE,
                    as_file    BOOLEAN NOT NULL DEFAULT FALSE,
                    position   INTEGER NOT NULL DEFAULT 0,
                    created_at BIGINT NOT NULL,
                    removed_at BIGINT,
                    expired_at BIGINT
                )",
                "CREATE INDEX IF NOT EXISTS idx_attachments_message ON attachments(message_id)
                    WHERE message_id IS NOT NULL",
                "CREATE INDEX IF NOT EXISTS idx_attachments_post ON attachments(post_id)
                    WHERE post_id IS NOT NULL",
                "CREATE INDEX IF NOT EXISTS idx_attachments_reply ON attachments(reply_id)
                    WHERE reply_id IS NOT NULL",
                "CREATE INDEX IF NOT EXISTS idx_attachments_sha ON attachments(sha256)
                    WHERE sha256 IS NOT NULL",
                "CREATE INDEX IF NOT EXISTS idx_attachments_orphans ON attachments(created_at)
                    WHERE message_id IS NULL AND post_id IS NULL AND reply_id IS NULL",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
            expire_inline(&mut *conn, "messages", "message_id", 1000).await?;
            expire_inline(&mut *conn, "posts", "post_id", 1).await?;
            expire_inline(&mut *conn, "post_replies", "reply_id", 1).await?;
            for ddl in [
                "ALTER TABLE messages DROP COLUMN IF EXISTS attachments",
                "ALTER TABLE posts DROP COLUMN IF EXISTS attachments",
                "ALTER TABLE post_replies DROP COLUMN IF EXISTS attachments",
                "UPDATE channels SET banner_file_id = NULL WHERE banner_file_id IS NOT NULL",
                "DROP TABLE IF EXISTS upload_files",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        // Screen share and camera split out of `voice.join` (#277). Granted to
        // @everyone once, so an existing hub behaves as before until an admin
        // restricts them; a one-time step, not the seed, for the reason in #246.
        10 => {
            for perm in [VOICE_SCREEN_SHARE, VOICE_CAMERA] {
                sqlx::query(
                    "INSERT INTO role_permissions (role_id, permission) VALUES ('builtin-everyone', $1)
                     ON CONFLICT (role_id, permission) DO NOTHING",
                )
                .bind(perm)
                .execute(&mut *conn)
                .await?;
            }
        }
        // Sessions used to never expire. Existing ones get the same sliding
        // window new ones start with, counted from the upgrade.
        11 => {
            sqlx::query(
                "UPDATE sessions SET expires_at = EXTRACT(EPOCH FROM now())::BIGINT + $1
                 WHERE expires_at IS NULL",
            )
            .bind(crate::auth::handlers::SESSION_TTL_SECS)
            .execute(&mut *conn)
            .await?;
        }
        // Per-channel slowmode (Wavvon-server#315), off everywhere to start.
        12 => {
            sqlx::query(
                "ALTER TABLE channels ADD COLUMN IF NOT EXISTS slowmode_secs INTEGER NOT NULL DEFAULT 0",
            )
            .execute(&mut *conn)
            .await?;
        }
        // A member's opt-out of the public online widget (Wavvon-server#341).
        13 => {
            sqlx::query(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS widget_hidden BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
        }
        // The hub default theme (Wavvon-server#400): one package, single row.
        14 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS hub_theme (
                    id           BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
                    sha256       TEXT NOT NULL,
                    package      BYTEA NOT NULL,
                    preview      BYTEA,
                    preview_mime TEXT,
                    uploaded_by  TEXT NOT NULL,
                    uploaded_at  BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Hub language packs (Wavvon-server#401): one package per language code.
        15 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS hub_languages (
                    code         TEXT PRIMARY KEY,
                    name         TEXT NOT NULL,
                    sha256       TEXT NOT NULL UNIQUE,
                    package      BYTEA NOT NULL,
                    uploaded_by  TEXT NOT NULL,
                    uploaded_at  BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Web Push (Wavvon-server#402): the hub's VAPID key, one row, and a
        // browser subscription per identity and endpoint.
        16 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS push_vapid (
                    id          BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (id),
                    private_key TEXT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS push_subscriptions (
                    user_pubkey TEXT NOT NULL,
                    endpoint    TEXT NOT NULL,
                    p256dh      TEXT NOT NULL,
                    auth        TEXT NOT NULL,
                    notify      TEXT NOT NULL DEFAULT '{}',
                    created_at  BIGINT NOT NULL,
                    PRIMARY KEY (user_pubkey, endpoint)
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Passkeys removed (decisions.md, "Passkeys removed"): what was left
        // after the PRF identity path went was a per-hub sign-in from the
        // hub's own page, which is not what they were for.
        17 => {
            sqlx::query("DROP TABLE IF EXISTS webauthn_credentials")
                .execute(conn)
                .await?;
        }
        // The default soundboard (#447): a clip the hub ships with has no
        // uploader, so the column admits NULL; the API reports it as "".
        18 => {
            sqlx::query("ALTER TABLE soundboard_clips ALTER COLUMN uploader DROP NOT NULL")
                .execute(conn)
                .await?;
        }
        // Certificate types (certified-admission.md): the kinds of certificate
        // this hub issues, which another hub can trust one by one.
        19 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS cert_types (
                    id          TEXT PRIMARY KEY,
                    name        TEXT NOT NULL,
                    description TEXT,
                    created_at  BIGINT NOT NULL
                )",
            )
            .execute(conn)
            .await?;
        }
        // The badge catalogue (achievement-badges.md): badges defined once and
        // earned by hand, by a rule over the running totals below, or from a
        // program; one current award per badge and member, its cert alongside.
        20 => {
            for ddl in [
                "CREATE TABLE IF NOT EXISTS member_stats (
                    public_key      TEXT PRIMARY KEY,
                    messages        BIGINT NOT NULL DEFAULT 0,
                    active_days     BIGINT NOT NULL DEFAULT 0,
                    last_active_day BIGINT,
                    online_seconds  BIGINT NOT NULL DEFAULT 0,
                    online_since    BIGINT,
                    voice_seconds   BIGINT NOT NULL DEFAULT 0,
                    voice_since     BIGINT
                )",
                "CREATE TABLE IF NOT EXISTS badge_defs (
                    id             TEXT PRIMARY KEY,
                    name           TEXT NOT NULL,
                    icon           TEXT,
                    description    TEXT,
                    rule           TEXT NOT NULL,
                    role_id        TEXT,
                    keep_while     BOOLEAN NOT NULL DEFAULT FALSE,
                    program_pubkey TEXT,
                    declared_rule  TEXT,
                    hidden         BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at     BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS badge_levels (
                    badge_id  TEXT NOT NULL REFERENCES badge_defs(id) ON DELETE CASCADE,
                    level     INTEGER NOT NULL,
                    name      TEXT NOT NULL,
                    threshold BIGINT NOT NULL DEFAULT 0,
                    PRIMARY KEY (badge_id, level)
                )",
                "CREATE TABLE IF NOT EXISTS badge_awards (
                    badge_id       TEXT NOT NULL REFERENCES badge_defs(id) ON DELETE CASCADE,
                    subject_pubkey TEXT NOT NULL,
                    level          INTEGER NOT NULL,
                    cert_id        TEXT NOT NULL,
                    awarded_at     BIGINT NOT NULL,
                    PRIMARY KEY (badge_id, subject_pubkey)
                )",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        // Proof-of-work is paid once, at the door (#484). Every member outside
        // the lobby has already passed it.
        21 => {
            sqlx::query(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS pow_cleared BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query("UPDATE users SET pow_cleared = TRUE WHERE is_member AND lobby_status <> 'lobby'")
                .execute(conn)
                .await?;
        }
        // Stored copies of other hubs' certs were never written outside a test:
        // a presented cert is confirmed by a live pull from its issuer (#485).
        22 => {
            sqlx::query("DROP TABLE IF EXISTS user_certs, cert_revocation_sync")
                .execute(conn)
                .await?;
        }
        // One proof-of-work floor (#492): min_security_level stays, the
        // second floor no client could meet goes.
        23 => {
            sqlx::query("DELETE FROM hub_settings WHERE key = 'min_pow_level'")
                .execute(conn)
                .await?;
        }
        // How a membership ended, for the former-member profile (#488).
        24 => {
            sqlx::query(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS exit_kind TEXT,
                                  ADD COLUMN IF NOT EXISTS exit_at BIGINT,
                                  ADD COLUMN IF NOT EXISTS exit_by TEXT",
            )
            .execute(conn)
            .await?;
        }
        // Soft-flag ban-list matches raised for moderators (#486).
        25 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS banlist_flags (
                    id                TEXT PRIMARY KEY,
                    subject_pubkey    TEXT NOT NULL,
                    source_hub_pubkey TEXT NOT NULL,
                    reason            TEXT,
                    listed_at         BIGINT NOT NULL,
                    raised_at         BIGINT NOT NULL,
                    status            TEXT NOT NULL DEFAULT 'pending',
                    reviewed_by       TEXT,
                    UNIQUE (subject_pubkey, source_hub_pubkey)
                )",
            )
            .execute(conn)
            .await?;
        }
        // The hub crest (hub-crest.md): this hub's own, and the ones its
        // members wear from other hubs.
        26 => {
            for sql in [
                "CREATE TABLE IF NOT EXISTS crest_levels (
                    level      INT PRIMARY KEY,
                    kind       TEXT NOT NULL,
                    icon       TEXT,
                    text       TEXT,
                    colors     TEXT,
                    image      BYTEA,
                    image_mime TEXT,
                    image_hash TEXT,
                    alt        TEXT
                )",
                "CREATE TABLE IF NOT EXISTS crest_remote (
                    hub_url    TEXT PRIMARY KEY,
                    def        JSONB NOT NULL,
                    fetched_at BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS crest_remote_images (
                    hash TEXT PRIMARY KEY,
                    mime TEXT NOT NULL,
                    data BYTEA NOT NULL
                )",
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS crest_hub_url TEXT,
                                  ADD COLUMN IF NOT EXISTS crest_level INT,
                                  ADD COLUMN IF NOT EXISTS crest_checked_at BIGINT,
                                  ADD COLUMN IF NOT EXISTS crest_verified BOOLEAN NOT NULL DEFAULT FALSE",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // The operator welcome banner was removed; its two settings go with it.
        27 => {
            sqlx::query(
                "DELETE FROM hub_settings WHERE key IN ('welcome_label', 'welcome_invite_url')",
            )
            .execute(&mut *conn)
            .await?;
        }
        // The auto-moderation webhook is gone: no message leaves the hub
        // before it is stored.
        28 => {
            sqlx::query(
                "DELETE FROM hub_settings
                 WHERE key IN ('moderation_webhook_url', 'moderation_webhook_secret')",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Custom emoji got their own permission; whoever could manage the hub's
        // look keeps the ability to manage emoji.
        29 => {
            sqlx::query(
                "INSERT INTO role_permissions (role_id, permission)
                 SELECT role_id, 'emojis.manage' FROM role_permissions
                 WHERE permission = 'hub.appearance'
                 ON CONFLICT DO NOTHING",
            )
            .execute(&mut *conn)
            .await?;
        }
        // What a program says it needs, and the role created for it when an
        // admin grants. Declaration only: nothing here grants by itself.
        30 => {
            for sql in [
                "CREATE TABLE IF NOT EXISTS app_needs (
                    app_pubkey TEXT NOT NULL REFERENCES app_profiles(pubkey) ON DELETE CASCADE,
                    permission TEXT NOT NULL,
                    channel_id TEXT NOT NULL DEFAULT '',
                    position   INT NOT NULL,
                    PRIMARY KEY (app_pubkey, permission, channel_id)
                )",
                "CREATE TABLE IF NOT EXISTS app_roles (
                    app_pubkey TEXT PRIMARY KEY REFERENCES app_profiles(pubkey) ON DELETE CASCADE,
                    role_id    TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE
                )",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // Alliance roles (decisions.md, "Alliance roles"). The list is
        // replicated between member hubs; a removed role stays as a tombstone
        // so a hub that missed the removal cannot bring it back. Holders are
        // this hub's own members only. The per-share policies fold into
        // overwrites on the base role, then their columns go.
        31 => {
            for sql in [
                "CREATE TABLE IF NOT EXISTS alliance_roles (
                    id          TEXT PRIMARY KEY,
                    alliance_id TEXT NOT NULL REFERENCES alliances(id) ON DELETE CASCADE,
                    name        TEXT NOT NULL,
                    colour      TEXT,
                    updated_at  BIGINT NOT NULL,
                    deleted     BOOLEAN NOT NULL DEFAULT FALSE
                )",
                "CREATE INDEX IF NOT EXISTS idx_alliance_roles_alliance ON alliance_roles(alliance_id)",
                "CREATE TABLE IF NOT EXISTS alliance_role_holders (
                    role_id         TEXT NOT NULL REFERENCES alliance_roles(id) ON DELETE CASCADE,
                    user_public_key TEXT NOT NULL REFERENCES users(public_key) ON DELETE CASCADE,
                    assigned_by     TEXT,
                    assigned_at     BIGINT NOT NULL,
                    PRIMARY KEY (role_id, user_public_key)
                )",
                "CREATE TABLE IF NOT EXISTS channel_alliance_overwrites (
                    channel_id  TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    alliance_id TEXT NOT NULL REFERENCES alliances(id) ON DELETE CASCADE,
                    role_id     TEXT NOT NULL,
                    permission  TEXT NOT NULL,
                    allow       BOOLEAN NOT NULL,
                    created_at  BIGINT NOT NULL,
                    PRIMARY KEY (channel_id, role_id, permission)
                )",
                "CREATE INDEX IF NOT EXISTS idx_cao_channel ON channel_alliance_overwrites(channel_id)",
                "ALTER TABLE alliance_voice_visitors ADD COLUMN IF NOT EXISTS alliance_id TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE alliance_voice_visitors ADD COLUMN IF NOT EXISTS alliance_role_ids TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE hub_audit_log ADD COLUMN IF NOT EXISTS origin_hub_pubkey TEXT",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }

            let has_policies: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM information_schema.columns
                               WHERE table_schema = current_schema()
                                 AND table_name = 'alliance_shared_channels'
                                 AND column_name = 'voice_remote_join')",
            )
            .fetch_one(&mut *conn)
            .await?;
            if has_policies {
                let shares: Vec<(String, String, String, String, String, i64)> = sqlx::query_as(
                    "SELECT s.alliance_id, s.channel_id, s.forum_remote_write, s.voice_remote_join,
                            c.channel_type, s.shared_at
                     FROM alliance_shared_channels s JOIN channels c ON c.id = s.channel_id",
                )
                .fetch_all(&mut *conn)
                .await?;
                for (alliance_id, channel_id, forum, voice, channel_type, shared_at) in shares {
                    // A channel @everyone could not read stays closed to the
                    // alliance: the old rule capped visitors at @everyone.
                    let closed: bool = sqlx::query_scalar(
                        "WITH RECURSIVE up(id) AS (
                             SELECT $1::text
                             UNION
                             SELECT c.parent_id FROM channels c JOIN up ON c.id = up.id
                             WHERE c.parent_id IS NOT NULL
                         )
                         SELECT EXISTS(SELECT 1 FROM channel_permission_overwrites
                                       WHERE role_id = 'builtin-everyone'
                                         AND permission = 'messages.read' AND NOT allow
                                         AND channel_id IN (SELECT id FROM up))",
                    )
                    .bind(&channel_id)
                    .fetch_one(&mut *conn)
                    .await?;
                    if closed {
                        continue;
                    }
                    let base = crate::permissions::alliance_base_role_id(&alliance_id);
                    let mut rows: Vec<(&str, bool)> = vec![
                        (MESSAGES_READ, true),
                        (MESSAGES_SEND, true),
                        (VOICE_JOIN, voice != "none" || channel_type != "voice"),
                    ];
                    if channel_type == "forum" {
                        match forum.as_str() {
                            "none" => {
                                rows[1] = (MESSAGES_SEND, false);
                                rows.push((FORUM_POSTS_CREATE, false));
                            }
                            "posts_and_replies" => rows.push((FORUM_POSTS_CREATE, true)),
                            _ => {}
                        }
                    }
                    for (permission, allow) in rows {
                        sqlx::query(
                            "INSERT INTO channel_alliance_overwrites
                                 (channel_id, alliance_id, role_id, permission, allow, created_at)
                             VALUES ($1, $2, $3, $4, $5, $6)
                             ON CONFLICT DO NOTHING",
                        )
                        .bind(&channel_id)
                        .bind(&alliance_id)
                        .bind(&base)
                        .bind(permission)
                        .bind(allow)
                        .bind(shared_at)
                        .execute(&mut *conn)
                        .await?;
                    }
                }
                for sql in [
                    "ALTER TABLE alliance_shared_channels DROP COLUMN IF EXISTS forum_remote_write",
                    "ALTER TABLE alliance_shared_channels DROP COLUMN IF EXISTS voice_remote_join",
                ] {
                    sqlx::query(sql).execute(&mut *conn).await?;
                }
            }
        }
        // Badges a member hides from other members, as a JSON array of badge
        // ids on the member's card on this hub.
        32 => {
            sqlx::query("ALTER TABLE users ADD COLUMN IF NOT EXISTS hidden_badges TEXT")
                .execute(&mut *conn)
                .await?;
        }
        // The name a followed ban list's hub goes by, refreshed on each sync.
        33 => {
            sqlx::query("ALTER TABLE federated_ban_sources ADD COLUMN IF NOT EXISTS name TEXT")
                .execute(&mut *conn)
                .await?;
        }
        // Names the Collegamenti pages show: an invited alliance's members and
        // shared-channel count as the inviter stated them, and the name of the
        // hub a badge comes from.
        34 => {
            for sql in [
                "ALTER TABLE pending_alliance_invites ADD COLUMN IF NOT EXISTS member_hub_names TEXT",
                "ALTER TABLE pending_alliance_invites ADD COLUMN IF NOT EXISTS shared_channel_count BIGINT",
                "ALTER TABLE badge_offers ADD COLUMN IF NOT EXISTS from_hub_name TEXT",
                "ALTER TABLE hub_badges ADD COLUMN IF NOT EXISTS issuer_name TEXT",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // Whether the current membership began with an invite bound to this
        // key: such a member may declare an app profile without
        // `apps.register` (apps.md §2). Cleared when the membership ends.
        35 => {
            sqlx::query(
                "ALTER TABLE users ADD COLUMN IF NOT EXISTS bound_invite_seat BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
        }
        // A pending joiner refused without having filed an application: the
        // decision lives here because there is no application response to
        // carry it. Same shape and lifetime as a rejected response.
        36 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS admission_rejections (
                    pubkey TEXT PRIMARY KEY,
                    reason TEXT,
                    decided_at BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        // The operator farewell was removed like the welcome banner.
        37 => {
            sqlx::query("DELETE FROM hub_settings WHERE key = 'farewell_label'")
                .execute(&mut *conn)
                .await?;
        }
        // A hub offers languages and no longer picks a default one.
        38 => {
            sqlx::query("DELETE FROM hub_settings WHERE key = 'default_language'")
                .execute(&mut *conn)
                .await?;
        }
        // The hub card shows when the hub was created. A hub that already has
        // history gets the earliest date its own rows attest; an empty one
        // (a fresh install runs every step) gets now.
        39 => record_created_at(&mut *conn).await?,
        // Saved widgets replace the one hub-wide widget setting. A hub whose
        // widget was on keeps it as one widget named "Widget", with defaults
        // for what the old widget could not say.
        40 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS widgets (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    mode TEXT NOT NULL,
                    show_banner BOOLEAN NOT NULL DEFAULT FALSE,
                    avatars BOOLEAN NOT NULL DEFAULT FALSE,
                    max_names INTEGER NOT NULL DEFAULT 10,
                    voice_rooms TEXT[],
                    invite_code TEXT,
                    button_label TEXT,
                    accent TEXT,
                    theme TEXT NOT NULL DEFAULT 'light',
                    lang TEXT NOT NULL DEFAULT 'en',
                    width INTEGER NOT NULL DEFAULT 320,
                    height INTEGER NOT NULL DEFAULT 240,
                    created_at BIGINT NOT NULL,
                    updated_at BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "INSERT INTO widgets (id, name, mode, invite_code, created_at, updated_at)
                 SELECT SUBSTR(MD5(RANDOM()::TEXT), 1, 10), 'Widget', m.value,
                        (SELECT NULLIF(value, '') FROM hub_settings WHERE key = 'widget_invite_code'),
                        EXTRACT(EPOCH FROM now())::BIGINT, EXTRACT(EPOCH FROM now())::BIGINT
                 FROM hub_settings m
                 WHERE m.key = 'widget_mode' AND m.value IN ('counts', 'names', 'voice')",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "DELETE FROM hub_settings WHERE key IN ('widget_mode', 'widget_invite_code')",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Hub themes become a collection with one in use. A hub's single
        // theme becomes the first entry, in use, named from its manifest;
        // the old single-row table goes.
        41 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS hub_themes (
                    id           TEXT PRIMARY KEY,
                    seq          BIGSERIAL,
                    name         TEXT NOT NULL,
                    sha256       TEXT NOT NULL,
                    package      BYTEA NOT NULL,
                    preview      BYTEA,
                    preview_mime TEXT,
                    in_use       BOOLEAN NOT NULL DEFAULT FALSE,
                    uploaded_by  TEXT NOT NULL,
                    uploaded_at  BIGINT NOT NULL,
                    updated_at   BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "CREATE UNIQUE INDEX IF NOT EXISTS hub_themes_one_in_use
                 ON hub_themes (in_use) WHERE in_use",
            )
            .execute(&mut *conn)
            .await?;
            // A database rewound past this step by a test may no longer have it.
            let has_old: bool = sqlx::query_scalar("SELECT to_regclass('hub_theme') IS NOT NULL")
                .fetch_one(&mut *conn)
                .await?;
            let old: Option<OldThemeRow> = if has_old {
                sqlx::query_as(
                    "SELECT package, sha256, preview, preview_mime, uploaded_by, uploaded_at
                     FROM hub_theme WHERE id = TRUE",
                )
                .fetch_optional(&mut *conn)
                .await?
            } else {
                None
            };
            if let Some((package, sha256, preview, preview_mime, uploaded_by, uploaded_at)) = old {
                let name = crate::theme_package::validate(&package)
                    .map(|c| c.name)
                    .unwrap_or_else(|_| "Hub theme".to_string());
                sqlx::query(
                    "INSERT INTO hub_themes
                       (id, name, sha256, package, preview, preview_mime, in_use,
                        uploaded_by, uploaded_at, updated_at)
                     VALUES (SUBSTR(MD5(RANDOM()::TEXT), 1, 10), $1, $2, $3, $4, $5, TRUE, $6, $7, $7)",
                )
                .bind(name)
                .bind(sha256)
                .bind(package)
                .bind(preview)
                .bind(preview_mime)
                .bind(uploaded_by)
                .bind(uploaded_at)
                .execute(&mut *conn)
                .await?;
            }
            sqlx::query("DROP TABLE IF EXISTS hub_theme")
                .execute(&mut *conn)
                .await?;
        }
        // An ally reacting in a forum this hub shares has no `users` row
        // here, so a reaction keyed to `users` could never be stored and the
        // relay answered 500. Same shape as the visitor DH key. `author_hub`
        // records which ally placed a reaction, so only that ally may take it
        // back; NULL for a local member's.
        42 => {
            for table in ["post_reactions", "reply_reactions"] {
                sqlx::query(&format!(
                    "ALTER TABLE {table} DROP CONSTRAINT IF EXISTS {table}_user_key_fkey"
                ))
                .execute(&mut *conn)
                .await?;
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS author_hub TEXT"
                ))
                .execute(&mut *conn)
                .await?;
            }
        }
        // The notifications inbox: a member's mentions and replies, kept so a
        // client that was closed still learns of them. They go with their
        // message and their channel; `id` is the paging key.
        43 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS notifications (
                    id         BIGSERIAL PRIMARY KEY,
                    recipient  TEXT NOT NULL,
                    kind       TEXT NOT NULL,
                    channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                    message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
                    sender     TEXT NOT NULL,
                    created_at BIGINT NOT NULL,
                    UNIQUE (recipient, message_id)
                )",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query(
                "CREATE INDEX IF NOT EXISTS idx_notifications_recipient
                 ON notifications (recipient, id DESC)",
            )
            .execute(&mut *conn)
            .await?;
        }
        // A role members may mention by name (`@Role`), notifying its holders.
        // Off by default: an admin opts each role in, or any member could ping
        // a whole team.
        44 => {
            sqlx::query(
                "ALTER TABLE roles ADD COLUMN IF NOT EXISTS mentionable BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
        }
        // Direct messages are 1:1 only (decisions.md, "Direct messages are
        // 1:1 only"): group conversations and everything kept for them go.
        45 => {
            for sql in [
                "DELETE FROM dm_outbox WHERE message_id IN (
                     SELECT m.id FROM dm_messages m
                     JOIN conversations c ON c.id = m.conversation_id
                     WHERE c.conv_type <> 'dm')",
                "DELETE FROM dm_messages WHERE conversation_id IN (
                     SELECT id FROM conversations WHERE conv_type <> 'dm')",
                "DELETE FROM conversation_members WHERE conversation_id IN (
                     SELECT id FROM conversations WHERE conv_type <> 'dm')",
                "DELETE FROM conversations WHERE conv_type <> 'dm'",
                "ALTER TABLE dm_messages DROP COLUMN IF EXISTS is_group_encrypted",
                "DROP TABLE IF EXISTS group_sender_key_distributions,
                     dm_member_change_outbox, conversation_member_changes",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // Channel browse (channel-browse.md): which channels a newcomer sees,
        // each member's exceptions to that, and the survey's part in both.
        // A channel's `default_shown` is null to inherit its category's; a
        // category's is never null.
        46 => {
            for sql in [
                "ALTER TABLE channels ADD COLUMN IF NOT EXISTS default_shown BOOLEAN",
                "UPDATE channels SET default_shown = TRUE WHERE is_category",
                "CREATE TABLE IF NOT EXISTS channel_visibility (
                     user_public_key TEXT NOT NULL,
                     channel_id      TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                     shown           BOOLEAN NOT NULL,
                     set_at          BIGINT NOT NULL,
                     source          TEXT NOT NULL CHECK (source IN ('member', 'survey')),
                     PRIMARY KEY (user_public_key, channel_id)
                 )",
                "CREATE TABLE IF NOT EXISTS survey_choice_channels (
                     choice_id  TEXT NOT NULL REFERENCES survey_choices(id) ON DELETE CASCADE,
                     channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
                     PRIMARY KEY (choice_id, channel_id)
                 )",
                "CREATE TABLE IF NOT EXISTS survey_granted_roles (
                     user_public_key TEXT NOT NULL,
                     role_id         TEXT NOT NULL REFERENCES roles(id) ON DELETE CASCADE,
                     PRIMARY KEY (user_public_key, role_id)
                 )",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // A widget's words are the admin's labels, English when empty, and its
        // layout a few fixed choices; the page no longer has a language.
        47 => {
            for sql in [
                "ALTER TABLE widgets DROP COLUMN IF EXISTS lang",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS online_label TEXT",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS more_label TEXT",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS part_order TEXT[] NOT NULL
                     DEFAULT ARRAY['header', 'who', 'button']",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS align TEXT NOT NULL DEFAULT 'left'",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS button_place TEXT NOT NULL
                     DEFAULT 'below_compact'",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS density TEXT NOT NULL
                     DEFAULT 'normal'",
                "ALTER TABLE widgets ADD COLUMN IF NOT EXISTS note TEXT",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        // `created_at` is whole seconds and the id is random, so DMs sent within
        // one second had no stable order; insertion order breaks the tie.
        48 => {
            sqlx::query("ALTER TABLE dm_messages ADD COLUMN IF NOT EXISTS seq BIGSERIAL")
                .execute(&mut *conn)
                .await?;
        }
        // The clients an invite offers ("Open with..."), set by the hub admin.
        // `address` is empty for an installed-app entry; `position` is the
        // order the admin gave.
        49 => {
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS invite_clients (
                    id          TEXT PRIMARY KEY,
                    name        TEXT NOT NULL,
                    address     TEXT NOT NULL DEFAULT '',
                    kind        TEXT NOT NULL,
                    recommended BOOLEAN NOT NULL DEFAULT FALSE,
                    position    BIGINT NOT NULL DEFAULT 0,
                    created_at  BIGINT NOT NULL DEFAULT 0
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        50 => {
            // Multi-device DMs: the canonical DH scalar is no longer handed to
            // a paired device; pairing carries a history key instead.
            for sql in [
                "ALTER TABLE pairing_offers DROP COLUMN IF EXISTS wrapped_dh_seed_hex",
                "ALTER TABLE pairing_offers ADD COLUMN IF NOT EXISTS wrapped_history_key_hex TEXT",
                "ALTER TABLE pairing_offers ADD COLUMN IF NOT EXISTS history_sha256 TEXT",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        51 => {
            // Device DM keys (multi-device-dms.md §3): one row per install, the
            // verbatim signed record beside the columns the hub queries by.
            // `max_idle_days` 0 is "never": a device that published no policy
            // is never detached.
            for sql in [
                "CREATE TABLE IF NOT EXISTS device_keys (
                    master_pubkey    TEXT NOT NULL,
                    device_id        TEXT NOT NULL,
                    signer_pubkey    TEXT NOT NULL,
                    dh_pubkey_hex    TEXT NOT NULL,
                    record_json      TEXT NOT NULL,
                    issued_at        BIGINT NOT NULL,
                    published_at     BIGINT NOT NULL,
                    last_seen_at     BIGINT NOT NULL,
                    detached_at      BIGINT,
                    max_idle_days    INTEGER NOT NULL DEFAULT 0,
                    idle_sequence    BIGINT NOT NULL DEFAULT 0,
                    idle_policy_json TEXT,
                    PRIMARY KEY (master_pubkey, device_id)
                )",
                "CREATE INDEX IF NOT EXISTS device_keys_signer ON device_keys (signer_pubkey)",
                "CREATE TABLE IF NOT EXISTS device_retirements (
                    master_pubkey   TEXT NOT NULL,
                    device_id       TEXT NOT NULL,
                    retired_at      BIGINT NOT NULL,
                    retirement_json TEXT NOT NULL,
                    registered_at   BIGINT NOT NULL,
                    PRIMARY KEY (master_pubkey, device_id)
                )",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        52 => {
            // History transfer at pairing (multi-device-dms-plan.md §1): an
            // opaque ciphertext bundle that outlives its offer by an hour and
            // is deleted on first download.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS pairing_history (
                    pairing_token TEXT PRIMARY KEY,
                    data          BYTEA NOT NULL,
                    sha256        TEXT NOT NULL,
                    expires_at    BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        53 => {
            // The canonical DH key is gone: DMs and voice use the device keys
            // of `device_keys` (multi-device-dms.md). Nothing reads this table.
            sqlx::query("DROP TABLE IF EXISTS dh_keys")
                .execute(&mut *conn)
                .await?;
        }
        54 => {
            // Identity control (identity-control.md): the identity is a stable
            // id, not a key derived from a phrase, and a signed control chain
            // says who acts for it. No identity carries over (identity-control-
            // rollout.md §1): rows written under the phrase-derived master are
            // meaningless now, so they go, and so do the per-hub recovery
            // contacts the guardians replace. Until 1.0 a step may be destructive.
            // A database that already went through this step (a test rewinds
            // `schema_version` and runs the steps again) has no old column to
            // rename, and nothing left to clear.
            for (table, column) in [
                ("home_hub_designations", "master_pubkey"),
                ("subkey_certs", "master_pubkey"),
                ("subkey_revocations", "master_pubkey"),
                ("prefs_blobs", "master_pubkey"),
                ("pairing_offers", "master_pubkey"),
                ("device_keys", "master_pubkey"),
                ("device_retirements", "master_pubkey"),
                ("users", "master_pubkey"),
            ] {
                let present: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM information_schema.columns
                      WHERE table_schema = current_schema()
                        AND table_name = $1 AND column_name = $2)",
                )
                .bind(table)
                .bind(column)
                .fetch_one(&mut *conn)
                .await?;
                if !present {
                    continue;
                }
                if table != "users" {
                    sqlx::query(&format!("DELETE FROM {table}"))
                        .execute(&mut *conn)
                        .await?;
                }
                sqlx::query(&format!(
                    "ALTER TABLE {table} RENAME COLUMN {column} TO identity_id"
                ))
                .execute(&mut *conn)
                .await?;
            }
            for ddl in [
                "ALTER TABLE home_hub_designations ADD COLUMN IF NOT EXISTS control_seq BIGINT NOT NULL DEFAULT 0",
                "ALTER TABLE subkey_certs ADD COLUMN IF NOT EXISTS control_seq BIGINT NOT NULL DEFAULT 0",
                "ALTER TABLE subkey_revocations ADD COLUMN IF NOT EXISTS control_seq BIGINT NOT NULL DEFAULT 0",
                "ALTER TABLE prefs_blobs ADD COLUMN IF NOT EXISTS signer_pubkey TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE prefs_blobs ADD COLUMN IF NOT EXISTS signer_cert_json TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE pairing_offers ADD COLUMN IF NOT EXISTS control_seq BIGINT NOT NULL DEFAULT 0",
                "ALTER TABLE pairing_offers ADD COLUMN IF NOT EXISTS head_hash TEXT NOT NULL DEFAULT ''",
                "ALTER TABLE device_retirements ADD COLUMN IF NOT EXISTS control_seq BIGINT NOT NULL DEFAULT 0",
                "CREATE TABLE IF NOT EXISTS identity_control (
                    identity_id TEXT NOT NULL,
                    sequence    BIGINT NOT NULL,
                    kind        TEXT NOT NULL,
                    record_json TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    received_at BIGINT NOT NULL,
                    PRIMARY KEY (identity_id, sequence)
                )",
                "CREATE TABLE IF NOT EXISTS controller_candidates (
                    identity_id      TEXT NOT NULL,
                    candidate_pubkey TEXT NOT NULL,
                    candidate_json   TEXT NOT NULL,
                    expires_at       BIGINT NOT NULL,
                    PRIMARY KEY (identity_id, candidate_pubkey)
                )",
                "DROP TABLE IF EXISTS rotation_attestations",
                "DROP TABLE IF EXISTS key_rotation_requests",
                "DROP TABLE IF EXISTS recovery_contacts",
                "DROP TABLE IF EXISTS recovery_settings",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        55 => {
            // Recovery by guardians (identity-recovery-flow.md §2): the signed
            // policy, and the requests a home hub runs or hears of with their
            // proofs, vouch and cancels. A request row is keyed by its hash;
            // `state` is open, cancelled, void, completed or expired.
            for ddl in [
                "CREATE TABLE IF NOT EXISTS recovery_policies (
                    identity_id TEXT PRIMARY KEY,
                    sequence    BIGINT NOT NULL,
                    control_seq BIGINT NOT NULL,
                    policy_json TEXT NOT NULL,
                    policy_hash TEXT NOT NULL,
                    updated_at  BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS recovery_phrase_keys (
                    phrase_pubkey TEXT NOT NULL,
                    identity_id   TEXT NOT NULL,
                    PRIMARY KEY (phrase_pubkey, identity_id)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_requests (
                    request_hash      TEXT PRIMARY KEY,
                    identity_id       TEXT NOT NULL,
                    request_id        TEXT NOT NULL,
                    request_json      TEXT NOT NULL,
                    running_hub       TEXT NOT NULL,
                    based_on_seq      BIGINT NOT NULL,
                    policy_hash       TEXT NOT NULL,
                    opened_at         BIGINT NOT NULL,
                    wait_seconds      BIGINT NOT NULL,
                    received_at       BIGINT NOT NULL,
                    clock_started_at  BIGINT,
                    announced_json    TEXT NOT NULL DEFAULT '[]',
                    announce_attempts INTEGER NOT NULL DEFAULT 0,
                    state             TEXT NOT NULL DEFAULT 'open',
                    locked            BOOLEAN NOT NULL DEFAULT FALSE,
                    UNIQUE (identity_id, request_id)
                )",
                "CREATE INDEX IF NOT EXISTS recovery_requests_open
                    ON recovery_requests (identity_id, state)",
                "CREATE TABLE IF NOT EXISTS recovery_proofs (
                    request_hash TEXT NOT NULL,
                    factor_id    TEXT NOT NULL,
                    proof_json   TEXT NOT NULL,
                    received_at  BIGINT NOT NULL,
                    PRIMARY KEY (request_hash, factor_id)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_vouches (
                    request_hash TEXT PRIMARY KEY,
                    vouch_json   TEXT NOT NULL,
                    vouched_at   BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS recovery_cancels (
                    request_hash TEXT PRIMARY KEY,
                    identity_id  TEXT NOT NULL,
                    cancel_json  TEXT NOT NULL,
                    received_at  BIGINT NOT NULL
                )",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        56 => {
            // Guardian factors (identity-recovery-guardians.md §2): the TOTP
            // secret every home hub holds, the passkey credentials registered
            // here, the private friend table, and an admin's decisions.
            for ddl in [
                "CREATE TABLE IF NOT EXISTS recovery_totp (
                    identity_id TEXT NOT NULL,
                    factor_id   TEXT NOT NULL,
                    secret      TEXT NOT NULL,
                    last_step   BIGINT NOT NULL DEFAULT 0,
                    state       TEXT NOT NULL DEFAULT 'pending',
                    holders_json TEXT NOT NULL DEFAULT '[]',
                    created_at  BIGINT NOT NULL,
                    PRIMARY KEY (identity_id, factor_id)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_totp_attempts (
                    request_hash TEXT NOT NULL,
                    factor_id    TEXT NOT NULL,
                    wrong        INTEGER NOT NULL DEFAULT 0,
                    PRIMARY KEY (request_hash, factor_id)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_passkeys (
                    identity_id       TEXT NOT NULL,
                    credential_id_hex TEXT NOT NULL,
                    rp_id             TEXT NOT NULL,
                    alg               INTEGER NOT NULL,
                    public_key_hex    TEXT NOT NULL,
                    created_at        BIGINT NOT NULL,
                    PRIMARY KEY (identity_id, credential_id_hex)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_passkey_registrations (
                    token        TEXT PRIMARY KEY,
                    identity_id  TEXT NOT NULL,
                    challenge_hex TEXT NOT NULL,
                    rp_id        TEXT NOT NULL,
                    expires_at   BIGINT NOT NULL
                )",
                "CREATE TABLE IF NOT EXISTS recovery_friend_guardians (
                    identity_id      TEXT NOT NULL,
                    commitment       TEXT NOT NULL,
                    friend_id        TEXT NOT NULL,
                    salt             TEXT NOT NULL,
                    friend_hubs_json TEXT NOT NULL DEFAULT '[]',
                    acceptance_json  TEXT NOT NULL,
                    PRIMARY KEY (identity_id, commitment)
                )",
                "CREATE TABLE IF NOT EXISTS recovery_admin_decisions (
                    request_hash TEXT NOT NULL,
                    factor_id    TEXT NOT NULL,
                    decision     TEXT NOT NULL,
                    decided_by   TEXT NOT NULL,
                    decided_at   BIGINT NOT NULL,
                    PRIMARY KEY (request_hash, factor_id)
                )",
            ] {
                sqlx::query(ddl).execute(&mut *conn).await?;
            }
        }
        57 => {
            // Finding an identity by a discoverable passkey on the recover
            // screen (identity-recovery-flow.md §1): one row per ceremony,
            // the identity ids it found once the page has reported.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS recovery_passkey_lookups (
                    token         TEXT PRIMARY KEY,
                    challenge_hex TEXT NOT NULL,
                    rp_id         TEXT NOT NULL,
                    expires_at    BIGINT NOT NULL,
                    found_json    TEXT
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        58 => {
            // Proofs and cancels this hub owes the other home hubs, kept until
            // each one has taken them (identity-recovery-flow.md §1).
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS recovery_outbox (
                    id          BIGSERIAL PRIMARY KEY,
                    target_url  TEXT NOT NULL,
                    identity_id TEXT NOT NULL,
                    kind        TEXT NOT NULL,
                    request_id  TEXT,
                    body_json   TEXT NOT NULL,
                    attempts    INTEGER NOT NULL DEFAULT 0,
                    next_at     BIGINT NOT NULL,
                    created_at  BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
            sqlx::query("CREATE INDEX IF NOT EXISTS recovery_outbox_next ON recovery_outbox (next_at)")
                .execute(&mut *conn)
                .await?;
        }
        59 => {
            // Marks the cached crest that is this hub's own, so a change by
            // the owner reaches it even when no hub_url is configured.
            sqlx::query(
                "ALTER TABLE crest_remote ADD COLUMN IF NOT EXISTS is_self BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
        }
        60 => {
            // A member of an allied hub votes in a shared channel's poll,
            // creates an event there and answers one, and has no users row
            // here, as a forum author from there has none. Such an event's
            // cards go out under the hub that relayed it (`relayed_by`), headed
            // by the member's name as that hub gave it (`relayed_label`).
            // Whoever may post in a shared channel may also make an event
            // there, as a member at home may by default.
            for sql in [
                "ALTER TABLE poll_votes DROP CONSTRAINT IF EXISTS poll_votes_user_pubkey_fkey",
                "ALTER TABLE hub_events DROP CONSTRAINT IF EXISTS hub_events_creator_pubkey_fkey",
                "ALTER TABLE event_rsvps DROP CONSTRAINT IF EXISTS event_rsvps_user_pubkey_fkey",
                "ALTER TABLE hub_events ADD COLUMN IF NOT EXISTS relayed_by TEXT",
                "ALTER TABLE hub_events ADD COLUMN IF NOT EXISTS relayed_label TEXT",
                "INSERT INTO channel_alliance_overwrites
                     (channel_id, alliance_id, role_id, permission, allow, created_at)
                 SELECT channel_id, alliance_id, role_id, 'events.create', TRUE, created_at
                 FROM channel_alliance_overwrites
                 WHERE permission = 'messages.send' AND allow
                 ON CONFLICT DO NOTHING",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        61 => {
            // A member of an allied hub sends a sticker from their own hub's
            // packs, which is external to the hub owning the channel: whoever
            // may post in a shared channel may also do that, as @everyone may
            // at home (Wavvon-server#719).
            sqlx::query(
                "INSERT INTO channel_alliance_overwrites
                     (channel_id, alliance_id, role_id, permission, allow, created_at)
                 SELECT channel_id, alliance_id, role_id, 'stickers.external', TRUE, created_at
                 FROM channel_alliance_overwrites
                 WHERE permission = 'messages.send' AND allow
                 ON CONFLICT DO NOTHING",
            )
            .execute(&mut *conn)
            .await?;
        }
        62 => {
            // The last channel list each ally gave, so a down ally's channels
            // stay listed as unreachable rather than vanish (Wavvon-server#729).
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS alliance_peer_channels (
                     alliance_id TEXT NOT NULL,
                     hub_public_key TEXT NOT NULL,
                     channels TEXT NOT NULL,
                     fetched_at BIGINT NOT NULL,
                     PRIMARY KEY (alliance_id, hub_public_key)
                 )",
            )
            .execute(&mut *conn)
            .await?;
        }
        63 => {
            // Friend operations travel between home hubs (Wavvon-server#733):
            // the requester of a row is no longer always a local user, the
            // recipient's side caches who asked and from where, and an outbox
            // carries each operation until the other hub answers.
            sqlx::query("ALTER TABLE friends DROP CONSTRAINT IF EXISTS friends_user_a_fkey")
                .execute(&mut *conn)
                .await?;
            sqlx::query("ALTER TABLE friends ADD COLUMN IF NOT EXISTS requester_name TEXT")
                .execute(&mut *conn)
                .await?;
            sqlx::query("ALTER TABLE friends ADD COLUMN IF NOT EXISTS requester_hub_url TEXT")
                .execute(&mut *conn)
                .await?;
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS friend_outbox (
                     id TEXT PRIMARY KEY,
                     recipient_hub_url TEXT NOT NULL,
                     payload TEXT NOT NULL,
                     attempts INTEGER NOT NULL DEFAULT 0,
                     next_attempt_at BIGINT NOT NULL,
                     last_error TEXT,
                     created_at BIGINT NOT NULL
                 )",
            )
            .execute(&mut *conn)
            .await?;
        }
        64 => {
            // The name a DM peer has on the hub that delivers for them
            // (Wavvon-server#736). It belongs to the conversation, not to
            // `users`: a name there says the person has a profile on this hub.
            sqlx::query(
                "ALTER TABLE conversation_members ADD COLUMN IF NOT EXISTS display_name TEXT",
            )
            .execute(&mut *conn)
            .await?;
        }
        65 => {
            // The way back (identity-recovery-flow.md §4): the policy, the home
            // hub list and the friend table a recovery needed before the last
            // change, kept for 30 days.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS recovery_way_backs (
                    identity_id  TEXT NOT NULL,
                    base_hash    TEXT NOT NULL,
                    policy_hash  TEXT NOT NULL,
                    based_on_seq BIGINT NOT NULL,
                    policy_json  TEXT NOT NULL,
                    list_json    TEXT NOT NULL,
                    friends_json TEXT NOT NULL,
                    phrase_keys  TEXT[] NOT NULL,
                    until        BIGINT NOT NULL,
                    PRIMARY KEY (identity_id, base_hash, policy_hash)
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        66 => {
            // Once a change came after a request, it stays one from before
            // that change, whatever is saved here later.
            sqlx::query(
                "ALTER TABLE recovery_requests
                    ADD COLUMN IF NOT EXISTS earlier BOOLEAN NOT NULL DEFAULT FALSE",
            )
            .execute(&mut *conn)
            .await?;
        }
        67 => {
            // The home hubs of people met on other hubs, as last verified.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS met_home_hubs (
                    identity_id TEXT PRIMARY KEY,
                    hubs_json   TEXT NOT NULL,
                    updated_at  BIGINT NOT NULL
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        68 => {
            // Recoveries a member here is asked to approve as a friend, sent on
            // every connection: the member may be offline when one starts.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS recovery_approval_requests (
                    friend_id    TEXT NOT NULL,
                    request_hash TEXT NOT NULL,
                    identity_id  TEXT NOT NULL,
                    body_json    TEXT NOT NULL,
                    received_at  BIGINT NOT NULL,
                    PRIMARY KEY (friend_id, request_hash)
                )",
            )
            .execute(&mut *conn)
            .await?;
        }
        69 => {
            // The poll a card message is of (#766).
            sqlx::query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS poll_id TEXT")
                .execute(&mut *conn)
                .await?;
        }
        70 => {
            // What a visitor writes is stored as theirs, with the allied hub it
            // came through (#775). NULL is this hub, as in posts.author_hub.
            for table in ["messages", "polls", "hub_events"] {
                sqlx::query(&format!(
                    "ALTER TABLE {table} ADD COLUMN IF NOT EXISTS author_hub TEXT"
                ))
                .execute(&mut *conn)
                .await?;
            }
            // Who is in a shared channel is in its member list; there is no
            // separate consent to be found by allies.
            for drop in [
                "ALTER TABLE alliances DROP COLUMN IF EXISTS people_visible",
                "ALTER TABLE users DROP COLUMN IF EXISTS findable_by_allies",
                "ALTER TABLE hub_events DROP COLUMN IF EXISTS relayed_by",
                "ALTER TABLE hub_events DROP COLUMN IF EXISTS relayed_label",
            ] {
                sqlx::query(drop).execute(&mut *conn).await?;
            }
            // A visitor could not share a screen or a camera before, so no
            // owner has decided about it: whoever may join a room may, as a
            // member may.
            for perm in [VOICE_SCREEN_SHARE, VOICE_CAMERA] {
                sqlx::query(
                    "INSERT INTO channel_alliance_overwrites
                         (channel_id, alliance_id, role_id, permission, allow, created_at)
                     SELECT channel_id, alliance_id, role_id, $1, TRUE, created_at
                     FROM channel_alliance_overwrites
                     WHERE permission = 'voice.join' AND allow
                     ON CONFLICT DO NOTHING",
                )
                .bind(perm)
                .execute(&mut *conn)
                .await?;
            }
            // A visit is to one room, and someone may have two open.
            for change in [
                "DELETE FROM alliance_voice_visitors",
                "ALTER TABLE alliance_voice_visitors DROP CONSTRAINT IF EXISTS alliance_voice_visitors_pkey",
                "ALTER TABLE alliance_voice_visitors ADD PRIMARY KEY (subject_pubkey, channel_id)",
            ] {
                sqlx::query(change).execute(&mut *conn).await?;
            }
            // The list now carries the grants too; an ally sends it again.
            sqlx::query("DELETE FROM alliance_peer_channels")
                .execute(&mut *conn)
                .await?;
            // A member's choice for a channel that has no row here.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS allied_channel_visibility (
                     user_public_key TEXT NOT NULL,
                     channel_id      TEXT NOT NULL,
                     shown           BOOLEAN NOT NULL,
                     PRIMARY KEY (user_public_key, channel_id)
                 )",
            )
            .execute(&mut *conn)
            .await?;
            // Only that there is one: the message stays on the ally's hub. Ids
            // come from the same sequence, so both lists page as one.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS allied_notifications (
                     id BIGINT PRIMARY KEY DEFAULT nextval('notifications_id_seq'),
                     recipient TEXT NOT NULL,
                     kind TEXT NOT NULL,
                     hub_public_key TEXT NOT NULL,
                     channel_id TEXT NOT NULL,
                     message_id TEXT NOT NULL,
                     sender TEXT NOT NULL,
                     created_at BIGINT NOT NULL,
                     UNIQUE (recipient, message_id)
                 )",
            )
            .execute(&mut *conn)
            .await?;
            // The allied hubs' people who may read something here: a hub that
            // is down does not present them, and they are still its members.
            sqlx::query(
                "CREATE TABLE IF NOT EXISTS allied_people (
                     hub_public_key TEXT NOT NULL,
                     public_key     TEXT NOT NULL,
                     person         TEXT NOT NULL,
                     PRIMARY KEY (hub_public_key, public_key)
                 )",
            )
            .execute(&mut *conn)
            .await?;
        }
        // `invites.manage` became two permissions; whoever held it, and
        // whatever a program had asked for, gets both.
        71 => {
            for sql in [
                "INSERT INTO role_permissions (role_id, permission)
                 SELECT role_id, p FROM role_permissions, unnest(ARRAY['invites.create', 'invites.revoke']) AS p
                 WHERE permission = 'invites.manage'
                 ON CONFLICT DO NOTHING",
                "DELETE FROM role_permissions WHERE permission = 'invites.manage'",
                "INSERT INTO app_needs (app_pubkey, permission, channel_id, position)
                 SELECT app_pubkey, p, channel_id, position
                 FROM app_needs, unnest(ARRAY['invites.create', 'invites.revoke']) AS p
                 WHERE permission = 'invites.manage'
                 ON CONFLICT DO NOTHING",
                "DELETE FROM app_needs WHERE permission = 'invites.manage'",
            ] {
                sqlx::query(sql).execute(&mut *conn).await?;
            }
        }
        _ => unreachable!("no schema step {version}"),
    }
    Ok(())
}

/// The single-row `hub_theme` as step 41 reads it: package, sha256, preview,
/// preview mime, uploader, upload time.
type OldThemeRow = (
    Vec<u8>,
    String,
    Option<Vec<u8>>,
    Option<String>,
    String,
    i64,
);

/// Writes `hub_settings.created_at` (unix seconds) unless it is already there.
/// The value is the earliest positive timestamp among users, channels, roles,
/// invites and messages (messages are stored in milliseconds), or now when
/// none exists, so an old hub does not claim to be new.
pub async fn record_created_at(conn: &mut PgConnection) -> Result<()> {
    sqlx::query(
        "INSERT INTO hub_settings (key, value)
         SELECT 'created_at', COALESCE(
             (SELECT MIN(t)::BIGINT FROM (
                 SELECT MIN(first_seen_at) AS t FROM users WHERE first_seen_at > 0
                 UNION ALL SELECT MIN(created_at) FROM channels WHERE created_at > 0
                 UNION ALL SELECT MIN(created_at) FROM roles WHERE created_at > 0
                 UNION ALL SELECT MIN(created_at) FROM invites WHERE created_at > 0
                 UNION ALL SELECT MIN(created_at) / 1000 FROM messages WHERE created_at > 0
             ) AS earliest),
             EXTRACT(EPOCH FROM now())::BIGINT
         )::TEXT
         ON CONFLICT (key) DO NOTHING",
    )
    .execute(conn)
    .await?;
    Ok(())
}

/// One expired row per inline or forum attachment of `table`, name kept. Read
/// one row at a time: an inline attachment is base64 and a table of them does
/// not fit in memory. A column that does not parse is skipped, not fatal: the
/// hub wrote it, and a start that stops on one old row helps nobody.
/// `ts_divisor` turns the owner's timestamp into seconds.
async fn expire_inline(
    conn: &mut PgConnection,
    table: &str,
    owner_col: &str,
    ts_divisor: i64,
) -> Result<()> {
    let has_column: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.columns
                       WHERE table_schema = current_schema()
                         AND table_name = $1 AND column_name = 'attachments')",
    )
    .bind(table)
    .fetch_one(&mut *conn)
    .await?;
    if !has_column {
        return Ok(());
    }
    let channel_expr = if table == "post_replies" {
        "(SELECT p.channel_id FROM posts p WHERE p.id = t.post_id)"
    } else {
        "t.channel_id"
    };
    let author = match table {
        "messages" => "t.sender",
        _ => "t.author_pubkey",
    };
    let ids: Vec<String> = sqlx::query_scalar(&format!(
        "SELECT t.id FROM {table} t
         WHERE t.attachments IS NOT NULL AND t.attachments NOT IN ('', '[]')"
    ))
    .fetch_all(&mut *conn)
    .await?;
    let now = crate::auth::handlers::unix_timestamp();
    for id in ids {
        let (json, channel_id, uploader, created_at): (String, Option<String>, String, i64) =
            sqlx::query_as(&format!(
                "SELECT t.attachments, {channel_expr}, {author}, t.created_at
                 FROM {table} t WHERE t.id = $1"
            ))
            .bind(&id)
            .fetch_one(&mut *conn)
            .await?;
        let Some(channel_id) = channel_id else {
            continue;
        };
        let Ok(items) = serde_json::from_str::<Vec<serde_json::Value>>(&json) else {
            continue;
        };
        for (pos, item) in items.iter().enumerate() {
            let name = item
                .get("name")
                .and_then(|n| n.as_str())
                .filter(|n| !n.is_empty())
                .unwrap_or("file");
            sqlx::query(&format!(
                "INSERT INTO attachments
                    (id, name, uploader, channel_id, {owner_col}, position, created_at, expired_at)
                 VALUES ($1, $2, $3, $4, $5, $6, $7, $8)"
            ))
            .bind(uuid::Uuid::new_v4().to_string())
            .bind(name)
            .bind(&uploader)
            .bind(&channel_id)
            .bind(&id)
            .bind(pos as i32)
            .bind(created_at / ts_divisor)
            .bind(now)
            .execute(&mut *conn)
            .await?;
        }
    }
    Ok(())
}

/// The permissions every member starts with, granted once when the database is
/// created. Run on every start (as the baseline once did), it handed back any
/// of these an admin had revoked from @everyone at each restart.
///
/// `voice.join` here is the whole "nothing changes until someone denies it"
/// property of an independent voice gate.
async fn seed_everyone_defaults(pool: &PgPool) -> Result<()> {
    for perm in [
        MESSAGES_SEND,
        MESSAGES_READ,
        FORUM_POSTS_CREATE,
        EVENTS_CREATE,
        VOICE_JOIN,
        VOICE_SCREEN_SHARE,
        VOICE_CAMERA,
    ] {
        sqlx::query(
            "INSERT INTO role_permissions (role_id, permission) VALUES ('builtin-everyone', $1)
             ON CONFLICT (role_id, permission) DO NOTHING",
        )
        .bind(perm)
        .execute(pool)
        .await?;
    }
    Ok(())
}

async fn baseline(pool: &PgPool) -> Result<()> {
    // =======================================================================
    // Identity & sessions
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS users (
            public_key        TEXT PRIMARY KEY,
            display_name      TEXT,
            first_seen_at     BIGINT NOT NULL,
            last_seen_at      BIGINT NOT NULL DEFAULT 0,
            approval_status   TEXT NOT NULL DEFAULT 'approved',
            avatar             TEXT,
            master_pubkey     TEXT,
            is_webhook        BOOLEAN NOT NULL DEFAULT FALSE,
            lobby_status      TEXT NOT NULL DEFAULT 'none',
            lobby_entered_at  BIGINT,
            pow_level         BIGINT NOT NULL DEFAULT 0,
            presence_status    TEXT, -- away/dnd, NULL = plain online; survives reconnects
            presence_custom    TEXT,
            bio                TEXT, -- profile fields below: PATCH /me, empty string clears
            pronouns           TEXT,
            interests          TEXT, -- dormant: superseded by status_message + activities
            status_message     TEXT,
            activities         TEXT,
            accent_color       TEXT, -- #rrggbb, drives the profile banner with cover
            cover              TEXT,
            favorite_hubs      TEXT, -- JSON [{url,name,icon}]; show_hubs gates visibility
            show_hubs          BOOLEAN, -- NULL = false
            birthday           TEXT, -- MM-DD, never a year; validated in routes/me.rs
            name_color         TEXT, -- per-user override; hub name_color_mode picks the winner
            is_member          BOOLEAN NOT NULL DEFAULT FALSE -- the one answer to: is this identity in the community
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS sessions (
            token             TEXT PRIMARY KEY,
            public_key        TEXT NOT NULL REFERENCES users(public_key),
            created_at        BIGINT NOT NULL,
            expires_at        BIGINT,
            scope              TEXT NOT NULL DEFAULT 'member', -- 'member' | 'lobby' | 'mini_app'
            mini_app_channel_id TEXT, -- set only for scope='mini_app': bound channel + host
            mini_app_host    TEXT
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Hub configuration
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_settings (
            key   TEXT PRIMARY KEY,
            value TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    for (key, val) in [
        // Invite-first default (task #31): fresh hubs start invite_only so an
        // operator has to deliberately open the door. Templates that intend a
        // public/discovery-listed community opt OUT by setting
        // `"invite_only": "false"` explicitly in their `settings` block (see
        // bootstrap::apply_template) — this row only seeds the value when it
        // isn't already present (ON CONFLICT DO NOTHING below), so existing
        // hubs are never flipped retroactively.
        ("invite_only", "true"),
        // Code of the one-time, owner-granting invite minted on first boot
        // when the hub has no users yet (see routes::invites::
        // maybe_mint_first_boot_owner_invite). Empty until minted.
        ("first_boot_owner_invite_code", ""),
        ("min_security_level", "0"),
        ("require_approval", "false"),
        ("max_channel_depth", "0"),
        ("lobby_enabled", "1"),
        ("lobby_welcome_md", ""),
        ("challenge_mode", "off"),
        ("challenge_difficulty", "easy"),
        ("cert_auto_issue", "true"),
        ("cert_standing_days", "30"),
        ("cert_validity_days", "90"),
        ("cert_min_pow_level", "0"),
        ("cert_mode", "none"),
        ("cert_trusted_issuers", "[]"),
        ("cert_issuer_urls", "{}"),
        ("cert_require", "{}"),
        ("hub_tags", "[]"),
        ("hub_nsfw", "false"),
        ("banlist_sources", "[]"),
        ("bootstrapped_at", ""),
        // Does this hub publish its own /federation/banlist?
        ("publish_banlist", "false"),
    ] {
        sqlx::query(
            "INSERT INTO hub_settings (key, value) VALUES ($1, $2) ON CONFLICT (key) DO NOTHING",
        )
        .bind(key)
        .bind(val)
        .execute(pool)
        .await?;
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS invites (
            code       TEXT PRIMARY KEY,
            created_by TEXT NOT NULL,
            max_uses   BIGINT,
            uses       BIGINT NOT NULL DEFAULT 0,
            expires_at BIGINT,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Channels & messages
    // =======================================================================

    // is_temporary/owner_pubkey/spawner_name_template/empty_since support
    // join-to-create temporary voice channels (docs/docs/temp-voice-channels.md):
    // is_temporary + owner_pubkey mark a normal channel as a personal room
    // spawned by joining a channel_type='spawner' channel. spawner_name_template
    // lives on the spawner itself. empty_since is GC bookkeeping: stamped when a
    // temp room's voice roster drains to zero, cleared on rejoin, and swept by
    // temp_channel_worker once past the grace period.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channels (
            id                    TEXT PRIMARY KEY,
            name                  TEXT NOT NULL UNIQUE,
            created_by            TEXT NOT NULL REFERENCES users(public_key),
            parent_id             TEXT REFERENCES channels(id),
            is_category           BOOLEAN NOT NULL DEFAULT FALSE,
            display_order         BIGINT NOT NULL DEFAULT 0,
            description           TEXT,
            created_at            BIGINT NOT NULL,
            icon                  TEXT,
            color                 TEXT,
            custom_icon_svg       TEXT,
            min_talk_power        BIGINT NOT NULL DEFAULT 0,
            channel_type          TEXT NOT NULL DEFAULT 'text',
            retention_days        BIGINT,
            banner_url            TEXT,
            banner_file_id        TEXT,
            is_temporary          BOOLEAN NOT NULL DEFAULT FALSE,
            owner_pubkey          TEXT,
            spawner_name_template TEXT,
            empty_since           BIGINT,
            event_id           TEXT, -- squad room's originating event; nullable, no FK on purpose
            forum_require_tag  BOOLEAN NOT NULL DEFAULT FALSE, -- forum leaves only (forum.md 10.1)
            nsfw               BOOLEAN NOT NULL DEFAULT FALSE -- per-channel, distinct from the hub-wide flag
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_settings (
            channel_id     TEXT PRIMARY KEY REFERENCES channels(id),
            min_talk_power BIGINT NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS messages (
            id                TEXT PRIMARY KEY,
            channel_id        TEXT NOT NULL REFERENCES channels(id),
            sender            TEXT NOT NULL REFERENCES users(public_key),
            content           TEXT NOT NULL,
            created_at        BIGINT NOT NULL,
            edited_at         BIGINT,
            attachments       TEXT,
            reply_to          TEXT,
            visible_to_pubkey TEXT,
            embeds            TEXT,
            reply_count       BIGINT NOT NULL DEFAULT 0,
            game               TEXT -- launch card {entry_url,name,...}; needs apps.register
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_messages_channel_created
         ON messages(channel_id, created_at DESC)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_messages_reply_to
         ON messages(reply_to)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS message_reactions (
            message_id  TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            emoji       TEXT NOT NULL,
            user_key    TEXT NOT NULL REFERENCES users(public_key),
            created_at  BIGINT NOT NULL,
            PRIMARY KEY (message_id, emoji, user_key)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_reactions_message ON message_reactions(message_id)",
    )
    .execute(pool)
    .await?;

    // App components live on messages.components, next to embeds and game;
    // this table was written by component updates and read by nothing.
    sqlx::query("DROP TABLE IF EXISTS message_components")
        .execute(pool)
        .await?;
    sqlx::query("ALTER TABLE messages ADD COLUMN IF NOT EXISTS components TEXT")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_pins (
            channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            message_id TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            pinned_by  TEXT NOT NULL,
            pinned_at  BIGINT NOT NULL,
            PRIMARY KEY (channel_id, message_id)
        )",
    )
    .execute(pool)
    .await?;

    // Unread tracking.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_last_read (
            user_pubkey  TEXT NOT NULL,
            channel_id   TEXT NOT NULL,
            last_read_at BIGINT NOT NULL,
            PRIMARY KEY (user_pubkey, channel_id)
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Roles & permissions
    // =======================================================================

    // role_categories must exist before roles.category_id references it.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS role_categories (
            id         TEXT   PRIMARY KEY,
            name       TEXT   NOT NULL,
            color      TEXT,
            icon       TEXT,
            position   BIGINT NOT NULL DEFAULT 0,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // color/icon/category_id are role appearance + grouping — see
    // docs/docs/role-categories.md §2.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS roles (
            id                 TEXT PRIMARY KEY,
            name               TEXT NOT NULL UNIQUE,
            priority           BIGINT NOT NULL DEFAULT 0,
            display_separately BOOLEAN NOT NULL DEFAULT FALSE,
            created_at         BIGINT NOT NULL,
            talk_power         BIGINT NOT NULL DEFAULT 0,
            color              TEXT,
            icon               TEXT,
            category_id        TEXT REFERENCES role_categories(id) ON DELETE SET NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS role_permissions (
            role_id    TEXT NOT NULL REFERENCES roles(id),
            permission TEXT NOT NULL,
            PRIMARY KEY (role_id, permission)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS user_roles (
            user_public_key TEXT NOT NULL REFERENCES users(public_key),
            role_id         TEXT NOT NULL REFERENCES roles(id),
            assigned_at     BIGINT NOT NULL,
            PRIMARY KEY (user_public_key, role_id)
        )",
    )
    .execute(pool)
    .await?;

    // Membership is `users.is_member`; `builtin-everyone` is the floor every
    // member gets without a `user_roles` row. A database that predates the
    // column has no way to say who is a member except "holds any role", so
    // that is the backfill, and the now-implicit everyone rows go. Gated on
    // the column's absence so it runs once: a stranger handed a role later
    // must not be promoted to member by a restart.
    let has_member_col: bool = sqlx::query_scalar(
        "SELECT EXISTS(SELECT 1 FROM information_schema.columns
         WHERE table_schema = current_schema() AND table_name = 'users' AND column_name = 'is_member')",
    )
    .fetch_one(pool)
    .await?;
    if !has_member_col {
        let mut tx = pool.begin().await?;
        sqlx::query("ALTER TABLE users ADD COLUMN is_member BOOLEAN NOT NULL DEFAULT FALSE")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "UPDATE users SET is_member = TRUE
             WHERE EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_public_key = users.public_key)",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM user_roles WHERE role_id = 'builtin-everyone'")
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // The effective role set: explicit grants plus the everyone floor for
    // members. Read paths use this instead of `user_roles`; writes stay on
    // `user_roles`, which holds only what is added on top of the floor.
    sqlx::query(
        "CREATE OR REPLACE VIEW member_roles (user_public_key, role_id) AS
         SELECT user_public_key, role_id FROM user_roles
         UNION
         SELECT public_key, 'builtin-everyone' FROM users WHERE is_member",
    )
    .execute(pool)
    .await?;

    // Seed built-in roles
    sqlx::query(
        "INSERT INTO roles (id, name, priority, created_at) VALUES ('builtin-everyone', 'everyone', 0, 0)
         ON CONFLICT (id) DO NOTHING",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "INSERT INTO roles (id, name, priority, created_at) VALUES ('builtin-owner', 'Owner', 999999, 0)
         ON CONFLICT (id) DO NOTHING",
    )
    .execute(pool)
    .await?;

    // Role-based channel permission overwrites (Nested Channels §3). One row
    // per (channel, role, permission). Absence of a row = inherit. Depends on
    // both channels and roles, so it lives here rather than in the
    // channels/messages section above.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_permission_overwrites (
            channel_id   TEXT    NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            role_id      TEXT    NOT NULL REFERENCES roles(id)     ON DELETE CASCADE,
            permission   TEXT    NOT NULL,
            -- TRUE = allow, FALSE = deny. \"inherit\" is represented by NO ROW.
            allow        BOOLEAN NOT NULL,
            created_at   BIGINT  NOT NULL,
            PRIMARY KEY (channel_id, role_id, permission)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_cpo_channel
         ON channel_permission_overwrites(channel_id)",
    )
    .execute(pool)
    .await?;

    // Backfill: wherever a channel denies `read_messages`, deny `voice.join`
    // the same way.
    //
    // Before voice admission was its own question, hiding a channel *was*
    // closing it to voice — one deny did both. Splitting them without this
    // would quietly reopen every already-hidden channel on the first boot
    // after the upgrade: the deny row survives, `voice.join` is newly seeded
    // as allowed hub-wide, and the channel comes back listed and joinable.
    // permissions.md §6 argues the split is safe because the rebuild drops and
    // reseeds this table, but the rebuild is a later change than this one, so
    // that argument does not cover the gap between them.
    //
    // ON CONFLICT DO NOTHING makes re-running harmless in the case that
    // matters (an operator who has since set `voice.join` to allow keeps
    // their allow). It does not cover an operator who sets it back to
    // *inherit* on a channel that still denies read — the row is gone, so a
    // later migrate re-adds the deny. Narrow, and it needs a schema-version
    // marker to fix properly (the `db/version.rs` shape this file's header
    // already names); not worth one before 1.0.
    sqlx::query(
        "INSERT INTO channel_permission_overwrites (channel_id, role_id, permission, allow, created_at)
         SELECT channel_id, role_id, 'voice.join', FALSE, created_at
         FROM channel_permission_overwrites
         WHERE permission = 'messages.read' AND allow = FALSE
         ON CONFLICT DO NOTHING",
    )
    .execute(pool)
    .await?;

    // ── the catalogue rebuild ───────────────────────────────────────────
    //
    // The catalogue is rebuilt rather than mapped (permissions.md §6): there is
    // no old-to-new table and no dual-reading period, so every row written in
    // the previous spelling has to go. Anything left behind would be a
    // permission that renders in the roles UI, matches no check, and cannot be
    // removed by anyone who does not already know it is there.
    //
    // Alpha, and no promised upgrade path yet, which is what makes a delete
    // acceptable here rather than a migration: an operator's role *structure*
    // survives, its permission rows do not, and the hub says so on first boot.
    // The built-ins above are re-seeded on the same pass, so a hub is never
    // left with nobody able to read a channel.
    //
    // Idempotent by construction: after the first run there is nothing left
    // that is not in the catalogue, so it matches no rows.
    // Ids a numbered step turns into others: the steps run after this, so
    // dropping them here would lose the grant before it is converted.
    const CONVERTED_LATER: [&str; 1] = ["invites.manage"];
    let ids: Vec<String> = ALL_PERMISSIONS
        .iter()
        .chain(&CONVERTED_LATER)
        .map(|s| (*s).to_string())
        .collect();
    let dropped_roles = sqlx::query("DELETE FROM role_permissions WHERE permission <> ALL($1)")
        .bind(&ids)
        .execute(pool)
        .await?
        .rows_affected();
    let dropped_overwrites =
        sqlx::query("DELETE FROM channel_permission_overwrites WHERE permission <> ALL($1)")
            .bind(&ids)
            .execute(pool)
            .await?
            .rows_affected();
    if dropped_roles > 0 || dropped_overwrites > 0 {
        tracing::warn!(
            "permission catalogue rebuilt: dropped {dropped_roles} role and \
             {dropped_overwrites} channel-overwrite rows written in the old \
             spelling. Roles and channels are untouched; re-grant what your \
             custom roles carried from the new catalogue."
        );
    }

    // =======================================================================
    // Moderation
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS bans (
            target_public_key TEXT PRIMARY KEY REFERENCES users(public_key),
            banned_by         TEXT NOT NULL,
            reason            TEXT,
            -- NULL is a permanent ban, the same shape `mutes` already uses to
            -- tell a timeout from a permanent mute. Every read of this table
            -- has to carry the filter; a reader that forgets it enforces a ban
            -- that expired, which is worse than one that never applied.
            expires_at        BIGINT,
            created_at        BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS mutes (
            target_public_key TEXT PRIMARY KEY REFERENCES users(public_key),
            muted_by          TEXT NOT NULL,
            reason            TEXT,
            expires_at        BIGINT,
            created_at        BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_bans (
            channel_id        TEXT NOT NULL REFERENCES channels(id),
            target_public_key TEXT NOT NULL REFERENCES users(public_key),
            banned_by         TEXT NOT NULL,
            reason            TEXT,
            created_at        BIGINT NOT NULL,
            PRIMARY KEY (channel_id, target_public_key)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS voice_mutes (
            target_public_key TEXT PRIMARY KEY REFERENCES users(public_key),
            muted_by          TEXT NOT NULL,
            reason            TEXT,
            created_at        BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS channel_voice_mutes (
            channel_id TEXT   NOT NULL,
            pubkey     TEXT   NOT NULL,
            muted_by   TEXT   NOT NULL,
            muted_at   BIGINT NOT NULL,
            PRIMARY KEY (channel_id, pubkey)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS raise_hand_requests (
            id           TEXT   PRIMARY KEY,
            channel_id   TEXT   NOT NULL,
            pubkey       TEXT   NOT NULL,
            requested_at BIGINT NOT NULL,
            UNIQUE (channel_id, pubkey)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS message_reports (
            id              TEXT PRIMARY KEY,
            message_id      TEXT NOT NULL REFERENCES messages(id) ON DELETE CASCADE,
            reporter_pubkey TEXT NOT NULL REFERENCES users(public_key),
            reason          TEXT NOT NULL DEFAULT '',
            reported_at     BIGINT NOT NULL,
            status          TEXT NOT NULL DEFAULT 'pending',
            reviewed_by     TEXT,
            review_note     TEXT,
            UNIQUE(message_id, reporter_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS federated_bans (
            source_hub_pubkey    TEXT NOT NULL,
            target_master_pubkey TEXT NOT NULL,
            reason               TEXT,
            added_at             BIGINT NOT NULL,
            synced_at            BIGINT NOT NULL,
            PRIMARY KEY(source_hub_pubkey, target_master_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_federated_bans_target
         ON federated_bans(target_master_pubkey)",
    )
    .execute(pool)
    .await?;

    // Federated ban list admin tables (ME1).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS federated_ban_sources (
            url           TEXT PRIMARY KEY,
            policy        TEXT NOT NULL DEFAULT 'hard-reject',
            added_at      BIGINT NOT NULL,
            issuer_pubkey TEXT
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS federated_ban_overrides (
            target_pubkey TEXT PRIMARY KEY,
            override_type TEXT NOT NULL,
            reason        TEXT,
            created_at    BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Federation & alliances
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS peers (
            public_key TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            url        TEXT NOT NULL,
            added_at   BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS federated_channels (
            id              TEXT PRIMARY KEY,
            peer_public_key TEXT NOT NULL REFERENCES peers(public_key),
            remote_id       TEXT NOT NULL,
            name            TEXT NOT NULL,
            created_at      BIGINT NOT NULL,
            last_synced_at  BIGINT NOT NULL,
            UNIQUE(peer_public_key, remote_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS federated_messages (
            id             TEXT PRIMARY KEY,
            fed_channel_id TEXT NOT NULL REFERENCES federated_channels(id),
            remote_id      TEXT NOT NULL,
            sender         TEXT NOT NULL,
            content        TEXT NOT NULL,
            created_at     BIGINT NOT NULL,
            UNIQUE(fed_channel_id, remote_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliances (
            id         TEXT PRIMARY KEY,
            name       TEXT NOT NULL,
            created_by TEXT NOT NULL,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // Alliance invites are rows: random, expiring, spent on use. They used
    // to be a signature over the alliance id -- deterministic, so one token
    // per alliance, valid forever and impossible to revoke.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliance_invites (
            token       TEXT PRIMARY KEY,
            alliance_id TEXT NOT NULL REFERENCES alliances(id) ON DELETE CASCADE,
            created_at  BIGINT NOT NULL,
            expires_at  BIGINT NOT NULL,
            used_at     BIGINT
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliance_members (
            alliance_id    TEXT NOT NULL REFERENCES alliances(id),
            hub_public_key TEXT NOT NULL,
            hub_name       TEXT NOT NULL,
            hub_url        TEXT NOT NULL,
            joined_at      BIGINT NOT NULL,
            PRIMARY KEY (alliance_id, hub_public_key)
        )",
    )
    .execute(pool)
    .await?;

    // include_descendants: sharing a container channel (category) can include
    // its whole subtree with live semantics — descendants added later still
    // show up, because membership is computed at read time via a recursive
    // query rather than snapshotted into rows.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliance_shared_channels (
            alliance_id         TEXT NOT NULL REFERENCES alliances(id),
            channel_id          TEXT NOT NULL REFERENCES channels(id),
            shared_at           BIGINT NOT NULL,
            include_descendants BOOLEAN NOT NULL DEFAULT FALSE,
            PRIMARY KEY (alliance_id, channel_id)
        )",
    )
    .execute(pool)
    .await?;

    // Who, besides `alliances.manage`, may act on one alliance: inviting
    // another hub into it, sharing and unsharing a channel, the per-share
    // policies (decisions.md, "Alliance permissions: one hub permission plus a
    // per-alliance grant list"). A plain list rather than an allow/deny/inherit
    // axis: alliances are a handful and flat, so there is nothing for a cascade
    // to cascade through and "deny" has no baseline to subtract from. Local
    // roles only — nothing here crosses a hub boundary.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliance_managers (
            alliance_id TEXT   NOT NULL REFERENCES alliances(id) ON DELETE CASCADE,
            role_id     TEXT   NOT NULL REFERENCES roles(id)     ON DELETE CASCADE,
            granted_by  TEXT   NOT NULL,
            granted_at  BIGINT NOT NULL,
            PRIMARY KEY (alliance_id, role_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pending_alliance_invites (
            id                   TEXT PRIMARY KEY,
            alliance_id          TEXT NOT NULL,
            alliance_name        TEXT NOT NULL,
            from_hub_url         TEXT NOT NULL,
            from_hub_name        TEXT NOT NULL,
            from_hub_public_key  TEXT NOT NULL,
            invite_token         TEXT NOT NULL,
            created_at           BIGINT NOT NULL,
            message              TEXT
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Client apps
    // =======================================================================

    // Baseline reset, not an additive migration: the bot subsystem is gone
    // (decisions.md, "A bot is a client like any other"), and with it every
    // table that existed to tell one kind of client from another. What
    // survives is keyed on `users` and reachable by any identity holding
    // `apps.register`: a profile, its slash commands, its event
    // subscriptions, and the queue behind the polling transport.
    //
    // `bot_capability_grants` and `bot_channel_scope` do not survive.
    // Authority is the permission catalogue now — a second grant system
    // keyed on a pubkey was the bot distinction wearing a different name.
    //
    // Authorised explicitly for beta, which is the general rule here rather
    // than an exception carved out for this one statement (see the file
    // header). If you are reading it after 1.0, it should be gone, and
    // nothing new like it may be added. CASCADE because an already-migrated
    // database has foreign keys pointing at these from each other.
    for table in [
        "bot_event_queue",
        "bot_subscriptions",
        "bot_channel_scope",
        "bot_capability_grants",
        "bot_challenges",
        "bot_commands",
        "bot_profiles",
        "bot_slash_commands",
        "bots",
        "bot_tokens",
    ] {
        sqlx::query(&format!("DROP TABLE IF EXISTS {table} CASCADE"))
            .execute(pool)
            .await?;
    }

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS app_profiles (
            pubkey       TEXT PRIMARY KEY REFERENCES users(public_key) ON DELETE CASCADE,
            name         TEXT NOT NULL,
            avatar_url   TEXT,
            description  TEXT,
            webhook_url  TEXT,
            homepage_url TEXT,
            updated_at   BIGINT NOT NULL,
            mini_app_url       TEXT, -- self-declared via AppMeta or PUT /me/app/profile
            requires_camera    BOOLEAN NOT NULL DEFAULT FALSE,
            game               TEXT -- same GameLaunchCard shape as messages.game
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS app_commands (
            pubkey           TEXT NOT NULL,
            name             TEXT NOT NULL,
            description      TEXT NOT NULL,
            args             TEXT,
            scope            TEXT NOT NULL DEFAULT 'channel',
            privileged       BOOLEAN NOT NULL DEFAULT FALSE,
            cooldown_seconds BIGINT NOT NULL DEFAULT 3,
            PRIMARY KEY (pubkey, name)
        )",
    )
    .execute(pool)
    .await?;

    // channel_id = '' (empty string) = hub-scope subscription
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS app_subscriptions (
            app_pubkey TEXT NOT NULL,
            event_type TEXT NOT NULL,
            channel_id TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (app_pubkey, event_type, channel_id)
        )",
    )
    .execute(pool)
    .await?;

    // `GET /me/events` reads the audit log, as Resume does; this queue was
    // only ever written by tests.
    sqlx::query("DROP TABLE IF EXISTS app_event_queue")
        .execute(pool)
        .await?;

    // Admission challenges (anti-spam, `challenge_mode`). It was called
    // `bot_challenges` and never had anything to do with bots: it is the
    // puzzle a stranger answers on the way in.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS admission_challenges (
            id              TEXT PRIMARY KEY,
            pubkey          TEXT NOT NULL,
            kind            TEXT NOT NULL,
            expected_answer TEXT,
            created_at      BIGINT NOT NULL,
            expires_at      BIGINT NOT NULL,
            consumed_at     BIGINT
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_admission_challenges_pubkey
         ON admission_challenges(pubkey, expires_at)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS challenge_tokens (
            token       TEXT PRIMARY KEY,
            pubkey      TEXT NOT NULL,
            issued_at   BIGINT NOT NULL,
            expires_at  BIGINT NOT NULL,
            consumed_at BIGINT
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Webhooks
    // =======================================================================

    // Incoming webhooks (external service posting a message into a channel).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS webhooks (
            id                TEXT PRIMARY KEY,
            channel_id        TEXT NOT NULL REFERENCES channels(id),
            secret_token_hash TEXT NOT NULL,
            display_name      TEXT NOT NULL,
            avatar_url        TEXT,
            created_by_pubkey TEXT NOT NULL,
            rate_limit        BIGINT NOT NULL DEFAULT 5,
            active            BOOLEAN NOT NULL DEFAULT TRUE,
            created_at        BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // Outgoing webhooks (hub -> external URL push). Not to be confused with
    // the incoming `webhooks` table above.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS outgoing_webhooks (
            id                  TEXT    PRIMARY KEY,
            url                 TEXT    NOT NULL,
            display_name        TEXT,
            signing_key         TEXT    NOT NULL,
            created_by_pubkey   TEXT    NOT NULL,
            active              BOOLEAN NOT NULL DEFAULT TRUE,
            failure_count       BIGINT  NOT NULL DEFAULT 0,
            last_delivery_at    BIGINT,
            last_failure_at     BIGINT,
            created_at          BIGINT  NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // channel_id NULL (represented as '' sentinel, matching app_subscriptions
    // convention) = hub-scope subscription.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS outgoing_webhook_subscriptions (
            webhook_id  TEXT NOT NULL REFERENCES outgoing_webhooks(id) ON DELETE CASCADE,
            event_type  TEXT NOT NULL,
            channel_id  TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (webhook_id, event_type, channel_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS outgoing_webhook_deliveries (
            id              TEXT    PRIMARY KEY,
            webhook_id      TEXT    NOT NULL REFERENCES outgoing_webhooks(id) ON DELETE CASCADE,
            event_type      TEXT    NOT NULL,
            event_seq       BIGINT,
            attempted_at    BIGINT  NOT NULL,
            attempt_number  BIGINT  NOT NULL DEFAULT 1,
            status_code     BIGINT,
            success         BOOLEAN NOT NULL DEFAULT FALSE,
            error_msg       TEXT
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_owd_webhook ON outgoing_webhook_deliveries(webhook_id, attempted_at DESC)",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // DMs & E2E encryption
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS conversations (
            id         TEXT PRIMARY KEY,
            conv_type  TEXT NOT NULL DEFAULT 'dm',
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS conversation_members (
            conversation_id TEXT NOT NULL REFERENCES conversations(id),
            public_key      TEXT NOT NULL REFERENCES users(public_key),
            joined_at       BIGINT NOT NULL,
            hub_url         TEXT,
            PRIMARY KEY (conversation_id, public_key)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS friends (
            user_a       TEXT NOT NULL REFERENCES users(public_key),
            user_b       TEXT NOT NULL,
            status       TEXT NOT NULL DEFAULT 'pending',
            created_at   BIGINT NOT NULL,
            hub_url      TEXT,
            display_name TEXT,
            PRIMARY KEY (user_a, user_b)
        )",
    )
    .execute(pool)
    .await?;

    // content is nullable: encrypted messages store NULL here and use ciphertext_json.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dm_messages (
            id                  TEXT PRIMARY KEY,
            conversation_id     TEXT NOT NULL,
            sender              TEXT NOT NULL,
            content             TEXT,
            signature           TEXT,
            created_at          BIGINT NOT NULL,
            attachments         TEXT,
            is_encrypted        BOOLEAN NOT NULL DEFAULT FALSE,
            ciphertext_json     TEXT
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_dm_messages_conversation_created
         ON dm_messages(conversation_id, created_at)",
    )
    .execute(pool)
    .await?;

    // DM delivery queue
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dm_outbox (
            message_id        TEXT NOT NULL REFERENCES dm_messages(id),
            recipient_hub_url TEXT NOT NULL,
            attempts          BIGINT NOT NULL DEFAULT 0,
            next_attempt_at   BIGINT NOT NULL,
            last_error        TEXT,
            bounced_at        BIGINT,
            PRIMARY KEY (message_id, recipient_hub_url)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS dm_blocks (
            owner_pubkey   TEXT NOT NULL,
            blocked_pubkey TEXT NOT NULL,
            PRIMARY KEY (owner_pubkey, blocked_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Multi-device, recovery & certifications (identity infrastructure)
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS home_hub_designations (
            master_pubkey TEXT PRIMARY KEY,
            hubs_json     TEXT NOT NULL,
            issued_at     BIGINT NOT NULL,
            sequence      BIGINT NOT NULL,
            signature     TEXT NOT NULL,
            updated_at    BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // home_hub_url is used by the subkey revocation sync worker to discover
    // the issuing hub for each subkey cert.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS subkey_certs (
            master_pubkey      TEXT NOT NULL,
            subkey_pubkey      TEXT NOT NULL,
            device_label       TEXT NOT NULL,
            issued_at          BIGINT NOT NULL,
            not_after          BIGINT,
            fallback_hubs_json TEXT NOT NULL,
            signature          TEXT NOT NULL,
            registered_at      BIGINT NOT NULL,
            home_hub_url       TEXT NOT NULL DEFAULT '',
            PRIMARY KEY (master_pubkey, subkey_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS subkey_revocations (
            master_pubkey TEXT NOT NULL,
            subkey_pubkey TEXT NOT NULL,
            revoked_at    BIGINT NOT NULL,
            signature     TEXT NOT NULL,
            registered_at BIGINT NOT NULL,
            PRIMARY KEY (master_pubkey, subkey_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    // The subkey revocation worker fetches the whole list now; its cursor
    // table is gone.
    sqlx::query("DROP TABLE IF EXISTS subkey_revocation_sync")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS prefs_blobs (
            master_pubkey  TEXT PRIMARY KEY,
            blob_version   BIGINT NOT NULL,
            ciphertext_hex TEXT NOT NULL,
            signature      TEXT NOT NULL,
            updated_at     BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS pairing_offers (
            pairing_token   TEXT PRIMARY KEY,
            master_pubkey   TEXT NOT NULL,
            home_hubs_json  TEXT NOT NULL,
            issued_at       BIGINT NOT NULL,
            expires_at      BIGINT NOT NULL,
            offer_signature TEXT NOT NULL,
            state           TEXT NOT NULL DEFAULT 'pending',
            subkey_pubkey   TEXT,
            device_label    TEXT,
            claim_proof     TEXT,
            cert_json       TEXT,
            wrapped_key_hex TEXT,
            created_at      BIGINT NOT NULL,
            updated_at      BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS public_hub_profiles (
            pubkey       TEXT PRIMARY KEY,
            profile_json TEXT NOT NULL,
            updated_at   BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS cert_issuances (
            id             TEXT PRIMARY KEY,
            subject_pubkey TEXT NOT NULL,
            pow_level      BIGINT,
            member_since   BIGINT NOT NULL,
            issued_at      BIGINT NOT NULL,
            expires_at     BIGINT NOT NULL,
            revoked_at     BIGINT,
            standing       TEXT NOT NULL DEFAULT 'good',
            payload_json   TEXT NOT NULL,
            signature      TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_cert_issuances_subject
         ON cert_issuances(subject_pubkey, issued_at DESC)",
    )
    .execute(pool)
    .await?;

    // Badge federation.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS badge_offers (
            id              TEXT   PRIMARY KEY,
            from_hub_pubkey TEXT   NOT NULL,
            from_hub_url    TEXT   NOT NULL,
            label           TEXT   NOT NULL,
            note            TEXT,
            payload         TEXT   NOT NULL,
            signature       TEXT   NOT NULL,
            created_at      BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_badges (
            id            TEXT   PRIMARY KEY,
            issuer_pubkey TEXT   NOT NULL,
            issuer_url    TEXT   NOT NULL,
            label         TEXT   NOT NULL,
            payload       TEXT   NOT NULL,
            signature     TEXT   NOT NULL,
            accepted_at   BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS issued_badges (
            id                   TEXT   PRIMARY KEY,
            recipient_hub_url    TEXT   NOT NULL,
            recipient_hub_pubkey TEXT   NOT NULL,
            label                TEXT   NOT NULL,
            payload              TEXT   NOT NULL,
            signature            TEXT   NOT NULL,
            issued_at            BIGINT NOT NULL,
            expires_at           BIGINT,
            revoked_at           BIGINT
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // Misc content features
    // =======================================================================

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_icons (
            id          TEXT PRIMARY KEY,
            name        TEXT NOT NULL,
            svg_content TEXT NOT NULL,
            uploaded_by TEXT NOT NULL REFERENCES users(public_key),
            created_at  BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_emojis (
            id         TEXT PRIMARY KEY,
            name       TEXT NOT NULL UNIQUE,
            uploader   TEXT NOT NULL REFERENCES users(public_key),
            mime       TEXT NOT NULL,
            data_b64   TEXT NOT NULL,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // ---- Surveys / onboarding ----

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS surveys (
            id         TEXT PRIMARY KEY,
            enabled    BOOLEAN NOT NULL DEFAULT FALSE,
            updated_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS survey_questions (
            id            TEXT PRIMARY KEY,
            survey_id     TEXT NOT NULL REFERENCES surveys(id) ON DELETE CASCADE,
            prompt        TEXT NOT NULL,
            kind          TEXT NOT NULL,
            required      BOOLEAN NOT NULL DEFAULT TRUE,
            display_order BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS survey_choices (
            id            TEXT PRIMARY KEY,
            question_id   TEXT NOT NULL REFERENCES survey_questions(id) ON DELETE CASCADE,
            label         TEXT NOT NULL,
            display_order BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS survey_choice_roles (
            choice_id TEXT NOT NULL REFERENCES survey_choices(id) ON DELETE CASCADE,
            role_id   TEXT NOT NULL,
            PRIMARY KEY (choice_id, role_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS survey_responses (
            id           TEXT PRIMARY KEY,
            pubkey       TEXT NOT NULL,
            survey_id    TEXT NOT NULL,
            submitted_at BIGINT NOT NULL,
            UNIQUE(pubkey, survey_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS survey_answers (
            response_id TEXT NOT NULL REFERENCES survey_responses(id) ON DELETE CASCADE,
            question_id TEXT NOT NULL,
            choice_id   TEXT,
            text_answer TEXT,
            PRIMARY KEY (response_id, question_id)
        )",
    )
    .execute(pool)
    .await?;

    // ---- Forum posts ----

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS posts (
            id               TEXT PRIMARY KEY,
            channel_id       TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            author_pubkey    TEXT NOT NULL,
            title            TEXT NOT NULL,
            body             TEXT NOT NULL,
            created_at       BIGINT NOT NULL,
            edited_at        BIGINT,
            is_pinned        BOOLEAN NOT NULL DEFAULT FALSE,
            is_locked        BOOLEAN NOT NULL DEFAULT FALSE,
            reply_count      BIGINT NOT NULL DEFAULT 0,
            last_activity_at BIGINT NOT NULL,
            deleted_at       BIGINT,
            attachments      TEXT NOT NULL DEFAULT '[]',
            search_vector    tsvector GENERATED ALWAYS AS (
                to_tsvector('simple', title || ' ' || body)
            ) STORED,
            author_hub         TEXT -- origin hub pubkey for proxied writes; hub-asserted only
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_posts_channel_activity
         ON posts (channel_id, is_pinned DESC, last_activity_at DESC)",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_posts_author ON posts (author_pubkey)")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_posts_search_vector ON posts USING GIN(search_vector)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS post_replies (
            id            TEXT PRIMARY KEY,
            post_id       TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            author_pubkey TEXT NOT NULL,
            body          TEXT NOT NULL,
            created_at    BIGINT NOT NULL,
            edited_at     BIGINT,
            reply_to_id   TEXT REFERENCES post_replies(id) ON DELETE SET NULL,
            deleted_at    BIGINT,
            attachments   TEXT NOT NULL DEFAULT '[]',
            author_hub         TEXT -- origin hub pubkey for proxied writes; hub-asserted only
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_post_replies_post
         ON post_replies (post_id, created_at)",
    )
    .execute(pool)
    .await?;

    // Post tags (forum.md §10): admin-curated, channel-scoped labels for
    // filtering the forum post list. A definitions table plus a join table,
    // not a JSON column on `posts` -- tag CRUD must work independently of any
    // one post, and the join gives an indexed EXISTS filter plus FK cascade
    // (delete a tag -> assignments vanish, no app-side sweep) for free.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS forum_tags (
            id         TEXT PRIMARY KEY,
            channel_id TEXT NOT NULL REFERENCES channels(id) ON DELETE CASCADE,
            label      TEXT NOT NULL,
            color      TEXT,
            position   BIGINT NOT NULL DEFAULT 0,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_forum_tags_channel ON forum_tags(channel_id, position)",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS post_tags (
            post_id TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            tag_id  TEXT NOT NULL REFERENCES forum_tags(id) ON DELETE CASCADE,
            PRIMARY KEY (post_id, tag_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_post_tags_tag ON post_tags(tag_id)")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS post_reads (
            user_pubkey  TEXT NOT NULL,
            post_id      TEXT NOT NULL,
            read_at      BIGINT NOT NULL,
            PRIMARY KEY (user_pubkey, post_id)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_post_reads_post ON post_reads(post_id)")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS post_reactions (
            post_id    TEXT NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
            emoji      TEXT NOT NULL,
            user_key   TEXT NOT NULL REFERENCES users(public_key),
            created_at BIGINT NOT NULL,
            PRIMARY KEY (post_id, emoji, user_key)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_post_reactions_post ON post_reactions(post_id)")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS reply_reactions (
            reply_id   TEXT NOT NULL REFERENCES post_replies(id) ON DELETE CASCADE,
            emoji      TEXT NOT NULL,
            user_key   TEXT NOT NULL REFERENCES users(public_key),
            created_at BIGINT NOT NULL,
            PRIMARY KEY (reply_id, emoji, user_key)
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE INDEX IF NOT EXISTS idx_reply_reactions_reply ON reply_reactions(reply_id)",
    )
    .execute(pool)
    .await?;

    // ---- Events / calendar ----

    // reminder_minutes: NULL = no reminder configured. reminder_sent_at: NULL
    // = not yet sent (set once by the reminder worker). See docs/docs/events.md §3.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_events (
            id               TEXT PRIMARY KEY,
            channel_id       TEXT NOT NULL REFERENCES channels(id),
            creator_pubkey   TEXT NOT NULL REFERENCES users(public_key),
            title            TEXT NOT NULL,
            description      TEXT NOT NULL DEFAULT '',
            starts_at        BIGINT NOT NULL,
            ends_at          BIGINT,
            location         TEXT,
            created_at       BIGINT NOT NULL,
            reminder_minutes BIGINT,
            reminder_sent_at BIGINT,
            hub_wide           BOOLEAN NOT NULL DEFAULT FALSE, -- community-wide: bypasses the anchor's read gate
            propagate_to_children BOOLEAN NOT NULL DEFAULT FALSE -- fans cards out to descendants; one event row
        )",
    )
    .execute(pool)
    .await?;

    // Event role-slot sign-ups (events.md §2). Created before event_rsvps
    // since event_rsvps.slot_id references it.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS event_slots (
            id         TEXT   PRIMARY KEY,
            event_id   TEXT   NOT NULL REFERENCES hub_events(id) ON DELETE CASCADE,
            name       TEXT   NOT NULL,
            capacity   BIGINT,
            position   BIGINT NOT NULL DEFAULT 0,
            created_at BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_event_slots_event ON event_slots(event_id)")
        .execute(pool)
        .await?;

    // slot_id: optional role-slot claim on this RSVP (events.md §2).
    // `ON DELETE SET NULL` demotes claimants to a plain "going" RSVP instead
    // of losing their row when the slot itself is deleted.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS event_rsvps (
            event_id    TEXT NOT NULL REFERENCES hub_events(id) ON DELETE CASCADE,
            user_pubkey TEXT NOT NULL REFERENCES users(public_key),
            status      TEXT NOT NULL CHECK(status IN ('going','maybe','not_going')),
            slot_id     TEXT REFERENCES event_slots(id) ON DELETE SET NULL,
            PRIMARY KEY (event_id, user_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    // Queued voice-move assignments (events.md §7.3): a `voice_move` issued
    // to a member not currently in voice is persisted here and auto-applied
    // when they next join any voice channel while the event is active. The
    // (event_id, user_pubkey) PK makes re-issuing an UPSERT -- latest
    // assignment wins. Rows are pruned at event end by the reminder worker's
    // sweep (reminder_worker.rs); an event with no `ends_at` keeps its
    // assignments until the event row itself is deleted (ON DELETE CASCADE).
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS event_move_assignments (
            event_id           TEXT   NOT NULL REFERENCES hub_events(id) ON DELETE CASCADE,
            user_pubkey        TEXT   NOT NULL,
            target_channel_id  TEXT   NOT NULL REFERENCES channels(id)   ON DELETE CASCADE,
            assigned_by        TEXT   NOT NULL,
            created_at         BIGINT NOT NULL,
            PRIMARY KEY (event_id, user_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    // ---- Polls ----

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS polls (
            id             TEXT PRIMARY KEY,
            channel_id     TEXT NOT NULL REFERENCES channels(id),
            creator_pubkey TEXT NOT NULL,
            question       TEXT NOT NULL,
            options        TEXT NOT NULL,
            ends_at        BIGINT,
            max_choices    BIGINT NOT NULL DEFAULT 1,
            created_at     BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS poll_votes (
            poll_id     TEXT NOT NULL REFERENCES polls(id) ON DELETE CASCADE,
            user_pubkey TEXT NOT NULL REFERENCES users(public_key),
            option_ids  TEXT NOT NULL,
            PRIMARY KEY (poll_id, user_pubkey)
        )",
    )
    .execute(pool)
    .await?;

    // ---- Soundboard (soundboard.md §1) ----
    // Audio bytes live on disk under WAVVON_UPLOADS_DIR (same storage as
    // uploads.rs); this table is metadata only.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS soundboard_clips (
            id          TEXT   PRIMARY KEY,
            name        TEXT   NOT NULL,
            emoji       TEXT,
            uploader    TEXT   NOT NULL REFERENCES users(public_key),
            size_bytes  BIGINT NOT NULL,
            duration_ms BIGINT NOT NULL,
            created_at  BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // ---- Audit log ----

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_audit_seq (
            id  BIGINT PRIMARY KEY,
            seq BIGINT NOT NULL DEFAULT 0
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("INSERT INTO hub_audit_seq VALUES(1, 0) ON CONFLICT (id) DO NOTHING")
        .execute(pool)
        .await?;

    sqlx::query(
        "CREATE TABLE IF NOT EXISTS hub_audit_log (
            id            TEXT PRIMARY KEY,
            seq           BIGINT NOT NULL,
            event_type    TEXT NOT NULL,
            at            BIGINT NOT NULL,
            actor_pubkey  TEXT,
            target_pubkey TEXT,
            channel_id    TEXT,
            payload_json  TEXT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_seq ON hub_audit_log(seq)")
        .execute(pool)
        .await?;

    sqlx::query("CREATE INDEX IF NOT EXISTS idx_audit_event_type ON hub_audit_log(event_type)")
        .execute(pool)
        .await?;

    // =======================================================================
    // Additive migrations after the 2026-08-20 baseline
    // =======================================================================
    // The additive-only rule (see the file header): ALTER TABLE ADD COLUMN,
    // wrapped in `let _ =` so "already exists" errors are ignored.

    // Role-granting invites (task #34). NULL = a plain invite. When set, the
    // role is assigned to the joining user in addition to builtin-everyone --
    // see routes::invites::create_invite for the priority/admin guards and
    // auth::handlers::verify for the grant.
    //
    // This one cannot be folded into `CREATE TABLE invites`: it REFERENCES
    // `roles`, which this file creates *after* `invites`. Folding it would
    // make the create fail on a fresh database. Left as an ALTER on purpose.
    let _ = sqlx::query("ALTER TABLE bans ADD COLUMN expires_at BIGINT")
        .execute(pool)
        .await;

    let _ = sqlx::query("ALTER TABLE invites ADD COLUMN grant_role_id TEXT REFERENCES roles(id)")
        .execute(pool)
        .await;

    // Pubkey-bound invites (pubkey-bound-invites.md). NULL = a bearer code,
    // which is every invite that existed before this column. When set, only
    // the identity it names may redeem it, and redeeming it also satisfies
    // the admission challenge -- an admin naming one key is already the human
    // act the challenge asks about. See routes::invites::redeemable_by.
    let _ = sqlx::query("ALTER TABLE invites ADD COLUMN bound_pubkey TEXT")
        .execute(pool)
        .await;

    // Queued voice-move assignments fire when the event starts (events.md
    // §7.3), and this column is what makes that happen once: NULL = the
    // start-time sweep hasn't run for this event, set by the reminder worker
    // in the same pass that pushes the moves. Without it a worker that ticks
    // every 60s would re-push the same move for the whole event.
    let _ = sqlx::query("ALTER TABLE hub_events ADD COLUMN moves_applied_at BIGINT")
        .execute(pool)
        .await;

    // Mirror-forward between a recipient's home hubs (home-hub.md "DM
    // delivery", step 2). A queued copy has to be *remembered* as a copy: the
    // retry worker rebuilds the envelope from dm_messages, and rebuilding it
    // as an original would have the receiving hub fan out to its own peers.
    let _ = sqlx::query("ALTER TABLE dm_outbox ADD COLUMN mirror BOOLEAN NOT NULL DEFAULT FALSE")
        .execute(pool)
        .await;

    // Voice in alliance channels (alliances.md). Who is currently admitted to
    // one of this hub's shared voice rooms as a *visitor* — a member of an
    // allied hub, holding an `alliance_voice`-scoped session and no `users`
    // row at all. Deliberately not a user: no roles, no approval queue, no
    // presence in `/users`, nothing that could be mistaken for membership.
    //
    // `channel_id` is what makes a grant a ticket to one room rather than to
    // the hub: `voice_join` checks against it, so a visitor admitted for one
    // shared channel cannot walk into another.
    // The visit *is* the session, and that is not a shortcut — `sessions` has
    // `public_key REFERENCES users(public_key)`, so a row there for someone with
    // no `users` row is impossible, and the additive-only rule rightly forbids
    // dropping the constraint. Keeping visitor tokens here instead leaves
    // `sessions` meaning exactly what it has always meant (a member's session)
    // and makes "a visitor is not a member" structural rather than something a
    // loosened join has to remember.
    sqlx::query(
        "CREATE TABLE IF NOT EXISTS alliance_voice_visitors (
            subject_pubkey    TEXT PRIMARY KEY,
            token             TEXT NOT NULL UNIQUE,
            origin_hub_pubkey TEXT NOT NULL,
            origin_hub_url    TEXT NOT NULL,
            display_name      TEXT,
            channel_id        TEXT NOT NULL,
            admitted_at       BIGINT NOT NULL,
            expires_at        BIGINT NOT NULL
        )",
    )
    .execute(pool)
    .await?;

    // =======================================================================
    // One-time data cleanup
    // =======================================================================

    // Cleanup phantom zero-sender rows (H1). Runs last since it touches both
    // `users` and `messages`, which are defined far above; kept as a
    // best-effort statement (errors ignored) since it's not schema DDL.
    let _ = sqlx::query(
        "DELETE FROM users
         WHERE public_key = '00000000000000000000000000000000000000000000000000000000000000000000'
           AND NOT EXISTS (
               SELECT 1 FROM messages
               WHERE sender = '00000000000000000000000000000000000000000000000000000000000000000000'
           )",
    )
    .execute(pool)
    .await;

    // A federating peer used to be admitted as a full member: any key could
    // claim `is_hub` at `/auth/verify`, skip the invite gate, and land with
    // `is_member` and so the everyone floor. A peer is not a member now, so
    // un-admit the rows that were. Once only (the marker): a person admitted
    // later whose key also sits in `peers` must not be demoted by a restart.
    //
    // The criterion is "in `peers` and nothing a person acquires": no role
    // granted beyond the floor (which also spares the owner), no display name,
    // no master identity. A person who self-asserted `is_hub` and then did
    // anything a person does keeps membership; a peer that only ever
    // federated is demoted. Its existing sessions are re-scoped, since a
    // session minted as `member` would otherwise outlive the demotion.
    let first_run = sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('peer_membership_cleanup_v1', '1')
         ON CONFLICT (key) DO NOTHING",
    )
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    if first_run {
        let mut tx = pool.begin().await?;
        let demoted: Vec<String> = sqlx::query_scalar(
            "UPDATE users SET is_member = FALSE
             WHERE is_member
               AND public_key IN (SELECT public_key FROM peers)
               AND master_pubkey IS NULL
               AND COALESCE(display_name, '') = ''
               AND NOT EXISTS (SELECT 1 FROM user_roles ur WHERE ur.user_public_key = users.public_key)
             RETURNING public_key",
        )
        .fetch_all(&mut *tx)
        .await?;
        sqlx::query("UPDATE sessions SET scope = 'peer' WHERE public_key = ANY($1)")
            .bind(&demoted)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }

    // Two capability backfills used to follow, seeding the grant tables that
    // gated what a bot could do. Both tables are gone: a client's authority
    // is its roles, resolved through the permission catalogue like everyone
    // else's, so there is no per-pubkey grant left to seed.

    // Farm siblings were subscribed with the route already on the URL, and the
    // ban list worker appends it again, so every sibling list 404ed. A source
    // is a base URL; idempotent, so it simply finds nothing to do next time.
    sqlx::query(
        "UPDATE federated_ban_sources s
            SET url = left(s.url, length(s.url) - length('/federation/banlist'))
          WHERE s.url LIKE '%/federation/banlist'
            AND NOT EXISTS (
                SELECT 1 FROM federated_ban_sources o
                 WHERE o.url = left(s.url, length(s.url) - length('/federation/banlist'))
            )",
    )
    .execute(pool)
    .await?;

    // `messages.created_at` is in milliseconds, but poll, event, webhook,
    // app and welcome messages were stamped in seconds, so they sorted
    // before all history and were never unread (#114). Once per database:
    // a value below 1e11 is seconds -- as milliseconds it would be 1973.
    let first_run = sqlx::query(
        "INSERT INTO hub_settings (key, value) VALUES ('messages_created_at_ms_v1', '1')
         ON CONFLICT (key) DO NOTHING",
    )
    .execute(pool)
    .await?
    .rows_affected()
        == 1;
    if first_run {
        sqlx::query(
            "UPDATE messages SET created_at = created_at * 1000 WHERE created_at < 100000000000",
        )
        .execute(pool)
        .await?;
    }

    Ok(())
}
