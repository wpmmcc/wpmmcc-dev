//! Thread-safe WAL SQLite store and commercial constants matching `0001_initial_postgres.sql` + `0002_beta1_beta2_admin_audit.sql` + `0003_official_templates_and_versions.sql` + `0004_order_entitlement_batches.sql` + `0005_currency_partial_refund_and_backfill.sql` + `0006_legacy_order_links_currency_and_gdpr.sql` + `0007_billing_and_collab_hardening.sql` + `0008_reconcile_legacy_refund_grants.sql` + `0009_refund_attempt_id.sql`.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Duration, Utc};
use rusqlite::{Connection, OptionalExtension, params};
use uuid::Uuid;

use crate::CloudError;

static LEDGER_SEQ: AtomicU64 = AtomicU64::new(1);

/// Generate a strictly monotonically sortable ID (`{prefix}_{millis:013}_{seq:08}_{rand8}`)
/// so FIFO ordering by `(timestamp, id)` is deterministic even within the same millisecond.
pub fn next_ledger_id(prefix: &str) -> String {
    let millis = Utc::now().timestamp_millis().max(0) as u64;
    let seq = LEDGER_SEQ.fetch_add(1, Ordering::Relaxed);
    let rand8 = &Uuid::new_v4().simple().to_string()[..8];
    format!("{prefix}_{millis:013}_{seq:08}_{rand8}")
}

pub const ONE_TB_BYTES: i64 = 1_099_511_627_776;
pub const MAX_PUBLISHED_TEMPLATES: i64 = 100;
pub const MAX_SHARED_PROJECTS_PER_USER: i64 = 100;
pub const MAX_SHARED_PROJECTS_PER_ORG: i64 = 100;
pub const MAX_MEMBERS_PER_SHARED_PROJECT: i64 = 5;
pub const MAX_ACTIVE_DEVICES_PER_USER: i64 = 5;
pub const MAX_RELAY_BPS: u64 = 10_000_000;
pub const PRICE_MEMBERSHIP_CENTS: i64 = 1500;
pub const PRICE_TOPUP_1TB_CENTS: i64 = 300;
pub const PRICE_MEMBERSHIP_CNY_FEN: i64 = 10_800;
pub const PRICE_TOPUP_1TB_CNY_FEN: i64 = 2_200;
pub const OFFICIAL_SYSTEM_USER_ID: &str = "usr_official_system";
pub const OFFICIAL_SYSTEM_EMAIL: &str = "official@wpmmcc.dev";
pub const MIGRATION_0008_LEGACY_REFUND_V2: &str = "0008_reconcile_legacy_refund_grants_v2";
pub const DEFAULT_RELAY_ID: &str = "relay-default";
pub const DEFAULT_RELAY_RESERVATION_BYTES: u64 = 64 * 1024 * 1024;
pub const MAX_RELAY_RESERVATION_BYTES: u64 = 256 * 1024 * 1024;
pub const DEFAULT_RESERVATION_RECLAIM_GRACE_SECS: i64 = 60;
pub const DEFAULT_RELAY_TICKET_TTL_SECS: i64 = 600;
pub const MAX_INVITATIONS_PER_INVITER_PER_HOUR: u32 = 20;
pub const MAX_PENDING_INVITATIONS_PER_PROJECT: i64 = 50;
pub const MAX_PENDING_INVITATIONS_PER_INVITEE: i64 = 100;
pub const DEFAULT_GRANT_WEBHOOK_HMAC_SECRET: &str = "dev-grant-webhook-hmac-secret";

#[derive(Clone)]
pub struct CloudDb {
    pub conn: Arc<Mutex<Connection>>,
}

impl CloudDb {
    pub fn open(db_path: &Path) -> Result<Self, CloudError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut conn = Connection::open(db_path)?;
        init_schema(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, CloudError> {
        let mut conn = Connection::open_in_memory()?;
        init_schema(&mut conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }
}

pub fn is_user_active_paid_member(conn: &Connection, user_id: &str) -> Result<bool, CloudError> {
    let now = Utc::now().to_rfc3339();
    let exp: Option<String> = conn
        .query_row(
            "SELECT expires_at FROM memberships WHERE user_id = ?1 AND status = 'active'",
            params![user_id],
            |r| r.get(0),
        )
        .optional()?;
    Ok(exp.is_some_and(|ts| ts > now))
}

pub fn count_user_published_templates(conn: &Connection, user_id: &str) -> Result<i64, CloudError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM templates WHERE owner_user_id = ?1 AND status != 'deleted'",
        params![user_id],
        |r| r.get(0),
    )?;
    Ok(count)
}

pub fn count_user_shared_projects(conn: &Connection, user_id: &str) -> Result<i64, CloudError> {
    let count: i64 = conn.query_row(
        "SELECT COUNT(DISTINCT shared_project_id) FROM shared_project_members WHERE user_id = ?1",
        params![user_id],
        |r| r.get(0),
    )?;
    Ok(count)
}

fn ensure_sqlite_column(
    conn: &Connection,
    table: &str,
    column: &str,
    column_def: &str,
) -> Result<(), CloudError> {
    let pragma = format!("PRAGMA table_info({table})");
    let mut stmt = conn.prepare(&pragma)?;
    let existing = stmt
        .query_map([], |r| r.get::<_, String>(1))?
        .collect::<Result<Vec<_>, _>>()?;
    if !existing.iter().any(|c| c == column) {
        let alter = format!("ALTER TABLE {table} ADD COLUMN {column} {column_def}");
        conn.execute(&alter, [])?;
    }
    Ok(())
}

fn ensure_sqlite_invitations_allow_declined(conn: &mut Connection) -> Result<(), CloudError> {
    let table_sql: Option<String> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'shared_project_invitations'",
            [],
            |r| r.get(0),
        )
        .optional()?;
    let Some(sql) = table_sql else {
        return Ok(());
    };
    if sql.contains("'declined'") {
        return Ok(());
    }
    conn.execute_batch("PRAGMA foreign_keys = OFF;")?;
    let rebuild_res: Result<(), CloudError> = (|| {
        let tx = conn.transaction()?;
        tx.execute_batch(
            "CREATE TABLE shared_project_invitations_new (
                id TEXT PRIMARY KEY,
                shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
                inviter_user_id TEXT NOT NULL REFERENCES users(id),
                invitee_user_id TEXT NOT NULL REFERENCES users(id),
                invitee_email TEXT NOT NULL,
                token_hash TEXT NOT NULL UNIQUE,
                status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'declined', 'revoked', 'expired')),
                expires_at TEXT NOT NULL,
                created_at TEXT NOT NULL,
                responded_at TEXT
            );
            INSERT INTO shared_project_invitations_new
                (id, shared_project_id, inviter_user_id, invitee_user_id, invitee_email, token_hash, status, expires_at, created_at, responded_at)
            SELECT id, shared_project_id, inviter_user_id, invitee_user_id, invitee_email, token_hash, status, expires_at, created_at, responded_at
            FROM shared_project_invitations;
            DROP TABLE shared_project_invitations;
            ALTER TABLE shared_project_invitations_new RENAME TO shared_project_invitations;
            CREATE INDEX IF NOT EXISTS idx_shr_inv_project_status
                ON shared_project_invitations (shared_project_id, status, created_at DESC);
            CREATE INDEX IF NOT EXISTS idx_shr_inv_invitee_status
                ON shared_project_invitations (invitee_user_id, status, expires_at);",
        )?;
        tx.commit()?;
        Ok(())
    })();
    let _ = conn.execute_batch("PRAGMA foreign_keys = ON;");
    rebuild_res
}

fn init_schema(conn: &mut Connection) -> Result<(), CloudError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA foreign_keys = ON;

        CREATE TABLE IF NOT EXISTS cloud_schema_migrations (
            migration_id TEXT PRIMARY KEY,
            applied_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email_verified INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL DEFAULT 'active',
            role TEXT NOT NULL DEFAULT 'user',
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            device_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS email_verifications (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            email TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            verified_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_email_verifications_user ON email_verifications (user_id);

        CREATE TABLE IF NOT EXISTS password_resets (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            expires_at TEXT NOT NULL,
            used_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_password_resets_user ON password_resets (user_id);

        CREATE TABLE IF NOT EXISTS admin_audit_logs (
            id TEXT PRIMARY KEY,
            admin_actor TEXT NOT NULL,
            action TEXT NOT NULL,
            target_id TEXT NOT NULL,
            detail_json TEXT NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_admin_audit_logs_created ON admin_audit_logs (created_at);

        CREATE TABLE IF NOT EXISTS memberships (
            user_id TEXT PRIMARY KEY REFERENCES users(id),
            status TEXT NOT NULL,
            expires_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS relay_quotas (
            user_id TEXT PRIMARY KEY REFERENCES users(id),
            included_remaining_bytes INTEGER NOT NULL DEFAULT 0,
            topup_remaining_bytes INTEGER NOT NULL DEFAULT 0,
            total_used_bytes INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS relay_usage_events (
            event_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            shared_project_id TEXT NOT NULL,
            reservation_id TEXT,
            bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS relay_quota_reservations (
            reservation_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            relay_id TEXT NOT NULL,
            shared_project_id TEXT NOT NULL,
            reserved_bytes INTEGER NOT NULL,
            consumed_bytes INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL CHECK (status IN ('active', 'settled', 'expired', 'released')),
            expires_at INTEGER NOT NULL,
            claimed_instance_id TEXT,
            claimed_ledger_id TEXT,
            claimed_fencing_epoch INTEGER,
            claimed_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_relay_res_user_status
            ON relay_quota_reservations (user_id, status, expires_at);
        CREATE INDEX IF NOT EXISTS idx_relay_res_user_relay
            ON relay_quota_reservations (user_id, relay_id, status, expires_at);

        CREATE TABLE IF NOT EXISTS billing_orders (
            order_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            sku TEXT NOT NULL,
            amount_cents INTEGER NOT NULL,
            currency TEXT NOT NULL DEFAULT 'USD',
            refunded_amount_cents INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            provider TEXT NOT NULL DEFAULT 'stripe',
            checkout_url TEXT,
            qr_code_url TEXT,
            paid_at TEXT,
            refunded_at TEXT,
            provider_trade_no TEXT,
            refund_request_id TEXT,
            refund_channel_status TEXT,
            refund_provider_id TEXT,
            refund_attempt_id TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS billing_refund_events (
            refund_key TEXT PRIMARY KEY,
            order_id TEXT NOT NULL REFERENCES billing_orders(order_id),
            amount_cents INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_billing_refund_events_order
            ON billing_refund_events (order_id);

        CREATE TABLE IF NOT EXISTS membership_grants (
            grant_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            order_id TEXT UNIQUE,
            days INTEGER NOT NULL,
            included_bytes INTEGER NOT NULL,
            included_remaining_bytes INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            granted_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_membership_grants_user
            ON membership_grants (user_id, status, granted_at);

        CREATE TABLE IF NOT EXISTS quota_topup_batches (
            batch_id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            order_id TEXT UNIQUE,
            initial_bytes INTEGER NOT NULL,
            remaining_bytes INTEGER NOT NULL,
            consumed_bytes INTEGER NOT NULL DEFAULT 0,
            status TEXT NOT NULL,
            created_at TEXT NOT NULL,
            revoked_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_quota_topup_batches_user
            ON quota_topup_batches (user_id, status, created_at);

        CREATE TABLE IF NOT EXISTS templates (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL REFERENCES users(id),
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            profile TEXT NOT NULL,
            visibility TEXT NOT NULL,
            latest_version TEXT NOT NULL,
            status TEXT NOT NULL,
            file_path TEXT NOT NULL,
            package_sha256 TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            review_status TEXT NOT NULL DEFAULT 'approved',
            security_scan_json TEXT NOT NULL DEFAULT '{}',
            rejection_reason TEXT NOT NULL DEFAULT '',
            is_official INTEGER NOT NULL DEFAULT 0,
            primary_category TEXT NOT NULL DEFAULT 'general',
            category TEXT NOT NULL DEFAULT 'general',
            tags_json TEXT NOT NULL DEFAULT '[]',
            license TEXT NOT NULL DEFAULT 'MIT',
            upstream_url TEXT NOT NULL DEFAULT '',
            author_delist_prior_status TEXT,
            author_delist_prior_review_status TEXT,
            org_id TEXT,
            created_at TEXT NOT NULL,
            UNIQUE (owner_user_id, slug)
        );

        CREATE TABLE IF NOT EXISTS template_versions (
            id TEXT PRIMARY KEY,
            template_id TEXT NOT NULL REFERENCES templates(id),
            version TEXT NOT NULL,
            file_path TEXT NOT NULL,
            package_sha256 TEXT NOT NULL,
            changelog TEXT NOT NULL DEFAULT '',
            created_at TEXT NOT NULL,
            UNIQUE (template_id, version)
        );
        CREATE INDEX IF NOT EXISTS idx_template_versions_tpl ON template_versions (template_id, created_at DESC);

        CREATE TABLE IF NOT EXISTS template_grants (
            template_id TEXT NOT NULL REFERENCES templates(id),
            grantee_user_id TEXT NOT NULL REFERENCES users(id),
            grant_source TEXT NOT NULL,
            granted_at TEXT NOT NULL,
            revoked_at TEXT,
            PRIMARY KEY (template_id, grantee_user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_grants_user ON template_grants (grantee_user_id);

        CREATE TABLE IF NOT EXISTS template_invite_codes (
            code_hash TEXT PRIMARY KEY,
            template_id TEXT NOT NULL REFERENCES templates(id),
            max_uses INTEGER NOT NULL,
            used_count INTEGER NOT NULL DEFAULT 0,
            expires_at TEXT,
            disabled_at TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS organizations (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            owner_user_id TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS org_members (
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'member', 'guest')),
            joined_at TEXT NOT NULL,
            PRIMARY KEY (org_id, user_id)
        );
        CREATE INDEX IF NOT EXISTS idx_org_members_user ON org_members (user_id);

        CREATE TABLE IF NOT EXISTS org_invitations (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            inviter_user_id TEXT NOT NULL REFERENCES users(id),
            invitee_user_id TEXT NOT NULL REFERENCES users(id),
            invitee_email TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'member'
                CHECK (role IN ('admin', 'member', 'guest')),
            token_hash TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL
                CHECK (status IN ('pending', 'accepted', 'declined', 'revoked', 'expired')),
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            responded_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_org_inv_org_status
            ON org_invitations (org_id, status, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_org_inv_invitee_status
            ON org_invitations (invitee_user_id, status, expires_at);

        CREATE TABLE IF NOT EXISTS shared_projects (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            key_epoch INTEGER NOT NULL DEFAULT 1,
            org_id TEXT REFERENCES organizations(id),
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_shared_projects_org ON shared_projects (org_id);

        CREATE TABLE IF NOT EXISTS org_skills (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            slug TEXT NOT NULL,
            name TEXT NOT NULL,
            description TEXT NOT NULL DEFAULT '',
            version TEXT NOT NULL,
            package_sha256 TEXT NOT NULL,
            signature_b64 TEXT NOT NULL DEFAULT '',
            file_path TEXT NOT NULL,
            publisher_user_id TEXT NOT NULL REFERENCES users(id),
            status TEXT NOT NULL DEFAULT 'active'
                CHECK (status IN ('active', 'deleted')),
            created_at TEXT NOT NULL,
            UNIQUE (org_id, slug, version)
        );

        CREATE TABLE IF NOT EXISTS org_env_bindings (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            env_type TEXT NOT NULL
                CHECK (env_type IN ('postgres', 'redis', 'http', 'other')),
            connection_hint TEXT NOT NULL DEFAULT '',
            keyring_key_names_json TEXT NOT NULL DEFAULT '[]',
            created_by TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            UNIQUE (org_id, name)
        );

        CREATE TABLE IF NOT EXISTS org_remote_targets (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            name TEXT NOT NULL,
            host_hint TEXT NOT NULL DEFAULT '',
            broker_endpoint TEXT NOT NULL DEFAULT '',
            notes TEXT NOT NULL DEFAULT '',
            created_by TEXT NOT NULL REFERENCES users(id),
            created_at TEXT NOT NULL,
            UNIQUE (org_id, name)
        );

        CREATE TABLE IF NOT EXISTS org_p2p_expose_tickets (
            id TEXT PRIMARY KEY,
            org_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            shared_project_id TEXT NOT NULL REFERENCES shared_projects(id) ON DELETE CASCADE,
            service_name TEXT NOT NULL,
            created_by TEXT NOT NULL REFERENCES users(id),
            expires_at TEXT NOT NULL,
            revoked_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_org_p2p_expose_active
            ON org_p2p_expose_tickets (org_id, shared_project_id, expires_at);

        CREATE TABLE IF NOT EXISTS shared_project_members (
            shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL,
            node_id TEXT NOT NULL DEFAULT '',
            direct_addrs_json TEXT NOT NULL DEFAULT '[]',
            public_key_b64 TEXT,
            workspace_manifest_blake3 TEXT,
            last_seen_at TEXT,
            PRIMARY KEY (shared_project_id, user_id)
        );

        CREATE TABLE IF NOT EXISTS shared_project_invitations (
            id TEXT PRIMARY KEY,
            shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
            inviter_user_id TEXT NOT NULL REFERENCES users(id),
            invitee_user_id TEXT NOT NULL REFERENCES users(id),
            invitee_email TEXT NOT NULL,
            token_hash TEXT NOT NULL UNIQUE,
            status TEXT NOT NULL CHECK (status IN ('pending', 'accepted', 'declined', 'revoked', 'expired')),
            expires_at TEXT NOT NULL,
            created_at TEXT NOT NULL,
            responded_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_shr_inv_project_status
            ON shared_project_invitations (shared_project_id, status, created_at DESC);
        CREATE INDEX IF NOT EXISTS idx_shr_inv_invitee_status
            ON shared_project_invitations (invitee_user_id, status, expires_at);

        CREATE TABLE IF NOT EXISTS grant_webhook_nonces (
            nonce TEXT PRIMARY KEY,
            template_id TEXT NOT NULL,
            expires_at INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_grant_webhook_nonces_exp
            ON grant_webhook_nonces (expires_at);

        -- PUB-09-CDN: one-time CDN download nonces bound to acquire; revoke invalidates outstanding.
        CREATE TABLE IF NOT EXISTS cdn_download_nonces (
            nonce TEXT PRIMARY KEY,
            template_id TEXT NOT NULL,
            version TEXT NOT NULL,
            user_id TEXT NOT NULL DEFAULT '',
            expires_at INTEGER NOT NULL,
            created_at TEXT NOT NULL,
            consumed_at TEXT
        );
        CREATE INDEX IF NOT EXISTS idx_cdn_download_nonces_exp
            ON cdn_download_nonces (expires_at);
        CREATE INDEX IF NOT EXISTS idx_cdn_download_nonces_grant
            ON cdn_download_nonces (template_id, user_id);

        CREATE TABLE IF NOT EXISTS auth_exchange_codes (
            code_hash TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            code_challenge TEXT,
            manual_mode INTEGER NOT NULL DEFAULT 0,
            device_name TEXT NOT NULL DEFAULT '',
            expires_at TEXT NOT NULL,
            consumed_at TEXT,
            created_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_auth_exchange_codes_user
            ON auth_exchange_codes (user_id, expires_at);

        CREATE TABLE IF NOT EXISTS admin_users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL CHECK (role IN ('super_admin', 'billing_admin', 'template_reviewer')),
            totp_secret TEXT,
            status TEXT NOT NULL DEFAULT 'active' CHECK (status IN ('active', 'disabled')),
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS admin_sessions (
            token_hash TEXT PRIMARY KEY,
            admin_user_id TEXT NOT NULL REFERENCES admin_users(id),
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_admin_sessions_user
            ON admin_sessions (admin_user_id, expires_at);

        CREATE TABLE IF NOT EXISTS rate_limit_buckets (
            bucket_key TEXT PRIMARY KEY,
            window_start_ms INTEGER NOT NULL,
            current_count INTEGER NOT NULL DEFAULT 0,
            prev_count INTEGER NOT NULL DEFAULT 0,
            updated_at_ms INTEGER NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_rate_limit_buckets_updated
            ON rate_limit_buckets (updated_at_ms);

        CREATE TABLE IF NOT EXISTS email_outbox (
            id TEXT PRIMARY KEY,
            idempotency_key TEXT NOT NULL UNIQUE,
            user_id TEXT,
            to_email TEXT NOT NULL,
            from_email TEXT NOT NULL,
            subject TEXT NOT NULL,
            html_body TEXT NOT NULL,
            category TEXT NOT NULL,
            status TEXT NOT NULL CHECK (status IN ('pending', 'sent', 'failed')),
            attempt_count INTEGER NOT NULL DEFAULT 0,
            max_attempts INTEGER NOT NULL DEFAULT 5,
            next_attempt_at TEXT NOT NULL,
            last_error TEXT NOT NULL DEFAULT '',
            provider_message_id TEXT,
            sent_at TEXT,
            created_at TEXT NOT NULL,
            updated_at TEXT NOT NULL
        );
        CREATE INDEX IF NOT EXISTS idx_email_outbox_due
            ON email_outbox (status, next_attempt_at, created_at);
        ",
    )?;

    // Idempotently upgrade any pre-existing SQLite files created under 0001-0004 schemas.
    ensure_sqlite_column(conn, "users", "email_verified", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_sqlite_column(conn, "users", "status", "TEXT NOT NULL DEFAULT 'active'")?;
    ensure_sqlite_column(conn, "users", "role", "TEXT NOT NULL DEFAULT 'user'")?;

    ensure_sqlite_column(conn, "billing_orders", "currency", "TEXT NOT NULL DEFAULT 'USD'")?;
    ensure_sqlite_column(
        conn,
        "billing_orders",
        "refunded_amount_cents",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_sqlite_column(conn, "billing_orders", "provider", "TEXT NOT NULL DEFAULT 'stripe'")?;
    ensure_sqlite_column(conn, "billing_orders", "checkout_url", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "qr_code_url", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "paid_at", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "refunded_at", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "provider_trade_no", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "refund_request_id", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "refund_channel_status", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "refund_provider_id", "TEXT")?;
    ensure_sqlite_column(conn, "billing_orders", "refund_attempt_id", "TEXT")?;

    ensure_sqlite_column(conn, "membership_grants", "included_remaining_bytes", "INTEGER NOT NULL DEFAULT 0")?;

    ensure_sqlite_column(conn, "relay_usage_events", "reservation_id", "TEXT")?;
    ensure_sqlite_column(
        conn,
        "relay_quota_reservations",
        "claimed_instance_id",
        "TEXT",
    )?;
    ensure_sqlite_column(
        conn,
        "relay_quota_reservations",
        "claimed_ledger_id",
        "TEXT",
    )?;
    ensure_sqlite_column(
        conn,
        "relay_quota_reservations",
        "claimed_fencing_epoch",
        "INTEGER",
    )?;
    ensure_sqlite_column(conn, "relay_quota_reservations", "claimed_at", "TEXT")?;

    ensure_sqlite_invitations_allow_declined(conn)?;

    ensure_sqlite_column(conn, "shared_projects", "key_epoch", "INTEGER NOT NULL DEFAULT 1")?;
    ensure_sqlite_column(conn, "shared_projects", "org_id", "TEXT")?;
    ensure_sqlite_column(conn, "templates", "org_id", "TEXT")?;
    ensure_sqlite_column(conn, "shared_project_members", "public_key_b64", "TEXT")?;
    ensure_sqlite_column(
        conn,
        "shared_project_members",
        "workspace_manifest_blake3",
        "TEXT",
    )?;

    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_billing_orders_trade_no ON billing_orders (provider_trade_no);
         CREATE INDEX IF NOT EXISTS idx_billing_orders_refund_req ON billing_orders (refund_request_id);
         CREATE INDEX IF NOT EXISTS idx_billing_refund_events_order ON billing_refund_events (order_id);",
    )?;

    ensure_sqlite_column(conn, "templates", "review_status", "TEXT NOT NULL DEFAULT 'approved'")?;
    ensure_sqlite_column(conn, "templates", "security_scan_json", "TEXT NOT NULL DEFAULT '{}'")?;
    ensure_sqlite_column(conn, "templates", "rejection_reason", "TEXT NOT NULL DEFAULT ''")?;
    ensure_sqlite_column(conn, "templates", "is_official", "INTEGER NOT NULL DEFAULT 0")?;
    ensure_sqlite_column(conn, "templates", "primary_category", "TEXT NOT NULL DEFAULT 'general'")?;
    ensure_sqlite_column(conn, "templates", "category", "TEXT NOT NULL DEFAULT 'general'")?;
    ensure_sqlite_column(conn, "templates", "tags_json", "TEXT NOT NULL DEFAULT '[]'")?;
    ensure_sqlite_column(conn, "templates", "license", "TEXT NOT NULL DEFAULT 'MIT'")?;
    ensure_sqlite_column(conn, "templates", "upstream_url", "TEXT NOT NULL DEFAULT ''")?;
    // H05 / PUB-03 §4.3: author delist remembers prior status so relist cannot auto-approve.
    ensure_sqlite_column(conn, "templates", "author_delist_prior_status", "TEXT")?;
    ensure_sqlite_column(conn, "templates", "author_delist_prior_review_status", "TEXT")?;
    ensure_sqlite_column(conn, "template_invite_codes", "disabled_at", "TEXT")?;
    // PERF-02: create this only after legacy templates have acquired `is_official`.
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_templates_list_keyset
            ON templates (status, visibility, is_official, created_at DESC, id DESC);",
    )?;

    // Idempotently seed virtual system owner account for platform official templates.
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    conn.execute(
        "INSERT OR IGNORE INTO users (id, email, password_hash, email_verified, status, role, created_at)
         VALUES (?1, ?2, '!SYSTEM_LOCKED!', 1, 'system', 'admin', ?3)",
        params![OFFICIAL_SYSTEM_USER_ID, OFFICIAL_SYSTEM_EMAIL, now_str],
    )?;

    // R-10: Idempotently backfill legacy active memberships & top-up balances into order-level ledgers.
    backfill_legacy_entitlements_sqlite(conn, now)?;

    // 0006 parity: Idempotently repair legacy Alipay/WeChat order currency and link single-order legacy grants/batches to paid orders.
    repair_legacy_currency_and_order_links_sqlite(conn)?;

    // 0007 parity: Normalize legacy cumulative refund keys, unlink multi-order legacy grants/batches, and scrub deleted owner collab pubkeys.
    harden_billing_and_collab_sqlite(conn)?;

    // 0008 parity (Appendix R-10 / R4-16): One-shot safe reconciliation of historically corrupted
    // multi-order legacy refund grants/batches, guarded atomically by `cloud_schema_migrations`.
    {
        let tx = conn.transaction()?;
        let already_applied: bool = tx
            .query_row(
                "SELECT 1 FROM cloud_schema_migrations WHERE migration_id = ?1",
                params![MIGRATION_0008_LEGACY_REFUND_V2],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if !already_applied {
            reconcile_corrupted_legacy_refunds_sqlite(&tx, now)?;
            tx.execute(
                "INSERT INTO cloud_schema_migrations (migration_id, applied_at) VALUES (?1, ?2)",
                params![MIGRATION_0008_LEGACY_REFUND_V2, now_str],
            )?;
        }
        tx.commit()?;
    }

    Ok(())
}

/// 0006 parity: Idempotently repair legacy `alipay`/`wechat_pay` currency (`USD` -> `CNY`)
/// and link single-order `mgr_legacy_*` / `bat_legacy_*` rows with `order_id IS NULL`.
fn repair_legacy_currency_and_order_links_sqlite(conn: &Connection) -> Result<(), CloudError> {
    conn.execute(
        "UPDATE billing_orders
         SET currency = 'CNY'
         WHERE provider IN ('alipay', 'wechat_pay', 'wechat')
           AND currency = 'USD'",
        [],
    )?;

    conn.execute(
        "UPDATE membership_grants
         SET order_id = (
             SELECT o.order_id
             FROM billing_orders o
             WHERE o.user_id = membership_grants.user_id
               AND o.sku = 'membership_annual_15usd'
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM membership_grants g2 WHERE g2.order_id = o.order_id
               )
             ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
             LIMIT 1
         )
         WHERE grant_id LIKE 'mgr_legacy_%'
           AND order_id IS NULL
           AND (
               SELECT COUNT(*)
               FROM billing_orders o
               WHERE o.user_id = membership_grants.user_id
                 AND o.sku = 'membership_annual_15usd'
                 AND o.status IN ('paid', 'refund_pending')
                 AND NOT EXISTS (
                     SELECT 1 FROM membership_grants g2
                     WHERE g2.order_id = o.order_id
                       AND g2.grant_id NOT LIKE 'mgr_legacy_%'
                 )
           ) = 1",
        [],
    )?;

    conn.execute(
        "UPDATE quota_topup_batches
         SET order_id = (
             SELECT o.order_id
             FROM billing_orders o
             WHERE o.user_id = quota_topup_batches.user_id
               AND o.sku = 'relay_topup_1tb_3usd'
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM quota_topup_batches b2 WHERE b2.order_id = o.order_id
               )
             ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
             LIMIT 1
         )
         WHERE batch_id LIKE 'bat_legacy_%'
           AND order_id IS NULL
           AND initial_bytes <= ?1
           AND (
               SELECT COUNT(*)
               FROM billing_orders o
               WHERE o.user_id = quota_topup_batches.user_id
                 AND o.sku = 'relay_topup_1tb_3usd'
                 AND o.status IN ('paid', 'refund_pending')
                 AND NOT EXISTS (
                     SELECT 1 FROM quota_topup_batches b2
                     WHERE b2.order_id = o.order_id
                       AND b2.batch_id NOT LIKE 'bat_legacy_%'
                 )
           ) = 1",
        params![ONE_TB_BYTES],
    )?;

    Ok(())
}

/// 0007 parity: Normalize legacy unprefixed cumulative refund keys, unlink over-bound multi-order
/// legacy grants/batches, and idempotently scrub stale collab pubkeys for already-deleted owners.
fn harden_billing_and_collab_sqlite(conn: &Connection) -> Result<(), CloudError> {
    conn.execute(
        "DELETE FROM billing_refund_events
         WHERE (refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%')
           AND EXISTS (
               SELECT 1
               FROM billing_refund_events e2
               WHERE e2.refund_key = 'stripe_cum:' || billing_refund_events.refund_key
           )",
        [],
    )?;
    conn.execute(
        "UPDATE billing_refund_events
         SET refund_key = 'stripe_cum:' || refund_key
         WHERE refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%'",
        [],
    )?;

    conn.execute(
        "UPDATE membership_grants
         SET order_id = NULL
         WHERE grant_id LIKE 'mgr_legacy_%'
           AND order_id IS NOT NULL
           AND (
               SELECT COUNT(*)
               FROM billing_orders o
               WHERE o.user_id = membership_grants.user_id
                 AND o.sku = 'membership_annual_15usd'
                 AND o.status IN ('paid', 'refund_pending')
                 AND NOT EXISTS (
                     SELECT 1 FROM membership_grants g2
                     WHERE g2.order_id = o.order_id
                       AND g2.grant_id NOT LIKE 'mgr_legacy_%'
                 )
           ) > 1",
        [],
    )?;

    conn.execute(
        "UPDATE quota_topup_batches
         SET order_id = NULL
         WHERE batch_id LIKE 'bat_legacy_%'
           AND order_id IS NOT NULL
           AND (
               initial_bytes > ?1
               OR remaining_bytes > ?1
               OR (
                   SELECT COUNT(*)
                   FROM billing_orders o
                   WHERE o.user_id = quota_topup_batches.user_id
                     AND o.sku = 'relay_topup_1tb_3usd'
                     AND o.status IN ('paid', 'refund_pending')
                     AND NOT EXISTS (
                         SELECT 1 FROM quota_topup_batches b2
                         WHERE b2.order_id = o.order_id
                           AND b2.batch_id NOT LIKE 'bat_legacy_%'
                     )
               ) > 1
           )",
        params![ONE_TB_BYTES],
    )?;

    conn.execute(
        "UPDATE shared_projects
         SET key_epoch = key_epoch + 1
         WHERE id IN (
             SELECT spm.shared_project_id
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE u.status = 'deleted'
               AND (spm.public_key_b64 IS NOT NULL OR spm.node_id != '')
         )",
        [],
    )?;
    conn.execute(
        "UPDATE shared_project_members
         SET public_key_b64 = NULL,
             node_id = '',
             direct_addrs_json = '[]',
             workspace_manifest_blake3 = NULL
         WHERE user_id IN (SELECT id FROM users WHERE status = 'deleted')
           AND (public_key_b64 IS NOT NULL OR node_id != '')",
        [],
    )?;

    Ok(())
}

/// 0008 parity (Appendix R-10 / R4-16): Safe, non-destructive, one-shot reconciliation of
/// historically corrupted multi-order legacy membership grants (`mgr_legacy_*`) and top-up
/// batches (`bat_legacy_*`), including mixed accounts with newer non-legacy grants/batches.
/// Counts ONLY legacy orders (orders not linked to any non-legacy grant/batch), never inflates
/// valid active rows (such as 35d remaining or expired 10d rows), never revives consumed top-ups,
/// and aggregates across ALL active grants/batches when recomputing `memberships` and `relay_quotas`.
fn reconcile_corrupted_legacy_refunds_sqlite(
    tx: &rusqlite::Transaction<'_>,
    now: DateTime<Utc>,
) -> Result<(), CloudError> {
    struct LegacyGrantCandidate {
        grant_id: String,
        user_id: String,
        user_status: String,
        status: String,
        days: i64,
        included_bytes: i64,
        included_remaining_bytes: i64,
        granted_at: String,
        user_total_used_bytes: i64,
    }

    struct LegacyBatchCandidate {
        batch_id: String,
        user_id: String,
        user_status: String,
        status: String,
        initial_bytes: i64,
        remaining_bytes: i64,
        consumed_bytes: i64,
    }

    let now_str = now.to_rfc3339();

    // 1. Membership (`mgr_legacy_*`) reconciliation (supports mixed accounts!)
    let grant_candidates: Vec<LegacyGrantCandidate> = {
        let mut stmt = tx.prepare(
            "SELECT g.grant_id, g.user_id, u.status, g.status, g.days, g.included_bytes,
                    g.included_remaining_bytes, g.granted_at, COALESCE(q.total_used_bytes, 0)
             FROM membership_grants g
             JOIN users u ON u.id = g.user_id
             LEFT JOIN relay_quotas q ON q.user_id = g.user_id
             WHERE g.grant_id LIKE 'mgr_legacy_%'",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LegacyGrantCandidate {
                    grant_id: r.get(0)?,
                    user_id: r.get(1)?,
                    user_status: r.get(2)?,
                    status: r.get(3)?,
                    days: r.get(4)?,
                    included_bytes: r.get(5)?,
                    included_remaining_bytes: r.get(6)?,
                    granted_at: r.get(7)?,
                    user_total_used_bytes: r.get(8)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>();
        rows?
    };

    for g in grant_candidates {
        let legacy_refunded_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM billing_orders o
             WHERE o.user_id = ?1
               AND o.sku LIKE 'membership_annual%'
               AND o.status = 'refunded'
               AND NOT EXISTS (
                   SELECT 1 FROM membership_grants g2
                   WHERE g2.order_id = o.order_id
                     AND g2.grant_id NOT LIKE 'mgr_legacy_%'
               )",
            params![g.user_id],
            |r| r.get(0),
        )?;
        if legacy_refunded_cnt < 1 {
            continue;
        }

        let legacy_paid_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM billing_orders o
             WHERE o.user_id = ?1
               AND o.sku LIKE 'membership_annual%'
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM membership_grants g2
                   WHERE g2.order_id = o.order_id
                     AND g2.grant_id NOT LIKE 'mgr_legacy_%'
               )",
            params![g.user_id],
            |r| r.get(0),
        )?;

        if legacy_paid_cnt == 0 {
            if g.status == "active" {
                tx.execute(
                    "UPDATE membership_grants
                     SET status = 'revoked', included_remaining_bytes = 0, revoked_at = ?2
                     WHERE grant_id = ?1",
                    params![g.grant_id, now_str],
                )?;
                crate::billing::recompute_sqlite_membership_from_grants(tx, &g.user_id, now)?;
            }
            continue;
        }

        if g.user_status == "deleted" {
            continue;
        }

        let target_days = legacy_paid_cnt.saturating_mul(365);
        let target_bytes = legacy_paid_cnt.saturating_mul(ONE_TB_BYTES);
        let target_order_id: Option<String> = if legacy_paid_cnt == 1 {
            tx.query_row(
                "SELECT MAX(o.order_id)
                 FROM billing_orders o
                 WHERE o.user_id = ?1
                   AND o.sku LIKE 'membership_annual%'
                   AND o.status IN ('paid', 'refund_pending')
                   AND NOT EXISTS (
                       SELECT 1 FROM membership_grants g3
                       WHERE g3.order_id = o.order_id
                         AND g3.grant_id != ?2
                   )",
                params![g.user_id, g.grant_id],
                |r| r.get(0),
            )?
        } else {
            None
        };

        if g.status == "active" {
            // NEVER touch `g` when `g.status = 'active' AND g.days <= target_days`!
            // Only clamp downward when strictly under-deducted (`g.days > target_days`).
            if g.days > target_days {
                let new_inc_bytes = g.included_bytes.clamp(0, target_bytes);
                let new_inc_rem = g.included_remaining_bytes.clamp(0, target_bytes);
                tx.execute(
                    "UPDATE membership_grants
                     SET days = ?2,
                         included_bytes = ?3,
                         included_remaining_bytes = ?4,
                         order_id = ?5
                     WHERE grant_id = ?1",
                    params![
                        g.grant_id,
                        target_days,
                        new_inc_bytes,
                        new_inc_rem,
                        target_order_id
                    ],
                )?;
                crate::billing::recompute_sqlite_membership_from_grants(tx, &g.user_id, now)?;
            }
        } else if g.status == "revoked" {
            // Over-revoked bug ONLY: `g.days >= target_days` AND still unexpired after restoring.
            let granted_dt = DateTime::parse_from_rfc3339(&g.granted_at)
                .map(|d| d.with_timezone(&Utc))
                .ok();
            let still_unexpired = granted_dt
                .is_some_and(|dt| dt + Duration::days(target_days) > now);
            if g.days >= target_days && still_unexpired {
                let new_inc_rem = target_bytes
                    .saturating_sub(g.user_total_used_bytes.max(0))
                    .clamp(0, target_bytes);
                tx.execute(
                    "UPDATE membership_grants
                     SET status = 'active',
                         revoked_at = NULL,
                         days = ?2,
                         included_bytes = ?3,
                         included_remaining_bytes = ?4,
                         order_id = ?5
                     WHERE grant_id = ?1",
                    params![
                        g.grant_id,
                        target_days,
                        target_bytes,
                        new_inc_rem,
                        target_order_id
                    ],
                )?;
                crate::billing::recompute_sqlite_membership_from_grants(tx, &g.user_id, now)?;
            }
        }
    }

    // 2. Top-up (`bat_legacy_*`) reconciliation (supports mixed accounts!)
    let batch_candidates: Vec<LegacyBatchCandidate> = {
        let mut stmt = tx.prepare(
            "SELECT b.batch_id, b.user_id, u.status, b.status, b.initial_bytes,
                    b.remaining_bytes, COALESCE(b.consumed_bytes, 0)
             FROM quota_topup_batches b
             JOIN users u ON u.id = b.user_id
             WHERE b.batch_id LIKE 'bat_legacy_%'",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok(LegacyBatchCandidate {
                    batch_id: r.get(0)?,
                    user_id: r.get(1)?,
                    user_status: r.get(2)?,
                    status: r.get(3)?,
                    initial_bytes: r.get(4)?,
                    remaining_bytes: r.get(5)?,
                    consumed_bytes: r.get(6)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>();
        rows?
    };

    for b in batch_candidates {
        let legacy_refunded_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM billing_orders o
             WHERE o.user_id = ?1
               AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
               AND o.status = 'refunded'
               AND NOT EXISTS (
                   SELECT 1 FROM quota_topup_batches b2
                   WHERE b2.order_id = o.order_id
                     AND b2.batch_id NOT LIKE 'bat_legacy_%'
               )",
            params![b.user_id],
            |r| r.get(0),
        )?;
        if legacy_refunded_cnt < 1 {
            continue;
        }

        let legacy_paid_cnt: i64 = tx.query_row(
            "SELECT COUNT(*) FROM billing_orders o
             WHERE o.user_id = ?1
               AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM quota_topup_batches b2
                   WHERE b2.order_id = o.order_id
                     AND b2.batch_id NOT LIKE 'bat_legacy_%'
               )",
            params![b.user_id],
            |r| r.get(0),
        )?;

        let target_bytes = legacy_paid_cnt.saturating_mul(ONE_TB_BYTES);
        let max_entitled = target_bytes.saturating_sub(b.consumed_bytes.max(0)).max(0);

        if legacy_paid_cnt == 0 || max_entitled <= 0 {
            if b.status == "active" || b.remaining_bytes > 0 {
                tx.execute(
                    "UPDATE quota_topup_batches
                     SET status = 'revoked',
                         remaining_bytes = 0,
                         revoked_at = COALESCE(revoked_at, ?2)
                     WHERE batch_id = ?1",
                    params![b.batch_id, now_str],
                )?;
                crate::billing::recompute_sqlite_topup_from_batches(tx, &b.user_id, &now_str)?;
            }
            continue;
        }

        if b.user_status == "deleted" {
            continue;
        }

        let target_order_id: Option<String> = if legacy_paid_cnt == 1 {
            tx.query_row(
                "SELECT MAX(o.order_id)
                 FROM billing_orders o
                 WHERE o.user_id = ?1
                   AND (o.sku LIKE 'relay_topup_1tb%' OR o.sku LIKE 'relay_quota_1tb%')
                   AND o.status IN ('paid', 'refund_pending')
                   AND NOT EXISTS (
                       SELECT 1 FROM quota_topup_batches b3
                       WHERE b3.order_id = o.order_id
                         AND b3.batch_id != ?2
                   )",
                params![b.user_id, b.batch_id],
                |r| r.get(0),
            )?
        } else {
            None
        };

        if b.status == "active" {
            if b.initial_bytes > target_bytes || b.remaining_bytes > max_entitled {
                let new_init = b.initial_bytes.clamp(0, target_bytes);
                let new_rem = b.remaining_bytes.clamp(0, max_entitled);
                tx.execute(
                    "UPDATE quota_topup_batches
                     SET initial_bytes = ?2,
                         remaining_bytes = ?3,
                         order_id = ?4
                     WHERE batch_id = ?1",
                    params![b.batch_id, new_init, new_rem, target_order_id],
                )?;
                crate::billing::recompute_sqlite_topup_from_batches(tx, &b.user_id, &now_str)?;
            }
        } else if b.status == "revoked" && b.initial_bytes >= target_bytes {
            tx.execute(
                "UPDATE quota_topup_batches
                 SET status = 'active',
                     revoked_at = NULL,
                     initial_bytes = ?2,
                     remaining_bytes = ?3,
                     order_id = ?4
                 WHERE batch_id = ?1",
                params![b.batch_id, target_bytes, max_entitled, target_order_id],
            )?;
            crate::billing::recompute_sqlite_topup_from_batches(tx, &b.user_id, &now_str)?;
        }
    }

    Ok(())
}

/// R-10: Startup idempotent backfill for pre-0004 SQLite rows in `memberships` and `relay_quotas`.
fn backfill_legacy_entitlements_sqlite(
    conn: &Connection,
    now: DateTime<Utc>,
) -> Result<(), CloudError> {
    let now_str = now.to_rfc3339();

    let legacy_members: Vec<(String, String, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT m.user_id, m.expires_at, COALESCE(q.included_remaining_bytes, 0)
             FROM memberships m
             LEFT JOIN relay_quotas q ON q.user_id = m.user_id
             WHERE m.status = 'active'
               AND NOT EXISTS (
                   SELECT 1 FROM membership_grants g WHERE g.user_id = m.user_id
               )",
        )?;
        let rows = stmt
            .query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, i64>(2)?,
                ))
            })?
            .collect::<Result<Vec<_>, _>>();
        rows?
    };

    for (user_id, exp_str, inc_rem) in legacy_members {
        let Ok(exp_dt) = DateTime::parse_from_rfc3339(&exp_str).map(|d| d.with_timezone(&Utc))
        else {
            continue;
        };
        if exp_dt <= now {
            continue;
        }
        let secs = (exp_dt - now).num_seconds();
        let rem_days = ((secs + 86_399) / 86_400).max(1);
        let inc = inc_rem.max(0);
        let grant_id = format!("mgr_legacy_{user_id}");
        let eligible_orders: i64 = conn.query_row(
            "SELECT COUNT(*)
             FROM billing_orders o
             WHERE o.user_id = ?1
               AND o.sku = 'membership_annual_15usd'
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM membership_grants g2
                   WHERE g2.order_id = o.order_id
                     AND g2.grant_id NOT LIKE 'mgr_legacy_%'
               )",
            params![user_id],
            |r| r.get(0),
        )?;
        let linked_order_id: Option<String> = if rem_days <= 365 && eligible_orders == 1 {
            conn.query_row(
                "SELECT o.order_id
                 FROM billing_orders o
                 WHERE o.user_id = ?1
                   AND o.sku = 'membership_annual_15usd'
                   AND o.status IN ('paid', 'refund_pending')
                   AND NOT EXISTS (
                       SELECT 1 FROM membership_grants g2 WHERE g2.order_id = o.order_id
                   )
                 ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
                 LIMIT 1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        conn.execute(
            "INSERT OR IGNORE INTO membership_grants
             (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?5, 'active', ?6, NULL)",
            params![grant_id, user_id, linked_order_id, rem_days, inc, now_str],
        )?;
    }

    let legacy_topups: Vec<(String, i64)> = {
        let mut stmt = conn.prepare(
            "SELECT q.user_id, q.topup_remaining_bytes
             FROM relay_quotas q
             WHERE q.topup_remaining_bytes > 0
               AND NOT EXISTS (
                   SELECT 1 FROM quota_topup_batches b WHERE b.user_id = q.user_id
               )",
        )?;
        let rows = stmt
            .query_map([], |r| Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?)))?
            .collect::<Result<Vec<_>, _>>();
        rows?
    };

    for (user_id, topup_rem) in legacy_topups {
        let batch_id = format!("bat_legacy_{user_id}");
        let eligible_orders: i64 = conn.query_row(
            "SELECT COUNT(*)
             FROM billing_orders o
             WHERE o.user_id = ?1
               AND o.sku = 'relay_topup_1tb_3usd'
               AND o.status IN ('paid', 'refund_pending')
               AND NOT EXISTS (
                   SELECT 1 FROM quota_topup_batches b2
                   WHERE b2.order_id = o.order_id
                     AND b2.batch_id NOT LIKE 'bat_legacy_%'
               )",
            params![user_id],
            |r| r.get(0),
        )?;
        let linked_order_id: Option<String> = if topup_rem <= ONE_TB_BYTES && eligible_orders == 1 {
            conn.query_row(
                "SELECT o.order_id
                 FROM billing_orders o
                 WHERE o.user_id = ?1
                   AND o.sku = 'relay_topup_1tb_3usd'
                   AND o.status IN ('paid', 'refund_pending')
                   AND NOT EXISTS (
                       SELECT 1 FROM quota_topup_batches b2 WHERE b2.order_id = o.order_id
                   )
                 ORDER BY COALESCE(o.paid_at, o.created_at) DESC, o.order_id DESC
                 LIMIT 1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?
        } else {
            None
        };
        conn.execute(
            "INSERT OR IGNORE INTO quota_topup_batches
             (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
             VALUES (?1, ?2, ?3, ?4, ?4, 0, 'active', ?5, NULL)",
            params![batch_id, user_id, linked_order_id, topup_rem, now_str],
        )?;
    }

    Ok(())
}
