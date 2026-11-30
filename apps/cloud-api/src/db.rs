//! Thread-safe WAL SQLite store and commercial constants matching `0001_initial_postgres.sql` + `0002_beta1_beta2_admin_audit.sql` + `0003_official_templates_and_versions.sql` + `0004_order_entitlement_batches.sql` + `0005_currency_partial_refund_and_backfill.sql` + `0006_legacy_order_links_currency_and_gdpr.sql` + `0007_billing_and_collab_hardening.sql`.

use std::fs;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use chrono::{DateTime, Utc};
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
pub const MAX_MEMBERS_PER_SHARED_PROJECT: i64 = 5;
pub const MAX_ACTIVE_DEVICES_PER_USER: i64 = 5;
pub const MAX_RELAY_BPS: u64 = 10_000_000;
pub const PRICE_MEMBERSHIP_CENTS: i64 = 1500;
pub const PRICE_TOPUP_1TB_CENTS: i64 = 300;
pub const PRICE_MEMBERSHIP_CNY_FEN: i64 = 10_800;
pub const PRICE_TOPUP_1TB_CNY_FEN: i64 = 2_200;
pub const OFFICIAL_SYSTEM_USER_ID: &str = "usr_official_system";
pub const OFFICIAL_SYSTEM_EMAIL: &str = "official@wpmmcc.dev";

#[derive(Clone)]
pub struct CloudDb {
    pub conn: Arc<Mutex<Connection>>,
}

impl CloudDb {
    pub fn open(db_path: &Path) -> Result<Self, CloudError> {
        if let Some(parent) = db_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let conn = Connection::open(db_path)?;
        init_schema(&conn)?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }

    pub fn open_in_memory() -> Result<Self, CloudError> {
        let conn = Connection::open_in_memory()?;
        init_schema(&conn)?;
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

fn init_schema(conn: &Connection) -> Result<(), CloudError> {
    conn.execute_batch(
        "
        PRAGMA journal_mode = WAL;
        PRAGMA synchronous = NORMAL;
        PRAGMA busy_timeout = 5000;
        PRAGMA foreign_keys = ON;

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
            bytes INTEGER NOT NULL,
            created_at TEXT NOT NULL
        );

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
            category TEXT NOT NULL DEFAULT 'general',
            tags_json TEXT NOT NULL DEFAULT '[]',
            license TEXT NOT NULL DEFAULT 'MIT',
            upstream_url TEXT NOT NULL DEFAULT '',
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
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS shared_projects (
            id TEXT PRIMARY KEY,
            owner_user_id TEXT NOT NULL REFERENCES users(id),
            name TEXT NOT NULL,
            key_epoch INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );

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

    ensure_sqlite_column(conn, "membership_grants", "included_remaining_bytes", "INTEGER NOT NULL DEFAULT 0")?;

    ensure_sqlite_column(conn, "shared_projects", "key_epoch", "INTEGER NOT NULL DEFAULT 1")?;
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
    ensure_sqlite_column(conn, "templates", "category", "TEXT NOT NULL DEFAULT 'general'")?;
    ensure_sqlite_column(conn, "templates", "tags_json", "TEXT NOT NULL DEFAULT '[]'")?;
    ensure_sqlite_column(conn, "templates", "license", "TEXT NOT NULL DEFAULT 'MIT'")?;
    ensure_sqlite_column(conn, "templates", "upstream_url", "TEXT NOT NULL DEFAULT ''")?;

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
