//! Thread-safe WAL SQLite store and commercial constants matching `0001_initial_postgres.sql`.

use std::fs;
use std::path::Path;
use std::sync::{Arc, Mutex};

use chrono::Utc;
use rusqlite::{Connection, OptionalExtension, params};

use crate::CloudError;

pub const ONE_TB_BYTES: i64 = 1_099_511_627_776;
pub const MAX_PUBLISHED_TEMPLATES: i64 = 100;
pub const MAX_SHARED_PROJECTS_PER_USER: i64 = 100;
pub const MAX_MEMBERS_PER_SHARED_PROJECT: i64 = 5;
pub const MAX_ACTIVE_DEVICES_PER_USER: i64 = 5;
pub const MAX_RELAY_BPS: u64 = 10_000_000;
pub const PRICE_MEMBERSHIP_CENTS: i64 = 1500;
pub const PRICE_TOPUP_1TB_CENTS: i64 = 300;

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
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS sessions (
            token TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id),
            device_id TEXT NOT NULL,
            created_at TEXT NOT NULL,
            expires_at TEXT NOT NULL
        );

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
            status TEXT NOT NULL,
            created_at TEXT NOT NULL
        );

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
            description TEXT NOT NULL,
            created_at TEXT NOT NULL,
            UNIQUE (owner_user_id, slug)
        );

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
            created_at TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS shared_project_members (
            shared_project_id TEXT NOT NULL REFERENCES shared_projects(id),
            user_id TEXT NOT NULL REFERENCES users(id),
            role TEXT NOT NULL,
            node_id TEXT NOT NULL DEFAULT '',
            direct_addrs_json TEXT NOT NULL DEFAULT '[]',
            last_seen_at TEXT,
            PRIMARY KEY (shared_project_id, user_id)
        );
        ",
    )?;
    Ok(())
}
