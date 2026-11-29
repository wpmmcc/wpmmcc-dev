//! Production PostgreSQL dual-backend store (`0001_initial_postgres.sql`) using zero-OpenSSL `sqlx` (`tls-rustls-ring-webpki`).

use sqlx::PgPool;
use sqlx::postgres::PgPoolOptions;

use crate::CloudError;

pub const PG_INIT_SQL: &str = include_str!("../migrations/0001_initial_postgres.sql");

pub const EXPECTED_TABLES: &[&str] = &[
    "users",
    "sessions",
    "memberships",
    "relay_quotas",
    "relay_usage_events",
    "billing_orders",
    "templates",
    "template_grants",
    "template_invite_codes",
    "shared_projects",
    "shared_project_members",
];

#[derive(Clone)]
pub struct PgMirrorStore {
    pool: PgPool,
    masked_url: String,
}

impl PgMirrorStore {
    /// Connect to PostgreSQL (`postgres://` or `postgresql://`) with bounded pool size.
    pub async fn connect(database_url: &str) -> Result<Self, CloudError> {
        let trimmed = database_url.trim();
        if trimmed.is_empty() {
            return Err(CloudError::BadRequest(
                "PostgreSQL database_url 不能为空".to_string(),
            ));
        }
        let masked_url = mask_database_url(trimmed);
        let pool = PgPoolOptions::new()
            .max_connections(10)
            .connect(trimmed)
            .await
            .map_err(|e| {
                CloudError::Internal(format!("连接 PostgreSQL ({masked_url}) 失败: {e}"))
            })?;
        Ok(Self { pool, masked_url })
    }

    /// Execute idempotent DDL statements from `0001_initial_postgres.sql`.
    pub async fn init_schema(&self) -> Result<(), CloudError> {
        let _ = parse_pg_migration_statements(PG_INIT_SQL);
        sqlx::raw_sql(PG_INIT_SQL)
            .execute(&self.pool)
            .await
            .map_err(|e| CloudError::Internal(format!("执行 PostgreSQL DDL 失败: {e}")))?;
        Ok(())
    }

    /// Lightweight database connectivity probe (`SELECT 1`).
    pub async fn health_check(&self) -> Result<(), CloudError> {
        sqlx::query("SELECT 1")
            .execute(&self.pool)
            .await
            .map_err(|e| CloudError::Internal(format!("PostgreSQL 健康检查失败: {e}")))?;
        Ok(())
    }

    pub fn masked_url(&self) -> &str {
        &self.masked_url
    }

    pub fn pool(&self) -> &PgPool {
        &self.pool
    }
}

/// Mask credentials in `postgres://user:pass@host/db` -> `postgres://user:***@host/db`.
pub fn mask_database_url(raw: &str) -> String {
    let trimmed = raw.trim();
    let Some(scheme_pos) = trimmed.find("://") else {
        return "***".to_string();
    };
    let prefix = &trimmed[..scheme_pos + 3];
    let rest = &trimmed[scheme_pos + 3..];
    let Some(at_pos) = rest.rfind('@') else {
        return trimmed.to_string();
    };
    let userinfo = &rest[..at_pos];
    let host_and_path = &rest[at_pos + 1..];
    if let Some((user, _pass)) = userinfo.split_once(':') {
        format!("{prefix}{user}:***@{host_and_path}")
    } else {
        format!("{prefix}***@{host_and_path}")
    }
}

/// Split Postgres migration SQL into executable statements after stripping `--` line comments.
pub fn parse_pg_migration_statements(sql: &str) -> Vec<String> {
    let cleaned: String = sql
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with("--")
        })
        .collect::<Vec<_>>()
        .join("\n");

    cleaned
        .split(';')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

/// Offline parity validation checking that `0001_initial_postgres.sql` defines all core tables
/// and avoids SQLite-only `PRAGMA` statements.
pub fn validate_pg_schema_parity() -> Result<Vec<String>, String> {
    let upper = PG_INIT_SQL.to_ascii_uppercase();
    if upper.contains("PRAGMA ") {
        return Err("PostgreSQL 迁移文件不得包含 SQLite PRAGMA 语法".to_string());
    }
    let stmts = parse_pg_migration_statements(PG_INIT_SQL);
    if stmts.is_empty() {
        return Err("PostgreSQL 迁移文件未包含任何可执行 DDL".to_string());
    }

    let mut found = Vec::new();
    for table in EXPECTED_TABLES {
        let needle = format!("CREATE TABLE IF NOT EXISTS {table}");
        if !PG_INIT_SQL.contains(&needle) {
            return Err(format!("PostgreSQL 迁移缺少核心表 `{table}`"));
        }
        found.push((*table).to_string());
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masks_password_in_postgres_urls_safely() {
        assert_eq!(
            mask_database_url("postgres://wpmmcc:supersecret123@db.internal:5432/cloud?sslmode=require"),
            "postgres://wpmmcc:***@db.internal:5432/cloud?sslmode=require"
        );
        assert_eq!(
            mask_database_url("postgresql://readonly:p@ss:w0rd@127.0.0.1/prod"),
            "postgresql://readonly:***@127.0.0.1/prod"
        );
        assert_eq!(
            mask_database_url("postgres://127.0.0.1:5432/prod"),
            "postgres://127.0.0.1:5432/prod"
        );
        assert_eq!(mask_database_url("not-a-url"), "***");
    }

    #[test]
    fn validates_postgres_migration_schema_parity_offline() {
        let tables = validate_pg_schema_parity().expect("postgres parity check should pass");
        assert_eq!(tables.len(), EXPECTED_TABLES.len());
        let stmts = parse_pg_migration_statements(PG_INIT_SQL);
        assert!(
            stmts.len() >= EXPECTED_TABLES.len(),
            "expected at least {} DDL statements, got {}",
            EXPECTED_TABLES.len(),
            stmts.len()
        );
        assert!(!stmts.iter().any(|s| s.starts_with("--")));
    }
}
