//! Production PostgreSQL dual-backend store (`0001_initial_postgres.sql` + `0002_beta1_beta2_admin_audit.sql` + `0003_official_templates_and_versions.sql` + `0004_order_entitlement_batches.sql` + `0005_currency_partial_refund_and_backfill.sql` + `0006_legacy_order_links_currency_and_gdpr.sql` + `0007_billing_and_collab_hardening.sql` + `0008_reconcile_legacy_refund_grants.sql` + `0009_refund_attempt_id.sql`)
//! using zero-OpenSSL `sqlx` (`tls-rustls-ring-webpki`).

use std::collections::{BTreeMap, BTreeSet};

use chrono::{DateTime, Duration, Utc};
use sqlx::postgres::PgPoolOptions;
use sqlx::{PgPool, Postgres, Row, Transaction};
use uuid::Uuid;

use crate::{
    CloudError,
    admin::{
        AdminAccountItem, AdminAuditLogItem, AdminOverview, AdminTemplateItem, AdminUserItem,
        BeginRefundAttemptOutcome, MarkRefundPendingOutcome,
    },
    auth::{
        AuthedUser, DesktopExchangeSessionResult, EmailOutboxAdminItem, EmailOutboxRecord,
        EmailOutboxStatusCounts, MeQuotaData, SessionInfo, build_desktop_device_id,
        verify_pkce_s256_verifier,
    },
    billing::{
        MembershipGrantWindowInput, OrderRecord, RelayUsageItem, UserRelayBalance,
        compute_chained_membership_windows, select_active_membership_window,
    },
    collab::{
        AcceptInvitationResult, CreatedInvitationResult, DeclineInvitationResult, PeerEntry,
        RelayReservationClaimResult, ReservedRelayTicketGrant, SharedProjectInvitationItem,
        SharedProjectMemberItem,
    },
    db::{
        DEFAULT_RELAY_RESERVATION_BYTES, MAX_ACTIVE_DEVICES_PER_USER,
        MAX_MEMBERS_PER_SHARED_PROJECT, MAX_PENDING_INVITATIONS_PER_INVITEE,
        MAX_PENDING_INVITATIONS_PER_PROJECT, MAX_PUBLISHED_TEMPLATES, MAX_RELAY_RESERVATION_BYTES,
        MAX_SHARED_PROJECTS_PER_USER, MIGRATION_0008_LEGACY_REFUND_V2, ONE_TB_BYTES,
        next_ledger_id,
    },
    templates::{
        NewTemplateRecord, NewTemplateVersionRecord, PromoteGrayVersionResult, TemplateCatalogItem,
        TemplateListFilters, TemplateVersionTarget, ensure_semver_not_downgrade,
        semver_without_build,
    },
};

pub const PG_INIT_SQL: &str = include_str!("../migrations/0001_initial_postgres.sql");
pub const PG_MIGRATION_0002: &str = include_str!("../migrations/0002_beta1_beta2_admin_audit.sql");
pub const PG_MIGRATION_0003: &str =
    include_str!("../migrations/0003_official_templates_and_versions.sql");
pub const PG_MIGRATION_0004: &str =
    include_str!("../migrations/0004_order_entitlement_batches.sql");
pub const PG_MIGRATION_0005: &str =
    include_str!("../migrations/0005_currency_partial_refund_and_backfill.sql");
pub const PG_MIGRATION_0006: &str =
    include_str!("../migrations/0006_legacy_order_links_currency_and_gdpr.sql");
pub const PG_MIGRATION_0007: &str =
    include_str!("../migrations/0007_billing_and_collab_hardening.sql");
pub const PG_MIGRATION_0008: &str =
    include_str!("../migrations/0008_reconcile_legacy_refund_grants.sql");
pub const PG_MIGRATION_0009: &str =
    include_str!("../migrations/0009_refund_attempt_id.sql");
pub const PG_MIGRATION_0010: &str =
    include_str!("../migrations/0010_relay_quota_reservations.sql");
pub const PG_MIGRATION_0011: &str =
    include_str!("../migrations/0011_stage3_cloud_ops_extensions.sql");
pub const PG_MIGRATION_0012: &str =
    include_str!("../migrations/0012_relay_reservation_instance_claim.sql");
pub const PG_MIGRATION_0013: &str =
    include_str!("../migrations/0013_security_collab_and_relay_fencing.sql");
pub const PG_MIGRATION_0014: &str =
    include_str!("../migrations/0014_template_two_tier_categories.sql");
pub const PG_MIGRATION_0015: &str =
    include_str!("../migrations/0015_author_delist_prior_status.sql");
pub const PG_MIGRATION_0016: &str =
    include_str!("../migrations/0016_stab06_banned_and_max_uses.sql");
pub const PG_MIGRATION_0017: &str =
    include_str!("../migrations/0017_perf02_template_list_keyset.sql");
pub const PG_MIGRATION_0018: &str =
    include_str!("../migrations/0018_pub09_cdn_download_nonces.sql");
pub const PG_MIGRATION_0019: &str =
    include_str!("../migrations/0019_disable_template_invite_code.sql");
pub const PG_MIGRATION_0020: &str = include_str!("../migrations/0020_organizations.sql");

pub const MIGRATIONS: &[(&str, &str)] = &[
    ("0001", PG_INIT_SQL),
    ("0002", PG_MIGRATION_0002),
    ("0003", PG_MIGRATION_0003),
    ("0004", PG_MIGRATION_0004),
    ("0005", PG_MIGRATION_0005),
    ("0006", PG_MIGRATION_0006),
    ("0007", PG_MIGRATION_0007),
    ("0008", PG_MIGRATION_0008),
    ("0009", PG_MIGRATION_0009),
    ("0010", PG_MIGRATION_0010),
    ("0011", PG_MIGRATION_0011),
    ("0012", PG_MIGRATION_0012),
    ("0013", PG_MIGRATION_0013),
    ("0014", PG_MIGRATION_0014),
    ("0015", PG_MIGRATION_0015),
    ("0016", PG_MIGRATION_0016),
    ("0017", PG_MIGRATION_0017),
    ("0018", PG_MIGRATION_0018),
    ("0019", PG_MIGRATION_0019),
    ("0020", PG_MIGRATION_0020),
];

const TEMPLATE_VERSION_EXISTS_SQL: &str =
    "SELECT EXISTS(SELECT 1 FROM template_versions
     WHERE template_id = $1 AND split_part(version, '+', 1) = $2)";

/// PostgreSQL transactional advisory lock SQL statements (ISS-17 / N-41).
pub const PG_LOCK_USER_PROJECTS_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 1001))";
pub const PG_LOCK_PROJECT_MEMBERS_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 1002))";
pub const PG_LOCK_USER_TEMPLATES_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 1003))";
pub const PG_LOCK_USER_LEDGER_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 1004))";
pub const PG_LOCK_ORDER_REFUND_SQL: &str =
    "SELECT pg_advisory_xact_lock(hashtextextended($1, 1005))";

pub const EXPECTED_TABLES: &[&str] = &[
    "users",
    "sessions",
    "auth_exchange_codes",
    "email_verifications",
    "password_resets",
    "email_outbox",
    "admin_audit_logs",
    "admin_users",
    "admin_sessions",
    "rate_limit_buckets",
    "memberships",
    "membership_grants",
    "quota_topup_batches",
    "relay_quotas",
    "relay_quota_reservations",
    "relay_usage_events",
    "billing_orders",
    "billing_refund_events",
    "templates",
    "template_versions",
    "template_grants",
    "template_invite_codes",
    "grant_webhook_nonces",
    "cdn_download_nonces",
    "shared_projects",
    "shared_project_members",
    "shared_project_invitations",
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

    /// Execute idempotent DDL statements from `0001` through `0009` Postgres migrations,
    /// guarding one-shot `0008` legacy refund reconciliation via `cloud_schema_migrations`.
    pub async fn init_schema(&self) -> Result<(), CloudError> {
        sqlx::query(
            "CREATE TABLE IF NOT EXISTS cloud_schema_migrations (
                migration_id TEXT PRIMARY KEY,
                applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
            )",
        )
        .execute(&self.pool)
        .await
        .map_err(|e| {
            CloudError::Internal(format!("初始化 PostgreSQL cloud_schema_migrations 失败: {e}"))
        })?;

        for &(ver, sql) in MIGRATIONS {
            if ver == "0008" {
                let mut tx = self.begin_tx().await?;
                sqlx::query("SELECT pg_advisory_xact_lock(hashtextextended($1, 1006))")
                    .bind(MIGRATION_0008_LEGACY_REFUND_V2)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("获取 0008 一次性迁移锁失败", e))?;

                let already_applied: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM cloud_schema_migrations WHERE migration_id = $1)",
                )
                .bind(MIGRATION_0008_LEGACY_REFUND_V2)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("检查 0008 迁移标记失败", e))?;

                if !already_applied {
                    sqlx::raw_sql(sql).execute(&mut *tx).await.map_err(|e| {
                        CloudError::Internal(format!("执行 PostgreSQL {ver} DDL 失败: {e}"))
                    })?;
                    sqlx::query(
                        "INSERT INTO cloud_schema_migrations (migration_id, applied_at)
                         VALUES ($1, NOW())
                         ON CONFLICT (migration_id) DO NOTHING",
                    )
                    .bind(MIGRATION_0008_LEGACY_REFUND_V2)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("记录 0008 迁移标记失败", e))?;
                }
                tx.commit()
                    .await
                    .map_err(|e| map_pg_err("提交 0008 一次性迁移事务失败", e))?;
                continue;
            }
            sqlx::raw_sql(sql).execute(&self.pool).await.map_err(|e| {
                CloudError::Internal(format!("执行 PostgreSQL {ver} DDL 失败: {e}"))
            })?;
        }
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

    // =========================================================================
    // Auth CRUD
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub async fn auth_register(
        &self,
        user_id: &str,
        email: &str,
        pw_hash: &str,
        device_id: &str,
        token: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let existing: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("查询用户邮箱失败", e))?;
        if existing.is_some() {
            return Err(CloudError::Conflict("该邮箱已注册，请直接登录".to_string()));
        }

        sqlx::query(
            "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
             VALUES ($1, $2, $3, FALSE, 'active', 'user', $4::timestamptz)",
        )
        .bind(user_id)
        .bind(email)
        .bind(pw_hash)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_unique_or_internal("插入用户失败", "该邮箱已注册，请直接登录", e))?;

        sqlx::query(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES ($1, 0, 0, 0, $2::timestamptz)",
        )
        .bind(user_id)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("初始化用户中转配额失败", e))?;

        sqlx::query(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4::timestamptz, $5::timestamptz)",
        )
        .bind(token)
        .bind(user_id)
        .bind(device_id)
        .bind(now_str)
        .bind(exp_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("创建登录会话失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交注册事务失败", e))?;
        Ok(())
    }

    pub async fn get_user_for_login(
        &self,
        email: &str,
    ) -> Result<Option<(String, String, String)>, CloudError> {
        let row = sqlx::query("SELECT id, password_hash, status FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("查询登录用户失败", e))?;
        match row {
            Some(r) => Ok(Some((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
                r.try_get::<String, _>(2).map_err(map_row_err)?,
            ))),
            None => Ok(None),
        }
    }

    pub async fn create_login_session(
        &self,
        user_id: &str,
        device_id: &str,
        token: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query(
            "DELETE FROM sessions WHERE user_id = $1 AND (device_id = $2 OR expires_at <= NOW())",
        )
        .bind(user_id)
        .bind(device_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("清理过期会话失败", e))?;

        let active_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM sessions WHERE user_id = $1")
                .bind(user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("统计活跃会话失败", e))?;

        if active_count >= MAX_ACTIVE_DEVICES_PER_USER {
            let excess = active_count - MAX_ACTIVE_DEVICES_PER_USER + 1;
            sqlx::query(
                "DELETE FROM sessions WHERE token IN (
                    SELECT token FROM sessions WHERE user_id = $1 ORDER BY created_at ASC, token ASC LIMIT $2
                )",
            )
            .bind(user_id)
            .bind(excess)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("淘汰最旧设备会话失败", e))?;
        }

        sqlx::query(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4::timestamptz, $5::timestamptz)",
        )
        .bind(token)
        .bind(user_id)
        .bind(device_id)
        .bind(now_str)
        .bind(exp_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入登录会话失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交登录事务失败", e))?;
        Ok(())
    }

    pub async fn authenticate_session(&self, token: &str) -> Result<Option<AuthedUser>, CloudError> {
        let row = sqlx::query(
            "SELECT u.id, u.email, u.status, u.role, u.email_verified
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token = $1 AND s.expires_at > NOW()",
        )
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验登录会话失败", e))?;

        match row {
            Some(r) => Ok(Some(AuthedUser {
                user_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                email: r.try_get::<String, _>(1).map_err(map_row_err)?,
                status: r.try_get::<String, _>(2).map_err(map_row_err)?,
                role: r.try_get::<String, _>(3).map_err(map_row_err)?,
                email_verified: r.try_get::<bool, _>(4).map_err(map_row_err)?,
            })),
            None => Ok(None),
        }
    }

    pub async fn get_me_quota_data(&self, user_id: &str) -> Result<MeQuotaData, CloudError> {
        let is_paid_member = self.is_active_paid_member(user_id).await?;
        let membership_expires_at: Option<String> = sqlx::query_scalar(
            "SELECT to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM memberships WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询会员到期时间失败", e))?;

        let quota_row = sqlx::query(
            "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes
             FROM relay_quotas WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询中转配额失败", e))?;

        let (raw_included_bytes, topup_bytes, used_bytes) = match quota_row {
            Some(r) => (
                r.try_get::<i64, _>(0).map_err(map_row_err)?,
                r.try_get::<i64, _>(1).map_err(map_row_err)?,
                r.try_get::<i64, _>(2).map_err(map_row_err)?,
            ),
            None => (0, 0, 0),
        };

        // K01: Compute live active-cycle included relay remaining bytes when a grant ledger exists.
        let grant_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM membership_grants WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("统计会员授权批次失败", e))?;
        let included_bytes = if grant_count > 0 {
            let now = membership_now(&self.pool).await?;
            let g_rows = sqlx::query(
                "SELECT grant_id,
                        to_char(granted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        days::BIGINT,
                        included_remaining_bytes
                 FROM membership_grants
                 WHERE user_id = $1 AND status = 'active'
                 ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC",
            )
            .bind(user_id)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("读取有效会员周期批次失败", e))?;
            let mut inputs = Vec::with_capacity(g_rows.len());
            for r in g_rows {
                let grant_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
                let granted_str = r.try_get::<String, _>(1).map_err(map_row_err)?;
                let days = r.try_get::<i64, _>(2).map_err(map_row_err)?;
                let rem_bytes = r.try_get::<i64, _>(3).map_err(map_row_err)?;
                let dt = DateTime::parse_from_rfc3339(&granted_str)
                    .map(|d| d.with_timezone(&Utc))
                    .unwrap_or(now);
                inputs.push(MembershipGrantWindowInput {
                    grant_id,
                    granted_at: dt,
                    days,
                    included_remaining_bytes: rem_bytes.max(0),
                });
            }
            let windows = compute_chained_membership_windows(&inputs);
            select_active_membership_window(&windows, now)
                .map(|w| w.included_remaining_bytes)
                .unwrap_or(0)
        } else {
            raw_included_bytes
        };

        let published_templates_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM templates WHERE owner_user_id = $1 AND status != 'deleted'",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("统计发布模板数失败", e))?;

        let shared_projects_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT shared_project_id)::BIGINT FROM shared_project_members WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("统计共享项目数失败", e))?;

        Ok(MeQuotaData {
            is_paid_member,
            membership_expires_at,
            included_bytes,
            topup_bytes,
            used_bytes,
            published_templates_count,
            shared_projects_count,
        })
    }

    pub async fn create_email_verification(
        &self,
        token: &str,
        user_id: &str,
        email: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        sqlx::query(
            "INSERT INTO email_verifications (token, user_id, email, expires_at, verified_at, created_at)
             VALUES ($1, $2, $3, $4::timestamptz, NULL, $5::timestamptz)",
        )
        .bind(token)
        .bind(user_id)
        .bind(email)
        .bind(exp_str)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建邮箱验证令牌失败", e))?;
        Ok(())
    }

    pub async fn verify_email_token(&self, token: &str) -> Result<String, CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT user_id, email, (expires_at > NOW()), (verified_at IS NOT NULL)
             FROM email_verifications WHERE token = $1 FOR UPDATE",
        )
        .bind(token)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询邮箱验证令牌失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("邮箱验证令牌无效".to_string()));
        };
        let user_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let email = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let not_expired = r.try_get::<bool, _>(2).map_err(map_row_err)?;
        let already_used = r.try_get::<bool, _>(3).map_err(map_row_err)?;

        if already_used {
            return Err(CloudError::BadRequest("该邮箱验证令牌已使用".to_string()));
        }
        if !not_expired {
            return Err(CloudError::BadRequest("邮箱验证令牌已过期".to_string()));
        }

        sqlx::query("UPDATE email_verifications SET verified_at = NOW() WHERE token = $1")
            .bind(token)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新邮箱验证状态失败", e))?;

        sqlx::query("UPDATE users SET email_verified = TRUE WHERE id = $1")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("标记用户邮箱已验证失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交邮箱验证事务失败", e))?;
        Ok(email)
    }

    pub async fn find_user_by_email(
        &self,
        email: &str,
    ) -> Result<Option<(String, String)>, CloudError> {
        let row = sqlx::query("SELECT id, status FROM users WHERE email = $1")
            .bind(email)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按邮箱查询用户失败", e))?;
        match row {
            Some(r) => Ok(Some((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
            ))),
            None => Ok(None),
        }
    }

    pub async fn create_password_reset(
        &self,
        token: &str,
        user_id: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        sqlx::query(
            "INSERT INTO password_resets (token, user_id, expires_at, used_at, created_at)
             VALUES ($1, $2, $3::timestamptz, NULL, $4::timestamptz)",
        )
        .bind(token)
        .bind(user_id)
        .bind(exp_str)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建密码重置令牌失败", e))?;
        Ok(())
    }

    pub async fn confirm_password_reset(
        &self,
        token: &str,
        new_hash: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT user_id, (expires_at > NOW()), (used_at IS NOT NULL)
             FROM password_resets WHERE token = $1 FOR UPDATE",
        )
        .bind(token)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询密码重置令牌失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("密码重置令牌无效".to_string()));
        };
        let user_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let not_expired = r.try_get::<bool, _>(1).map_err(map_row_err)?;
        let already_used = r.try_get::<bool, _>(2).map_err(map_row_err)?;

        if already_used {
            return Err(CloudError::BadRequest("该密码重置令牌已使用".to_string()));
        }
        if !not_expired {
            return Err(CloudError::BadRequest("密码重置令牌已过期".to_string()));
        }

        sqlx::query("UPDATE password_resets SET used_at = NOW() WHERE token = $1")
            .bind(token)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新密码重置令牌失败", e))?;

        sqlx::query("UPDATE users SET password_hash = $2 WHERE id = $1")
            .bind(&user_id)
            .bind(new_hash)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新用户密码失败", e))?;

        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理旧设备会话失败", e))?;

        sqlx::query("DELETE FROM auth_exchange_codes WHERE user_id = $1")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理一次性桌面换取码失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交密码重置事务失败", e))?;
        Ok(())
    }

    pub async fn list_user_sessions(
        &self,
        user_id: &str,
        current_token: &str,
    ) -> Result<Vec<SessionInfo>, CloudError> {
        let rows = sqlx::query(
            "SELECT token, device_id,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM sessions
             WHERE user_id = $1 AND expires_at > NOW()
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询设备会话列表失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let tok = r.try_get::<String, _>(0).map_err(map_row_err)?;
            out.push(SessionInfo {
                device_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(2).map_err(map_row_err)?,
                expires_at: r.try_get::<String, _>(3).map_err(map_row_err)?,
                is_current: tok == current_token,
            });
        }
        Ok(out)
    }

    pub async fn revoke_user_session(
        &self,
        user_id: &str,
        device_id: &str,
    ) -> Result<u64, CloudError> {
        let res = sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND device_id = $2")
            .bind(user_id)
            .bind(device_id)
            .execute(&self.pool)
            .await
            .map_err(|e| map_pg_err("吊销设备会话失败", e))?;
        Ok(res.rows_affected())
    }

    pub async fn revoke_session_by_token(
        &self,
        user_id: &str,
        token: &str,
    ) -> Result<Option<String>, CloudError> {
        sqlx::query_scalar(
            "DELETE FROM sessions WHERE user_id = $1 AND token = $2 RETURNING device_id",
        )
        .bind(user_id)
        .bind(token)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("吊销当前登录会话失败", e))
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_desktop_exchange_code(
        &self,
        code_hash: &str,
        user_id: &str,
        code_challenge: Option<&str>,
        manual_mode: bool,
        device_name: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query("DELETE FROM auth_exchange_codes WHERE expires_at <= NOW()")
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理过期一次性桌面换取码失败", e))?;
        sqlx::query(
            "INSERT INTO auth_exchange_codes
             (code_hash, user_id, code_challenge, manual_mode, device_name, expires_at, consumed_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6::timestamptz, NULL, $7::timestamptz)",
        )
        .bind(code_hash)
        .bind(user_id)
        .bind(code_challenge)
        .bind(manual_mode)
        .bind(device_name)
        .bind(exp_str)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入一次性桌面换取码失败", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交一次性桌面换取码事务失败", e))?;
        Ok(())
    }

    pub async fn exchange_desktop_code(
        &self,
        code_hash: &str,
        code_verifier: Option<&str>,
        req_device_name: Option<&str>,
    ) -> Result<DesktopExchangeSessionResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT c.user_id, c.code_challenge, c.manual_mode, c.device_name,
                    (c.expires_at <= NOW()), (c.consumed_at IS NOT NULL), u.email, u.status
             FROM auth_exchange_codes c
             JOIN users u ON u.id = c.user_id
             WHERE c.code_hash = $1
             FOR UPDATE",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询一次性桌面换取码失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::Unauthorized(
                "一次性桌面登录码无效".to_string(),
            ));
        };
        let user_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let code_challenge = r.try_get::<Option<String>, _>(1).map_err(map_row_err)?;
        let manual_mode = r.try_get::<bool, _>(2).map_err(map_row_err)?;
        let stored_device_name = r.try_get::<String, _>(3).map_err(map_row_err)?;
        let is_expired = r.try_get::<bool, _>(4).map_err(map_row_err)?;
        let is_consumed = r.try_get::<bool, _>(5).map_err(map_row_err)?;
        let email = r.try_get::<String, _>(6).map_err(map_row_err)?;
        let user_status = r.try_get::<String, _>(7).map_err(map_row_err)?;

        if is_consumed {
            return Err(CloudError::Unauthorized(
                "一次性桌面登录码已被使用".to_string(),
            ));
        }
        if is_expired {
            return Err(CloudError::Unauthorized(
                "一次性桌面登录码已过期".to_string(),
            ));
        }
        if user_status == "system" {
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if user_status == "deleted" {
            return Err(CloudError::Unauthorized("账号已注销".to_string()));
        }
        if user_status == "banned" {
            return Err(CloudError::ForbiddenQuota(
                "账号已被管理员封禁".to_string(),
            ));
        }

        if let Some(ref expected_challenge) = code_challenge {
            let verifier = code_verifier
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or_else(|| {
                    CloudError::Unauthorized("缺少 PKCE code_verifier".to_string())
                })?;
            verify_pkce_s256_verifier(verifier, expected_challenge)?;
        } else if !manual_mode {
            return Err(CloudError::Unauthorized(
                "登录码缺少 PKCE 绑定，拒绝核销".to_string(),
            ));
        }

        let upd = sqlx::query(
            "UPDATE auth_exchange_codes
             SET consumed_at = NOW()
             WHERE code_hash = $1 AND consumed_at IS NULL",
        )
        .bind(code_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("核销一次性桌面换取码失败", e))?;
        if upd.rows_affected() != 1 {
            return Err(CloudError::Unauthorized(
                "一次性桌面登录码已被使用".to_string(),
            ));
        }

        let now = Utc::now();
        let now_str = now.to_rfc3339();
        let sess_exp_str = (now + Duration::days(30)).to_rfc3339();
        let desktop_device_id = build_desktop_device_id(req_device_name, &stored_device_name);
        let access_token = format!("wpt_{}", Uuid::new_v4().simple());

        sqlx::query("DELETE FROM sessions WHERE user_id = $1 AND expires_at <= NOW()")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理过期会话失败", e))?;

        let active_count: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::BIGINT FROM sessions WHERE user_id = $1")
                .bind(&user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("统计活跃设备会话数失败", e))?;
        if active_count >= MAX_ACTIVE_DEVICES_PER_USER {
            let excess = active_count - MAX_ACTIVE_DEVICES_PER_USER + 1;
            sqlx::query(
                "DELETE FROM sessions WHERE token IN (
                    SELECT token FROM sessions WHERE user_id = $1 ORDER BY created_at ASC LIMIT $2
                )",
            )
            .bind(&user_id)
            .bind(excess)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("淘汰最旧设备会话失败", e))?;
        }

        sqlx::query(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at)
             VALUES ($1, $2, $3, $4::timestamptz, $5::timestamptz)",
        )
        .bind(&access_token)
        .bind(&user_id)
        .bind(&desktop_device_id)
        .bind(&now_str)
        .bind(&sess_exp_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("签发独立桌面设备会话失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交桌面换取码会话事务失败", e))?;

        Ok(DesktopExchangeSessionResult {
            access_token,
            device_id: desktop_device_id,
            user_id,
            email,
            expires_at: sess_exp_str,
        })
    }

    pub async fn get_user_password_hash(&self, user_id: &str) -> Result<Option<String>, CloudError> {
        sqlx::query_scalar("SELECT password_hash FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("读取用户密码哈希失败", e))
    }

    pub async fn export_user_account(
        &self,
        user_id: &str,
        exported_at: &str,
    ) -> Result<serde_json::Value, CloudError> {
        let prof_row = sqlx::query(
            "SELECT id, email, email_verified, status, role,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM users WHERE id = $1",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户档案失败", e))?;

        let profile = serde_json::json!({
            "id": prof_row.try_get::<String, _>(0).map_err(map_row_err)?,
            "email": prof_row.try_get::<String, _>(1).map_err(map_row_err)?,
            "email_verified": prof_row.try_get::<bool, _>(2).map_err(map_row_err)?,
            "status": prof_row.try_get::<String, _>(3).map_err(map_row_err)?,
            "role": prof_row.try_get::<String, _>(4).map_err(map_row_err)?,
            "created_at": prof_row.try_get::<String, _>(5).map_err(map_row_err)?,
        });

        let sess_rows = sqlx::query(
            "SELECT device_id,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM sessions WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户会话失败", e))?;
        let mut sessions = Vec::with_capacity(sess_rows.len());
        for r in sess_rows {
            sessions.push(serde_json::json!({
                "device_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "expires_at": r.try_get::<String, _>(2).map_err(map_row_err)?,
            }));
        }

        let mem_row = sqlx::query(
            "SELECT status,
                    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM memberships WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户会员信息失败", e))?;
        let membership = match mem_row {
            Some(r) => Some(serde_json::json!({
                "status": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "expires_at": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "updated_at": r.try_get::<String, _>(2).map_err(map_row_err)?,
            })),
            None => None,
        };

        let grant_rows = sqlx::query(
            "SELECT grant_id, order_id, days::BIGINT, included_bytes, included_remaining_bytes, status,
                    to_char(granted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM membership_grants WHERE user_id = $1 ORDER BY granted_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出会员授权批次失败", e))?;
        let mut membership_grants = Vec::with_capacity(grant_rows.len());
        for r in grant_rows {
            membership_grants.push(serde_json::json!({
                "grant_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "order_id": r.try_get::<Option<String>, _>(1).map_err(map_row_err)?,
                "days": r.try_get::<i64, _>(2).map_err(map_row_err)?,
                "included_bytes": r.try_get::<i64, _>(3).map_err(map_row_err)?,
                "included_remaining_bytes": r.try_get::<i64, _>(4).map_err(map_row_err)?,
                "status": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "granted_at": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "revoked_at": r.try_get::<Option<String>, _>(7).map_err(map_row_err)?,
            }));
        }

        let quota_row = sqlx::query(
            "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes,
                    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM relay_quotas WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出中转配额失败", e))?;
        let relay_quota = match quota_row {
            Some(r) => Some(serde_json::json!({
                "included_remaining_bytes": r.try_get::<i64, _>(0).map_err(map_row_err)?,
                "topup_remaining_bytes": r.try_get::<i64, _>(1).map_err(map_row_err)?,
                "total_used_bytes": r.try_get::<i64, _>(2).map_err(map_row_err)?,
                "updated_at": r.try_get::<String, _>(3).map_err(map_row_err)?,
            })),
            None => None,
        };

        let batch_rows = sqlx::query(
            "SELECT batch_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM quota_topup_batches WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出流量加购批次失败", e))?;
        let mut topup_batches = Vec::with_capacity(batch_rows.len());
        for r in batch_rows {
            topup_batches.push(serde_json::json!({
                "batch_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "order_id": r.try_get::<Option<String>, _>(1).map_err(map_row_err)?,
                "initial_bytes": r.try_get::<i64, _>(2).map_err(map_row_err)?,
                "remaining_bytes": r.try_get::<i64, _>(3).map_err(map_row_err)?,
                "consumed_bytes": r.try_get::<i64, _>(4).map_err(map_row_err)?,
                "status": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "revoked_at": r.try_get::<Option<String>, _>(7).map_err(map_row_err)?,
            }));
        }

        let ord_rows = sqlx::query(
            "SELECT order_id, sku, amount_cents::BIGINT, currency, refunded_amount_cents::BIGINT, status, provider,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(paid_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(refunded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    provider_trade_no, refund_channel_status
             FROM billing_orders WHERE user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户订单失败", e))?;
        let mut billing_orders = Vec::with_capacity(ord_rows.len());
        for r in ord_rows {
            billing_orders.push(serde_json::json!({
                "order_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "sku": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "amount_cents": r.try_get::<i64, _>(2).map_err(map_row_err)?,
                "currency": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "refunded_amount_cents": r.try_get::<i64, _>(4).map_err(map_row_err)?,
                "status": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "provider": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(7).map_err(map_row_err)?,
                "paid_at": r.try_get::<Option<String>, _>(8).map_err(map_row_err)?,
                "refunded_at": r.try_get::<Option<String>, _>(9).map_err(map_row_err)?,
                "provider_trade_no": r.try_get::<Option<String>, _>(10).map_err(map_row_err)?,
                "refund_channel_status": r.try_get::<Option<String>, _>(11).map_err(map_row_err)?,
            }));
        }

        let tpl_rows = sqlx::query(
            "SELECT id, slug, name, profile, visibility, latest_version, status,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM templates WHERE owner_user_id = $1 ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户发布模板失败", e))?;
        let mut owned_templates = Vec::with_capacity(tpl_rows.len());
        for r in tpl_rows {
            owned_templates.push(serde_json::json!({
                "id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "slug": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "profile": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "visibility": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "latest_version": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "status": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(7).map_err(map_row_err)?,
            }));
        }

        let proj_rows = sqlx::query(
            "SELECT sp.id, sp.name, sp.owner_user_id, spm.role, spm.node_id,
                    to_char(spm.last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM shared_project_members spm
             JOIN shared_projects sp ON sp.id = spm.shared_project_id
             WHERE spm.user_id = $1
             ORDER BY sp.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("导出用户共享项目失败", e))?;
        let mut shared_projects = Vec::with_capacity(proj_rows.len());
        for r in proj_rows {
            shared_projects.push(serde_json::json!({
                "shared_project_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "owner_user_id": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "role": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "node_id": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "last_seen_at": r.try_get::<Option<String>, _>(5).map_err(map_row_err)?,
            }));
        }

        Ok(serde_json::json!({
            "ok": true,
            "exported_at": exported_at,
            "profile": profile,
            "sessions": sessions,
            "membership": membership,
            "membership_grants": membership_grants,
            "relay_quota": relay_quota,
            "topup_batches": topup_batches,
            "billing_orders": billing_orders,
            "owned_templates": owned_templates,
            "shared_projects": shared_projects
        }))
    }

    pub async fn delete_user_account(
        &self,
        user_id: &str,
        anon_email: &str,
        confirm_note: Option<&str>,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::lock_user_ledger_tx(&mut tx, user_id).await?;

        sqlx::query("DELETE FROM sessions WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("吊销已注销用户会话失败", e))?;
        sqlx::query("DELETE FROM auth_exchange_codes WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理已注销用户一次性换取码失败", e))?;
        sqlx::query("DELETE FROM email_verifications WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理已注销用户邮箱验证记录失败", e))?;
        sqlx::query("DELETE FROM password_resets WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理已注销用户重置记录失败", e))?;
        sqlx::query("DELETE FROM email_outbox WHERE user_id = $1")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理已注销用户邮件队列失败", e))?;
        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'revoked', responded_at = NOW()
             WHERE (inviter_user_id = $1 OR invitee_user_id = $1) AND status = 'pending'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("撤销已注销用户待处理协作邀请失败", e))?;

        sqlx::query(
            "UPDATE users
             SET email = $2,
                 password_hash = '!ACCOUNT_DELETED!',
                 email_verified = FALSE,
                 status = 'deleted'
             WHERE id = $1",
        )
        .bind(user_id)
        .bind(anon_email)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("匿名化已注销用户记录失败", e))?;

        sqlx::query(
            "UPDATE memberships
             SET status = 'expired', expires_at = NOW(), updated_at = NOW()
             WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("失效已注销用户会员失败", e))?;

        sqlx::query(
            "UPDATE membership_grants
             SET status = 'revoked', included_remaining_bytes = 0, revoked_at = NOW()
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("回收已注销用户会员批次失败", e))?;

        sqlx::query(
            "UPDATE quota_topup_batches
             SET status = 'revoked', remaining_bytes = 0, revoked_at = NOW()
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("回收已注销用户流量加购批次失败", e))?;

        sqlx::query(
            "UPDATE relay_quotas
             SET included_remaining_bytes = 0, topup_remaining_bytes = 0, updated_at = NOW()
             WHERE user_id = $1",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("清零已注销用户中转配额失败", e))?;

        sqlx::query(
            "UPDATE shared_projects
             SET key_epoch = key_epoch + 1
             WHERE id IN (
                 SELECT shared_project_id FROM shared_project_members
                 WHERE user_id = $1
             )",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("递增账号注销后共享项目密钥纪元失败", e))?;

        sqlx::query(
            "UPDATE shared_project_members
             SET public_key_b64 = NULL,
                 node_id = '',
                 direct_addrs_json = '[]',
                 workspace_manifest_blake3 = NULL
             WHERE user_id = $1 AND role = 'owner'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("清理已注销项目所有者公钥与节点信息失败", e))?;

        sqlx::query("DELETE FROM shared_project_members WHERE user_id = $1 AND role != 'owner'")
            .bind(user_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("移出已注销用户协作成员记录失败", e))?;

        sqlx::query(
            "UPDATE templates
             SET status = 'suspended', review_status = 'suspended'
             WHERE owner_user_id = $1 AND status != 'deleted'",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("下架已注销用户发布模板失败", e))?;

        Self::insert_audit_log_tx(
            &mut tx,
            user_id,
            "account.delete",
            user_id,
            &serde_json::json!({
                "anonymized_email": anon_email,
                "confirm": confirm_note
            }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交账号注销事务失败", e))?;
        Ok(())
    }

    // =========================================================================
    // Billing CRUD
    // =========================================================================

    pub async fn is_active_paid_member(&self, user_id: &str) -> Result<bool, CloudError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM memberships
                WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()
            )",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验会员有效期失败", e))?;
        Ok(active)
    }

    async fn is_active_paid_member_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<bool, CloudError> {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (
                SELECT 1 FROM memberships
                WHERE user_id = $1 AND status = 'active' AND expires_at > NOW()
            )",
        )
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_pg_err("事务内校验会员有效期失败", e))?;
        Ok(active)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_billing_order(
        &self,
        order_id: &str,
        user_id: &str,
        sku: &str,
        amount_cents: i64,
        currency: &str,
        provider: &str,
        checkout_url: Option<&str>,
        qr_code_url: Option<&str>,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let amount_cents_i32 = i32::try_from(amount_cents)
            .map_err(|_| CloudError::BadRequest("订单金额超出允许范围".to_string()))?;
        sqlx::query(
            "INSERT INTO billing_orders (order_id, user_id, sku, amount_cents, currency, refunded_amount_cents, status, provider, checkout_url, qr_code_url, created_at)
             VALUES ($1, $2, $3, $4, $5, 0, 'pending', $6, $7, $8, $9::timestamptz)",
        )
        .bind(order_id)
        .bind(user_id)
        .bind(sku)
        .bind(amount_cents_i32)
        .bind(currency)
        .bind(provider)
        .bind(checkout_url)
        .bind(qr_code_url)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建支付订单失败", e))?;
        Ok(())
    }

    pub async fn list_user_orders(&self, user_id: &str) -> Result<Vec<OrderRecord>, CloudError> {
        let rows = sqlx::query(
            "SELECT order_id, user_id, sku, amount_cents::BIGINT, currency, refunded_amount_cents::BIGINT,
                    status, provider, checkout_url, qr_code_url,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(paid_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(refunded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    provider_trade_no, refund_request_id, refund_channel_status, refund_provider_id
             FROM billing_orders
             WHERE user_id = $1
             ORDER BY created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询用户订单失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(OrderRecord {
                order_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
                user_email: None,
                sku: r.try_get::<String, _>(2).map_err(map_row_err)?,
                amount_cents: r.try_get::<i64, _>(3).map_err(map_row_err)?,
                currency: r.try_get::<String, _>(4).map_err(map_row_err)?,
                refunded_amount_cents: r.try_get::<i64, _>(5).map_err(map_row_err)?,
                status: r.try_get::<String, _>(6).map_err(map_row_err)?,
                provider: r.try_get::<String, _>(7).map_err(map_row_err)?,
                checkout_url: r.try_get::<Option<String>, _>(8).map_err(map_row_err)?,
                qr_code_url: r.try_get::<Option<String>, _>(9).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(10).map_err(map_row_err)?,
                paid_at: r.try_get::<Option<String>, _>(11).map_err(map_row_err)?,
                refunded_at: r.try_get::<Option<String>, _>(12).map_err(map_row_err)?,
                provider_trade_no: r.try_get::<Option<String>, _>(13).map_err(map_row_err)?,
                refund_request_id: r.try_get::<Option<String>, _>(14).map_err(map_row_err)?,
                refund_channel_status: r.try_get::<Option<String>, _>(15).map_err(map_row_err)?,
                refund_provider_id: r.try_get::<Option<String>, _>(16).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    pub async fn get_order_by_id(&self, order_id: &str) -> Result<Option<OrderRecord>, CloudError> {
        let row = sqlx::query(
            "SELECT o.order_id, o.user_id, u.email, o.sku, o.amount_cents::BIGINT, o.currency, o.refunded_amount_cents::BIGINT,
                    o.status, o.provider, o.checkout_url, o.qr_code_url,
                    to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(o.paid_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(o.refunded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    o.provider_trade_no, o.refund_request_id, o.refund_channel_status, o.refund_provider_id
             FROM billing_orders o
             JOIN users u ON u.id = o.user_id
             WHERE o.order_id = $1",
        )
        .bind(order_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询订单详情失败", e))?;

        match row {
            Some(r) => Ok(Some(OrderRecord {
                order_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
                user_email: Some(r.try_get::<String, _>(2).map_err(map_row_err)?),
                sku: r.try_get::<String, _>(3).map_err(map_row_err)?,
                amount_cents: r.try_get::<i64, _>(4).map_err(map_row_err)?,
                currency: r.try_get::<String, _>(5).map_err(map_row_err)?,
                refunded_amount_cents: r.try_get::<i64, _>(6).map_err(map_row_err)?,
                status: r.try_get::<String, _>(7).map_err(map_row_err)?,
                provider: r.try_get::<String, _>(8).map_err(map_row_err)?,
                checkout_url: r.try_get::<Option<String>, _>(9).map_err(map_row_err)?,
                qr_code_url: r.try_get::<Option<String>, _>(10).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(11).map_err(map_row_err)?,
                paid_at: r.try_get::<Option<String>, _>(12).map_err(map_row_err)?,
                refunded_at: r.try_get::<Option<String>, _>(13).map_err(map_row_err)?,
                provider_trade_no: r.try_get::<Option<String>, _>(14).map_err(map_row_err)?,
                refund_request_id: r.try_get::<Option<String>, _>(15).map_err(map_row_err)?,
                refund_channel_status: r.try_get::<Option<String>, _>(16).map_err(map_row_err)?,
                refund_provider_id: r.try_get::<Option<String>, _>(17).map_err(map_row_err)?,
            })),
            None => Ok(None),
        }
    }

    pub async fn find_order_id_by_provider_ref(
        &self,
        trade_no: Option<&str>,
        refund_request_id: Option<&str>,
        refund_provider_id: Option<&str>,
    ) -> Result<Option<String>, CloudError> {
        if let Some(tn) = trade_no.map(str::trim).filter(|s| !s.is_empty())
            && let Some(id) = sqlx::query_scalar::<_, String>(
                "SELECT order_id FROM billing_orders WHERE provider_trade_no = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(tn)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按交易号查询订单失败", e))?
        {
            return Ok(Some(id));
        }
        if let Some(rr) = refund_request_id.map(str::trim).filter(|s| !s.is_empty())
            && let Some(id) = sqlx::query_scalar::<_, String>(
                "SELECT order_id FROM billing_orders WHERE refund_request_id = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(rr)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按退款请求号查询订单失败", e))?
        {
            return Ok(Some(id));
        }
        if let Some(rp) = refund_provider_id.map(str::trim).filter(|s| !s.is_empty())
            && let Some(id) = sqlx::query_scalar::<_, String>(
                "SELECT order_id FROM billing_orders WHERE refund_provider_id = $1 ORDER BY created_at DESC LIMIT 1",
            )
            .bind(rp)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按上游退款单号查询订单失败", e))?
        {
            return Ok(Some(id));
        }
        Ok(None)
    }

    async fn lock_user_ledger_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<(), CloudError> {
        let lock_key = format!("user_ledger:{user_id}");
        sqlx::query(PG_LOCK_USER_LEDGER_SQL)
            .bind(lock_key)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("获取用户台账事务咨询锁失败", e))?;
        Ok(())
    }

    async fn lock_order_refund_tx(
        tx: &mut Transaction<'_, Postgres>,
        order_id: &str,
    ) -> Result<(), CloudError> {
        let lock_key = format!("order_refund:{order_id}");
        sqlx::query(PG_LOCK_ORDER_REFUND_SQL)
            .bind(lock_key)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("获取订单退款事务咨询锁失败", e))?;
        Ok(())
    }

    async fn ensure_legacy_membership_backfilled_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<(), CloudError> {
        let existing_grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM membership_grants WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_pg_err("检查历史会员授权台账失败", e))?;
        if existing_grants > 0 {
            return Ok(());
        }

        let row = sqlx::query(
            "SELECT status,
                    to_char(expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM memberships WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("读取历史会员到期时间失败", e))?;
        let Some(r) = row else {
            return Ok(());
        };
        let status = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let exp_str = r.try_get::<String, _>(1).map_err(map_row_err)?;
        if status != "active" {
            return Ok(());
        }
        let Ok(exp_dt) = DateTime::parse_from_rfc3339(&exp_str).map(|d| d.with_timezone(&Utc))
        else {
            return Ok(());
        };
        if exp_dt <= now {
            return Ok(());
        }

        let rem_days = (((exp_dt - now).num_seconds() + 86_399) / 86_400).max(1);
        let rem_days_i32 = i32::try_from(rem_days).unwrap_or(i32::MAX);
        let inc: i64 = sqlx::query_scalar(
            "SELECT COALESCE(included_remaining_bytes, 0)::BIGINT FROM relay_quotas WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("读取历史会员赠送中转配额失败", e))?
        .unwrap_or(0)
        .max(0);
        let grant_id = format!("mgr_legacy_{user_id}");
        let legacy_granted_str = (now - chrono::Duration::milliseconds(1)).to_rfc3339();
        sqlx::query(
            "INSERT INTO membership_grants
             (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
             VALUES ($1, $2, NULL, $3, $4, $4, 'active', $5::timestamptz, NULL)
             ON CONFLICT (grant_id) DO NOTHING",
        )
        .bind(&grant_id)
        .bind(user_id)
        .bind(rem_days_i32)
        .bind(inc)
        .bind(&legacy_granted_str)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_pg_err("回填历史会员授权批次失败", e))?;
        Ok(())
    }

    async fn ensure_legacy_topup_backfilled_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let existing_batches: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM quota_topup_batches WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_pg_err("检查历史加购流量批次台账失败", e))?;
        if existing_batches > 0 {
            return Ok(());
        }

        let legacy_topup: i64 = sqlx::query_scalar(
            "SELECT COALESCE(topup_remaining_bytes, 0)::BIGINT FROM relay_quotas WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("读取历史加购流量余额失败", e))?
        .unwrap_or(0);
        if legacy_topup <= 0 {
            return Ok(());
        }

        let batch_id = format!("bat_legacy_{user_id}");
        sqlx::query(
            "INSERT INTO quota_topup_batches
             (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
             VALUES ($1, $2, NULL, $3, $3, 0, 'active', $4::timestamptz, NULL)
             ON CONFLICT (batch_id) DO NOTHING",
        )
        .bind(&batch_id)
        .bind(user_id)
        .bind(legacy_topup)
        .bind(now_str)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_pg_err("回填历史加购流量批次失败", e))?;
        Ok(())
    }

    async fn recompute_membership_from_grants_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
        now: DateTime<Utc>,
    ) -> Result<Option<String>, CloudError> {
        Self::ensure_legacy_membership_backfilled_tx(tx, user_id, now).await?;
        let rows = sqlx::query(
            "SELECT grant_id,
                    to_char(granted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    days::BIGINT,
                    included_remaining_bytes
             FROM membership_grants
             WHERE user_id = $1 AND status = 'active'
             ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC",
        )
        .bind(user_id)
        .fetch_all(&mut **tx)
        .await
        .map_err(|e| map_pg_err("读取有效会员授权批次失败", e))?;

        let mut inputs = Vec::with_capacity(rows.len());
        for r in rows {
            let grant_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
            let granted_str = r.try_get::<String, _>(1).map_err(map_row_err)?;
            let days = r.try_get::<i64, _>(2).map_err(map_row_err)?;
            let rem_bytes = r.try_get::<i64, _>(3).map_err(map_row_err)?;
            let dt = DateTime::parse_from_rfc3339(&granted_str)
                .map(|d| d.with_timezone(&Utc))
                .unwrap_or(now);
            inputs.push(MembershipGrantWindowInput {
                grant_id,
                granted_at: dt,
                days,
                included_remaining_bytes: rem_bytes.max(0),
            });
        }

        let windows = compute_chained_membership_windows(&inputs);
        if let Some(exp_dt) = windows.last().map(|w| w.end) {
            let status = if exp_dt > now { "active" } else { "expired" };
            let exp_str = exp_dt.to_rfc3339();
            let active_included_bytes = select_active_membership_window(&windows, now)
                .map(|w| w.included_remaining_bytes)
                .unwrap_or(0);
            sqlx::query(
                "INSERT INTO memberships (user_id, status, expires_at, updated_at)
                 VALUES ($1, $2, $3::timestamptz, NOW())
                 ON CONFLICT (user_id) DO UPDATE SET
                   status = EXCLUDED.status,
                   expires_at = EXCLUDED.expires_at,
                   updated_at = NOW()",
            )
            .bind(user_id)
            .bind(status)
            .bind(&exp_str)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("重算会员到期时间失败", e))?;

            sqlx::query(
                "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                 VALUES ($1, $2, 0, 0, NOW())
                 ON CONFLICT (user_id) DO UPDATE SET
                   included_remaining_bytes = $2,
                   updated_at = NOW()",
            )
            .bind(user_id)
            .bind(active_included_bytes)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("同步会员赠送中转流量余额失败", e))?;
            Ok(Some(exp_str))
        } else {
            sqlx::query(
                "UPDATE memberships SET status = 'expired', expires_at = NOW(), updated_at = NOW() WHERE user_id = $1",
            )
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("回收无有效授权用户的会员状态失败", e))?;

            sqlx::query(
                "UPDATE relay_quotas SET included_remaining_bytes = 0, updated_at = NOW() WHERE user_id = $1",
            )
            .bind(user_id)
            .execute(&mut **tx)
            .await
            .map_err(|e| map_pg_err("清零无有效授权用户的赠送中转流量失败", e))?;
            Ok(None)
        }
    }

    async fn recompute_topup_from_batches_tx(
        tx: &mut Transaction<'_, Postgres>,
        user_id: &str,
    ) -> Result<i64, CloudError> {
        let now_str = Utc::now().to_rfc3339();
        Self::ensure_legacy_topup_backfilled_tx(tx, user_id, &now_str).await?;
        let active_topup: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(remaining_bytes), 0)::BIGINT
             FROM quota_topup_batches
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id)
        .fetch_one(&mut **tx)
        .await
        .map_err(|e| map_pg_err("聚合有效加购流量批次余额失败", e))?;

        sqlx::query(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES ($1, 0, $2, 0, NOW())
             ON CONFLICT (user_id) DO UPDATE SET
               topup_remaining_bytes = $2,
               updated_at = NOW()",
        )
        .bind(user_id)
        .bind(active_topup)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_pg_err("同步加购流量包余额失败", e))?;
        Ok(active_topup)
    }

    pub async fn apply_paid_order_settlement(&self, order_id: &str) -> Result<bool, CloudError> {
        self.apply_paid_order_settlement_verified(order_id, None, None, None)
            .await
    }

    pub async fn apply_paid_order_settlement_with_trade(
        &self,
        order_id: &str,
        provider_trade_no: Option<&str>,
    ) -> Result<bool, CloudError> {
        self.apply_paid_order_settlement_verified(order_id, provider_trade_no, None, None)
            .await
    }

    pub async fn apply_paid_order_settlement_verified(
        &self,
        order_id: &str,
        provider_trade_no: Option<&str>,
        expected_amount_cents: Option<i64>,
        expected_currency: Option<&str>,
    ) -> Result<bool, CloudError> {
        let clean_trade_no = provider_trade_no.map(str::trim).filter(|s| !s.is_empty());

        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT user_id, sku, status, amount_cents::BIGINT, currency
             FROM billing_orders WHERE order_id = $1 FOR UPDATE",
        )
        .bind(order_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定订单失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("订单不存在".to_string()));
        };
        let user_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let sku = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(2).map_err(map_row_err)?;
        let amount_cents = r.try_get::<i64, _>(3).map_err(map_row_err)?;
        let currency = r.try_get::<String, _>(4).map_err(map_row_err)?;

        if let Some(amt) = expected_amount_cents
            && amt != amount_cents
        {
            return Err(CloudError::BadRequest(format!(
                "回调实付金额与订单金额不匹配: 回调={amt}, 订单={amount_cents}"
            )));
        }
        if let Some(cur) = expected_currency.map(str::trim).filter(|s| !s.is_empty())
            && !cur.eq_ignore_ascii_case(&currency)
        {
            return Err(CloudError::BadRequest(format!(
                "回调币种与订单币种不匹配: 回调={cur}, 订单={currency}"
            )));
        }

        Self::lock_user_ledger_tx(&mut tx, &user_id).await?;

        if status == "paid" {
            if let Some(tn) = clean_trade_no {
                sqlx::query(
                    "UPDATE billing_orders
                     SET provider_trade_no = COALESCE(provider_trade_no, $2)
                     WHERE order_id = $1",
                )
                .bind(order_id)
                .bind(tn)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("补写支付渠道交易号失败", e))?;
                tx.commit()
                    .await
                    .map_err(|e| map_pg_err("提交交易号补写事务失败", e))?;
            }
            return Ok(false);
        }
        if status == "refunded" || status == "refund_pending" {
            return Err(CloudError::Conflict("已退款或退款中的订单不可重新核销".to_string()));
        }

        sqlx::query(
            "UPDATE billing_orders
             SET status = 'paid',
                 paid_at = NOW(),
                 provider_trade_no = COALESCE($2, provider_trade_no)
             WHERE order_id = $1",
        )
        .bind(order_id)
        .bind(clean_trade_no)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新订单已支付状态失败", e))?;

        // S2: Late payment webhook on a deleted account must reconcile the order without
        // reactivating membership or relay quota entitlements.
        let user_status: Option<String> = sqlx::query_scalar(
            "SELECT status FROM users WHERE id = $1",
        )
        .bind(&user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询订单所属账号状态失败", e))?;
        if user_status.as_deref() == Some("deleted") {
            Self::insert_audit_log_tx(
                &mut tx,
                "system:billing_webhook",
                "billing.paid_after_account_deleted",
                order_id,
                &serde_json::json!({
                    "order_id": order_id,
                    "user_id": user_id,
                    "sku": sku,
                    "amount_cents": amount_cents,
                    "currency": currency,
                    "provider_trade_no": clean_trade_no,
                    "entitlement_activated": false
                }),
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交已注销账号补单对账事务失败", e))?;
            return Ok(false);
        }

        if sku == "membership_annual_15usd" {
            let now = membership_now(&mut *tx).await?;
            Self::ensure_legacy_membership_backfilled_tx(&mut tx, &user_id, now).await?;
            let grant_id = next_ledger_id("mgr");
            sqlx::query(
                "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
                 VALUES ($1, $2, $3, 365, $4, $4, 'active', $5::timestamptz, NULL)
                 ON CONFLICT (order_id) DO NOTHING",
            )
            .bind(&grant_id)
            .bind(&user_id)
            .bind(order_id)
            .bind(ONE_TB_BYTES)
            .bind(now.to_rfc3339())
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入订单级会员授权批次失败", e))?;

            Self::recompute_membership_from_grants_tx(&mut tx, &user_id, now).await?;
        } else if sku == "relay_topup_1tb_3usd" {
            let now_str = Utc::now().to_rfc3339();
            Self::ensure_legacy_topup_backfilled_tx(&mut tx, &user_id, &now_str).await?;
            let batch_id = next_ledger_id("bat");
            sqlx::query(
                "INSERT INTO quota_topup_batches (batch_id, user_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at)
                 VALUES ($1, $2, $3, $4, $4, 0, 'active', $5::timestamptz, NULL)
                 ON CONFLICT (order_id) DO NOTHING",
            )
            .bind(&batch_id)
            .bind(&user_id)
            .bind(order_id)
            .bind(ONE_TB_BYTES)
            .bind(&now_str)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入订单级加购流量批次失败", e))?;

            Self::recompute_topup_from_batches_tx(&mut tx, &user_id).await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交订单核销事务失败", e))?;
        Ok(true)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn record_partial_or_full_refund(
        &self,
        order_id: &str,
        refund_event_key: &str,
        refund_amount_cents: Option<i64>,
        is_cumulative: bool,
        refund_request_id: Option<&str>,
        refund_provider_id: Option<&str>,
    ) -> Result<&'static str, CloudError> {
        let clean_req_id = refund_request_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());

        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT amount_cents::BIGINT, status
             FROM billing_orders WHERE order_id = $1 FOR UPDATE",
        )
        .bind(order_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定退款订单失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("订单不存在".to_string()));
        };
        let amount_cents = r.try_get::<i64, _>(0).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(1).map_err(map_row_err)?;

        if status == "refunded" {
            return Ok("already_refunded");
        }

        let Some(amt) = refund_amount_cents else {
            let refunded = Self::apply_order_refund_tx(
                &mut tx,
                order_id,
                clean_req_id,
                Some("succeeded"),
                clean_prov_id,
            )
            .await?;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交全额退款事务失败", e))?;
            return Ok(if refunded {
                "refunded"
            } else {
                "already_refunded"
            });
        };

        if amt <= 0 {
            return Err(CloudError::BadRequest("退款金额必须大于 0".to_string()));
        }

        let stored_key = if is_cumulative && !refund_event_key.starts_with("stripe_cum:") {
            format!("stripe_cum:{refund_event_key}")
        } else {
            refund_event_key.to_string()
        };

        let res = sqlx::query(
            "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
             VALUES ($1, $2, $3, NOW())
             ON CONFLICT (refund_key) DO NOTHING",
        )
        .bind(&stored_key)
        .bind(order_id)
        .bind(amt)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入退款事件去重记录失败", e))?;
        if res.rows_affected() == 0 {
            return Ok("duplicate_partial_refund");
        }

        // R-11 + N-40: Recompute itemized refunds vs cumulative charge snapshots separately so mixed
        // `charge.refunded` + `refund.updated` events (including legacy pre-upgrade `stripe_evt:*`
        // and `stripe_ch:*` cumulative keys) NEVER double-count the same refund, and `failed_re:*`
        // failure tombstones NEVER interfere with refund totals.
        let agg = sqlx::query(
            "SELECT
                 COALESCE(SUM(CASE WHEN refund_key NOT LIKE 'stripe_cum:%' AND refund_key NOT LIKE 'stripe_evt:%' AND refund_key NOT LIKE 'stripe_ch:%' AND refund_key NOT LIKE 'failed_re:%' THEN amount_cents ELSE 0 END), 0)::BIGINT,
                 COALESCE(MAX(CASE WHEN refund_key LIKE 'stripe_cum:%' OR refund_key LIKE 'stripe_evt:%' OR refund_key LIKE 'stripe_ch:%' THEN amount_cents ELSE 0 END), 0)::BIGINT
             FROM billing_refund_events
             WHERE order_id = $1
               AND refund_key NOT LIKE 'failed_re:%'",
        )
        .bind(order_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("汇总订单已退款金额失败", e))?;
        let itemized_sum = agg.try_get::<i64, _>(0).map_err(map_row_err)?;
        let cumulative_floor = agg.try_get::<i64, _>(1).map_err(map_row_err)?;
        let new_refunded = itemized_sum.max(cumulative_floor);

        if new_refunded < amount_cents {
            sqlx::query(
                "UPDATE billing_orders
                 SET refunded_amount_cents = $2,
                     refund_channel_status = 'partially_refunded',
                     refund_request_id = COALESCE($3, refund_request_id),
                     refund_provider_id = COALESCE($4, refund_provider_id)
                 WHERE order_id = $1 AND status != 'refunded'",
            )
            .bind(order_id)
            .bind(new_refunded)
            .bind(clean_req_id)
            .bind(clean_prov_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新部分退款进度失败", e))?;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交部分退款事务失败", e))?;
            return Ok("partially_refunded");
        }

        sqlx::query(
            "UPDATE billing_orders SET refunded_amount_cents = amount_cents WHERE order_id = $1",
        )
        .bind(order_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新累计全额退款金额失败", e))?;

        let refunded = Self::apply_order_refund_tx(
            &mut tx,
            order_id,
            clean_req_id,
            Some("succeeded"),
            clean_prov_id,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交累计全额退款事务失败", e))?;
        Ok(if refunded {
            "refunded"
        } else {
            "already_refunded"
        })
    }

    pub async fn apply_order_refund(&self, order_id: &str) -> Result<bool, CloudError> {
        self.apply_order_refund_with_channel(order_id, None, None, None)
            .await
    }

    pub async fn apply_order_refund_with_channel(
        &self,
        order_id: &str,
        refund_request_id: Option<&str>,
        refund_channel_status: Option<&str>,
        refund_provider_id: Option<&str>,
    ) -> Result<bool, CloudError> {
        let mut tx = self.begin_tx().await?;
        let refunded = Self::apply_order_refund_tx(
            &mut tx,
            order_id,
            refund_request_id,
            refund_channel_status,
            refund_provider_id,
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交退款事务失败", e))?;
        Ok(refunded)
    }

    async fn apply_order_refund_tx(
        tx: &mut Transaction<'_, Postgres>,
        order_id: &str,
        refund_request_id: Option<&str>,
        refund_channel_status: Option<&str>,
        refund_provider_id: Option<&str>,
    ) -> Result<bool, CloudError> {
        let clean_req_id = refund_request_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_chan_status = refund_channel_status
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());

        let row = sqlx::query(
            "SELECT user_id, sku, status FROM billing_orders WHERE order_id = $1 FOR UPDATE",
        )
        .bind(order_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("锁定退款订单失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("订单不存在".to_string()));
        };
        let user_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let sku = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(2).map_err(map_row_err)?;

        Self::lock_user_ledger_tx(tx, &user_id).await?;

        if status == "refunded" {
            return Ok(false);
        }

        sqlx::query(
            "UPDATE billing_orders
             SET status = 'refunded',
                 refunded_amount_cents = amount_cents,
                 refunded_at = NOW(),
                 refund_request_id = COALESCE($2, refund_request_id),
                 refund_channel_status = COALESCE($3, refund_channel_status),
                 refund_provider_id = COALESCE($4, refund_provider_id)
             WHERE order_id = $1",
        )
        .bind(order_id)
        .bind(clean_req_id)
        .bind(clean_chan_status)
        .bind(clean_prov_id)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_pg_err("更新订单退款状态失败", e))?;

        if status == "paid" || status == "refund_pending" {
            if sku == "membership_annual_15usd" {
                let remaining_legacy_orders: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT
                     FROM billing_orders o
                     WHERE o.user_id = $1
                       AND o.sku = 'membership_annual_15usd'
                       AND o.status IN ('paid', 'refund_pending')
                       AND NOT EXISTS (
                           SELECT 1 FROM membership_grants g
                           WHERE g.order_id = o.order_id
                             AND g.grant_id NOT LIKE 'mgr_legacy_%'
                       )",
                )
                .bind(&user_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_pg_err("统计剩余历史会员订单数失败", e))?;

                let matched_grant = sqlx::query(
                    "SELECT grant_id, days::BIGINT, included_remaining_bytes
                     FROM membership_grants
                     WHERE order_id = $1 AND status = 'active'
                     FOR UPDATE",
                )
                .bind(order_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_pg_err("查询指定订单会员授权失败", e))?;

                if let Some(mr) = matched_grant {
                    let gid = mr.try_get::<String, _>(0).map_err(map_row_err)?;
                    let days = mr.try_get::<i64, _>(1).map_err(map_row_err)?;
                    let inc_rem = mr.try_get::<i64, _>(2).map_err(map_row_err)?;
                    if gid.starts_with("mgr_legacy_") && remaining_legacy_orders > 0 && days > 365 {
                        let new_days = i32::try_from(days - 365).unwrap_or(1);
                        let new_inc = (inc_rem - ONE_TB_BYTES).max(0);
                        sqlx::query(
                            "UPDATE membership_grants
                             SET days = $2, included_remaining_bytes = $3, order_id = NULL
                             WHERE grant_id = $1",
                        )
                        .bind(&gid)
                        .bind(new_days)
                        .bind(new_inc)
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| map_pg_err("扣减多单历史回填会员天数失败", e))?;
                    } else {
                        sqlx::query(
                            "UPDATE membership_grants
                             SET status = 'revoked', included_remaining_bytes = 0, revoked_at = NOW()
                             WHERE grant_id = $1",
                        )
                        .bind(&gid)
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| map_pg_err("回收指定订单会员授权失败", e))?;
                    }
                } else {
                    // R-10 fallback: revoke or decrement backfilled legacy `mgr_legacy_*` grant
                    // (`order_id IS NULL`, or multi-year legacy grant with `days > 365`).
                    let legacy_row = sqlx::query(
                        "SELECT grant_id, days::BIGINT, included_remaining_bytes
                         FROM membership_grants
                         WHERE user_id = $1
                           AND grant_id LIKE 'mgr_legacy_%'
                           AND status = 'active'
                           AND (order_id IS NULL OR days > 365)
                         ORDER BY CASE WHEN order_id IS NULL THEN 0 ELSE 1 END, granted_at DESC, grant_id DESC
                         LIMIT 1
                         FOR UPDATE",
                    )
                    .bind(&user_id)
                    .fetch_optional(&mut **tx)
                    .await
                    .map_err(|e| map_pg_err("查找历史回填会员授权失败", e))?;
                    if let Some(lr) = legacy_row {
                        let gid = lr.try_get::<String, _>(0).map_err(map_row_err)?;
                        let days = lr.try_get::<i64, _>(1).map_err(map_row_err)?;
                        let inc_rem = lr.try_get::<i64, _>(2).map_err(map_row_err)?;
                        if remaining_legacy_orders == 0 || days <= 365 {
                            sqlx::query(
                                "UPDATE membership_grants
                                 SET status = 'revoked', included_remaining_bytes = 0, revoked_at = NOW()
                                 WHERE grant_id = $1",
                            )
                            .bind(&gid)
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| map_pg_err("回收历史回填会员授权失败", e))?;
                        } else {
                            let new_days = i32::try_from(days - 365).unwrap_or(1);
                            let new_inc = (inc_rem - ONE_TB_BYTES).max(0);
                            sqlx::query(
                                "UPDATE membership_grants
                                 SET days = $2, included_remaining_bytes = $3
                                 WHERE grant_id = $1",
                            )
                            .bind(&gid)
                            .bind(new_days)
                            .bind(new_inc)
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| map_pg_err("扣减历史回填会员天数失败", e))?;
                        }
                    }
                }

                let ledger_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM membership_grants WHERE user_id = $1",
                )
                .bind(&user_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_pg_err("检查会员授权台账失败", e))?;

                if ledger_count > 0 {
                    let now = membership_now(&mut **tx).await?;
                    Self::recompute_membership_from_grants_tx(tx, &user_id, now).await?;
                } else {
                    sqlx::query(
                        "UPDATE memberships SET status = 'expired', expires_at = NOW(), updated_at = NOW() WHERE user_id = $1",
                    )
                    .bind(&user_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| map_pg_err("收回会员权益失败", e))?;

                    sqlx::query(
                        "UPDATE relay_quotas SET included_remaining_bytes = 0, updated_at = NOW() WHERE user_id = $1",
                    )
                    .bind(&user_id)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| map_pg_err("清零赠送流量配额失败", e))?;
                }
            } else if sku == "relay_topup_1tb_3usd" {
                let matched_batch = sqlx::query(
                    "SELECT batch_id, remaining_bytes
                     FROM quota_topup_batches
                     WHERE order_id = $1 AND status = 'active'
                     FOR UPDATE",
                )
                .bind(order_id)
                .fetch_optional(&mut **tx)
                .await
                .map_err(|e| map_pg_err("查询指定订单加购流量批次失败", e))?;

                if let Some(mb) = matched_batch {
                    let bid = mb.try_get::<String, _>(0).map_err(map_row_err)?;
                    let rem = mb.try_get::<i64, _>(1).map_err(map_row_err)?;
                    if bid.starts_with("bat_legacy_") && rem > ONE_TB_BYTES {
                        let new_rem = (rem - ONE_TB_BYTES).max(0);
                        sqlx::query(
                            "UPDATE quota_topup_batches
                             SET remaining_bytes = $2, order_id = NULL
                             WHERE batch_id = $1",
                        )
                        .bind(&bid)
                        .bind(new_rem)
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| map_pg_err("扣减多单历史回填加购流量批次失败", e))?;
                    } else {
                        sqlx::query(
                            "UPDATE quota_topup_batches
                             SET status = 'revoked', remaining_bytes = 0, revoked_at = NOW()
                             WHERE batch_id = $1",
                        )
                        .bind(&bid)
                        .execute(&mut **tx)
                        .await
                        .map_err(|e| map_pg_err("回收指定订单加购流量批次失败", e))?;
                    }
                } else {
                    // R-10 fallback: deduct up to 1TB across active legacy `bat_legacy_*` batches
                    // (`order_id IS NULL`, or multi-TB legacy batch with `remaining_bytes > ONE_TB_BYTES`).
                    let legacy_batches = sqlx::query(
                        "SELECT batch_id, remaining_bytes
                         FROM quota_topup_batches
                         WHERE user_id = $1
                           AND batch_id LIKE 'bat_legacy_%'
                           AND status = 'active'
                           AND (order_id IS NULL OR remaining_bytes > $2)
                         ORDER BY CASE WHEN order_id IS NULL THEN 0 ELSE 1 END, created_at DESC, batch_id DESC
                         FOR UPDATE",
                    )
                    .bind(&user_id)
                    .bind(ONE_TB_BYTES)
                    .fetch_all(&mut **tx)
                    .await
                    .map_err(|e| map_pg_err("查找历史回填加购流量批次失败", e))?;

                    let mut to_deduct = ONE_TB_BYTES;
                    for br in legacy_batches {
                        if to_deduct <= 0 {
                            break;
                        }
                        let bid = br.try_get::<String, _>(0).map_err(map_row_err)?;
                        let rem = br.try_get::<i64, _>(1).map_err(map_row_err)?;
                        let take = to_deduct.min(rem.max(0));
                        let new_rem = (rem - take).max(0);
                        if new_rem == 0 {
                            sqlx::query(
                                "UPDATE quota_topup_batches
                                 SET remaining_bytes = 0, status = 'revoked', revoked_at = NOW()
                                 WHERE batch_id = $1",
                            )
                            .bind(&bid)
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| map_pg_err("回收历史回填加购流量批次失败", e))?;
                        } else {
                            sqlx::query(
                                "UPDATE quota_topup_batches
                                 SET remaining_bytes = $2
                                 WHERE batch_id = $1",
                            )
                            .bind(&bid)
                            .bind(new_rem)
                            .execute(&mut **tx)
                            .await
                            .map_err(|e| map_pg_err("扣减历史回填加购流量批次失败", e))?;
                        }
                        to_deduct -= take;
                    }
                }

                let batch_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM quota_topup_batches WHERE user_id = $1",
                )
                .bind(&user_id)
                .fetch_one(&mut **tx)
                .await
                .map_err(|e| map_pg_err("检查加购流量批次台账失败", e))?;

                if batch_count > 0 {
                    Self::recompute_topup_from_batches_tx(tx, &user_id).await?;
                } else {
                    sqlx::query(
                        "UPDATE relay_quotas
                         SET topup_remaining_bytes = GREATEST(0::BIGINT, topup_remaining_bytes - $2), updated_at = NOW()
                         WHERE user_id = $1",
                    )
                    .bind(&user_id)
                    .bind(ONE_TB_BYTES)
                    .execute(&mut **tx)
                    .await
                    .map_err(|e| map_pg_err("扣减已退款加购流量包失败", e))?;
                }
            }
        }

        Ok(true)
    }

    /// S3 + N-40 + N-41 + R4-15: Revert an order stuck in `refund_pending` back to `paid` when upstream async refund
    /// fails/cancels, recording a durable `failed_re:<id>` tombstone and enforcing strict `refund_provider_id`
    /// or `refund_attempt_id` correlation so stale/unattributed failure webhooks can NEVER revert or overwrite
    /// a newer refund attempt (even while `refund_provider_id IS NULL`).
    pub async fn revert_failed_refund_pending(
        &self,
        order_id: &str,
        channel_status: &str,
        refund_provider_id: Option<&str>,
        refund_attempt_id: Option<&str>,
    ) -> Result<bool, CloudError> {
        let clean_status = channel_status.trim();
        let status_val = if clean_status.is_empty() {
            "failed"
        } else {
            clean_status
        };
        let clean_prov_id = refund_provider_id.map(str::trim).filter(|s| !s.is_empty());
        let clean_attempt_id = refund_attempt_id.map(str::trim).filter(|s| !s.is_empty());

        let mut tx = self.begin_tx().await?;
        Self::lock_order_refund_tx(&mut tx, order_id).await?;

        // N-40 / N-41 / R4-15: Always record a durable failure tombstone (`amount_cents = 0`) when provider refund ID is present.
        if let Some(re_id) = clean_prov_id {
            let tombstone_key = format!("failed_re:{re_id}");
            sqlx::query(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 SELECT $1, order_id, 0, NOW() FROM billing_orders WHERE order_id = $2
                 ON CONFLICT (refund_key) DO NOTHING",
            )
            .bind(&tombstone_key)
            .bind(order_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入退款失败墓碑记录失败", e))?;
        }

        let res = sqlx::query(
            "UPDATE billing_orders
             SET status = 'paid',
                 refund_channel_status = $2,
                 refund_provider_id = COALESCE(refund_provider_id, $3)
             WHERE order_id = $1
               AND status = 'refund_pending'
               AND (
                   ($3::TEXT IS NOT NULL AND refund_provider_id IS NOT NULL AND refund_provider_id = $3)
                   OR ($4::TEXT IS NOT NULL AND refund_attempt_id IS NOT NULL AND refund_attempt_id = $4)
               )",
        )
        .bind(order_id)
        .bind(status_val)
        .bind(clean_prov_id)
        .bind(clean_attempt_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("回滚异步退款失败订单状态失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交回滚异步退款失败状态事务失败", e))?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn ingest_relay_usage(
        &self,
        reports: &[RelayUsageItem],
    ) -> Result<(u32, u32, BTreeMap<String, UserRelayBalance>), CloudError> {
        let mut tx = self.begin_tx().await?;
        let mut applied = 0u32;
        let mut duplicates = 0u32;

        // Acquire per-user ledger advisory locks in deterministic sorted order to prevent deadlocks.
        let touched_users: BTreeSet<&str> = reports.iter().map(|r| r.user_id.as_str()).collect();
        let unique_users: BTreeSet<&str> = reports
            .iter()
            .filter(|r| r.bytes > 0 || (r.bytes == 0 && r.finalize))
            .map(|r| r.user_id.as_str())
            .collect();
        for uid in unique_users {
            Self::lock_user_ledger_tx(&mut tx, uid).await?;
        }

        let now = membership_now(&mut *tx).await?;
        for rep in reports {
            if rep.bytes < 0 || (rep.bytes == 0 && !rep.finalize) {
                continue;
            }
            let rsv_opt = rep
                .reservation_id
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty());
            let res = sqlx::query(
                "INSERT INTO relay_usage_events (event_id, user_id, shared_project_id, reservation_id, bytes, created_at)
                 VALUES ($1, $2, $3, $4, $5, NOW())
                 ON CONFLICT (event_id) DO NOTHING",
            )
            .bind(&rep.event_id)
            .bind(&rep.user_id)
            .bind(&rep.shared_project_id)
            .bind(rsv_opt)
            .bind(rep.bytes)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入中转用量事件失败", e))?;

            if res.rows_affected() == 0 {
                duplicates = duplicates.saturating_add(1);
                continue;
            }

            if rep.bytes > 0 {
                let quota_row = sqlx::query(
                    "SELECT included_remaining_bytes, topup_remaining_bytes
                     FROM relay_quotas WHERE user_id = $1 FOR UPDATE",
                )
                .bind(&rep.user_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("锁定用户中转配额失败", e))?;

                let (inc, top) = match quota_row {
                    Some(r) => (
                        r.try_get::<i64, _>(0).map_err(map_row_err)?,
                        r.try_get::<i64, _>(1).map_err(map_row_err)?,
                    ),
                    None => (0, 0),
                };

                let grant_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM membership_grants WHERE user_id = $1",
                )
                .bind(&rep.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询会员授权批次数量失败", e))?;

                let (from_inc, new_inc) = if grant_count > 0 {
                    let g_rows = sqlx::query(
                        "SELECT grant_id,
                                to_char(granted_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                                days::BIGINT,
                                included_remaining_bytes
                         FROM membership_grants
                         WHERE user_id = $1 AND status = 'active'
                         ORDER BY granted_at ASC, CASE WHEN grant_id LIKE 'mgr_legacy_%' THEN 0 ELSE 1 END ASC, grant_id ASC
                         FOR UPDATE",
                    )
                    .bind(&rep.user_id)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("锁定有效会员赠送流量批次失败", e))?;

                    let mut inputs = Vec::with_capacity(g_rows.len());
                    for r in g_rows {
                        let grant_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
                        let granted_str = r.try_get::<String, _>(1).map_err(map_row_err)?;
                        let days = r.try_get::<i64, _>(2).map_err(map_row_err)?;
                        let g_rem = r.try_get::<i64, _>(3).map_err(map_row_err)?;
                        let dt = DateTime::parse_from_rfc3339(&granted_str)
                            .map(|d| d.with_timezone(&Utc))
                            .unwrap_or(now);
                        inputs.push(MembershipGrantWindowInput {
                            grant_id,
                            granted_at: dt,
                            days,
                            included_remaining_bytes: g_rem.max(0),
                        });
                    }
                    let windows = compute_chained_membership_windows(&inputs);

                    if let Some(active_win) = select_active_membership_window(&windows, now) {
                        let take = rep.bytes.min(active_win.included_remaining_bytes);
                        if take > 0 {
                            sqlx::query(
                                "UPDATE membership_grants
                                 SET included_remaining_bytes = included_remaining_bytes - $2
                                 WHERE grant_id = $1",
                            )
                            .bind(&active_win.grant_id)
                            .bind(take)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| map_pg_err("扣减当期会员赠送流量批次失败", e))?;
                        }
                        let updated_inc = active_win.included_remaining_bytes.saturating_sub(take);
                        (take, updated_inc)
                    } else {
                        (0, 0)
                    }
                } else {
                    let take = rep.bytes.min(inc);
                    (take, inc.saturating_sub(take))
                };

                let overflow = rep.bytes.saturating_sub(from_inc);
                let batch_count: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM quota_topup_batches WHERE user_id = $1",
                )
                .bind(&rep.user_id)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询加购流量批次数量失败", e))?;

                let new_top = if batch_count > 0 {
                    if overflow > 0 {
                        let b_rows = sqlx::query(
                            "SELECT batch_id, remaining_bytes
                             FROM quota_topup_batches
                             WHERE user_id = $1 AND status = 'active' AND remaining_bytes > 0
                             ORDER BY created_at ASC, batch_id ASC
                             FOR UPDATE",
                        )
                        .bind(&rep.user_id)
                        .fetch_all(&mut *tx)
                        .await
                        .map_err(|e| map_pg_err("锁定有效加购流量批次失败", e))?;

                        let mut rem = overflow;
                        for r in b_rows {
                            if rem <= 0 {
                                break;
                            }
                            let batch_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
                            let b_rem = r.try_get::<i64, _>(1).map_err(map_row_err)?;
                            let take = rem.min(b_rem);
                            sqlx::query(
                                "UPDATE quota_topup_batches
                                 SET remaining_bytes = remaining_bytes - $2,
                                     consumed_bytes = consumed_bytes + $2
                                 WHERE batch_id = $1",
                            )
                            .bind(&batch_id)
                            .bind(take)
                            .execute(&mut *tx)
                            .await
                            .map_err(|e| map_pg_err("FIFO 扣减加购流量批次失败", e))?;
                            rem -= take;
                        }
                    }
                    sqlx::query_scalar::<_, i64>(
                        "SELECT COALESCE(SUM(remaining_bytes), 0)::BIGINT
                         FROM quota_topup_batches
                         WHERE user_id = $1 AND status = 'active'",
                    )
                    .bind(&rep.user_id)
                    .fetch_one(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("汇总加购流量包剩余字节失败", e))?
                } else {
                    let from_top = overflow.min(top);
                    top.saturating_sub(from_top)
                };

                let _ = sqlx::query(
                    "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
                     VALUES ($1, 0, 0, $2, NOW())
                     ON CONFLICT (user_id) DO UPDATE SET
                       included_remaining_bytes = $3,
                       topup_remaining_bytes = $4,
                       total_used_bytes = relay_quotas.total_used_bytes + $2,
                       updated_at = NOW()",
                )
                .bind(&rep.user_id)
                .bind(rep.bytes)
                .bind(new_inc)
                .bind(new_top)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("扣减中转流量台账失败", e))?;
            }

            let mut reservation_updated = false;
            if let Some(rsv_id) = rsv_opt {
                let rsv_res = sqlx::query(
                    "UPDATE relay_quota_reservations
                     SET consumed_bytes = LEAST(reserved_bytes, consumed_bytes + $2),
                         status = CASE
                             WHEN $3 = TRUE AND status = 'active' THEN 'settled'
                             WHEN status = 'active' AND consumed_bytes + $2 >= reserved_bytes THEN 'settled'
                             ELSE status
                         END,
                         updated_at = NOW()
                     WHERE reservation_id = $1 AND user_id = $4",
                )
                .bind(rsv_id)
                .bind(rep.bytes)
                .bind(rep.finalize)
                .bind(&rep.user_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("更新中转流量预留台账失败", e))?;
                reservation_updated = rsv_res.rows_affected() > 0;
            }

            if rep.bytes > 0 || reservation_updated {
                applied = applied.saturating_add(1);
            }
        }

        let mut user_balances = BTreeMap::new();
        for uid in touched_users {
            let row = sqlx::query(
                "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes
                 FROM relay_quotas WHERE user_id = $1",
            )
            .bind(uid)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("读取中转用量同步余额失败", e))?;
            let (inc, top, used) = match row {
                Some(r) => (
                    r.try_get::<i64, _>(0).map_err(map_row_err)?,
                    r.try_get::<i64, _>(1).map_err(map_row_err)?,
                    r.try_get::<i64, _>(2).map_err(map_row_err)?,
                ),
                None => (0, 0, 0),
            };
            user_balances.insert(
                uid.to_string(),
                UserRelayBalance {
                    total_used_bytes: used.max(0) as u64,
                    remaining_bytes: inc.max(0).saturating_add(top.max(0)) as u64,
                },
            );
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交中转用量扣减事务失败", e))?;
        Ok((applied, duplicates, user_balances))
    }

    // =========================================================================
    // Templates & ACL CRUD
    // =========================================================================

    pub async fn list_templates(
        &self,
        user_id: Option<&str>,
        filters: &TemplateListFilters,
    ) -> Result<crate::templates::TemplateListPage, CloudError> {
        let fetch_limit = i64::from(filters.limit.saturating_add(1));
        let (c_off, c_at, c_id) = match &filters.cursor {
            Some(c) => (Some(c.is_official), Some(c.created_at.as_str()), Some(c.id.as_str())),
            None => (None, None, None),
        };
        let rows = sqlx::query(
            "SELECT t.id, t.owner_user_id, t.slug, t.name, t.profile, t.visibility,
                    t.latest_version, t.status, t.description,
                    to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    t.is_official, t.primary_category, t.category, t.tags_json, t.license, t.upstream_url
             FROM templates t
             WHERE t.status = 'active'
               AND (
                 t.visibility = 'free_public'
                 OR ($1::text IS NOT NULL AND (
                      t.owner_user_id = $1
                      OR EXISTS (
                          SELECT 1 FROM template_grants g
                          WHERE g.template_id = t.id AND g.grantee_user_id = $1 AND g.revoked_at IS NULL
                      )
                 ))
               )
               AND ($2::text IS NULL OR t.profile = $2)
               AND ($3::text IS NULL OR t.primary_category = $3)
               AND ($4::text IS NULL OR t.category = $4 OR t.primary_category = $4)
               AND ($5::boolean IS NULL OR t.is_official = $5)
               AND ($6::text IS NULL OR t.visibility = $6)
               AND ($7::text IS NULL OR (
                    t.name ILIKE $7 ESCAPE '\\'
                    OR t.slug ILIKE $7 ESCAPE '\\'
                    OR t.description ILIKE $7 ESCAPE '\\'
                    OR t.tags_json ILIKE $7 ESCAPE '\\'
               ))
               AND (
                 $8::boolean IS NULL OR
                 (t.is_official < $8) OR
                 (t.is_official = $8 AND to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') < $9) OR
                 (t.is_official = $8 AND to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"') = $9 AND t.id < $10)
               )
             ORDER BY t.is_official DESC, t.created_at DESC, t.id DESC
             LIMIT $11",
        )
        .bind(user_id)
        .bind(filters.profile.as_deref())
        .bind(filters.primary_category.as_deref())
        .bind(filters.category.as_deref())
        .bind(filters.is_official)
        .bind(filters.visibility.as_deref())
        .bind(filters.q_like.as_deref())
        .bind(c_off)
        .bind(c_at)
        .bind(c_id)
        .bind(fetch_limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板目录失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let tags_json = r.try_get::<String, _>(13).map_err(map_row_err)?;
            let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
            let category = r.try_get::<String, _>(12).map_err(map_row_err)?;
            let raw_primary = r.try_get::<String, _>(11).map_err(map_row_err)?;
            let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
                wpmmcc_protocol::infer_primary_category(&category).to_string()
            } else {
                raw_primary
            };
            out.push(TemplateCatalogItem {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                owner_user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
                slug: r.try_get::<String, _>(2).map_err(map_row_err)?,
                name: r.try_get::<String, _>(3).map_err(map_row_err)?,
                profile: r.try_get::<String, _>(4).map_err(map_row_err)?,
                visibility: r.try_get::<String, _>(5).map_err(map_row_err)?,
                latest_version: r.try_get::<String, _>(6).map_err(map_row_err)?,
                status: r.try_get::<String, _>(7).map_err(map_row_err)?,
                description: r.try_get::<String, _>(8).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(9).map_err(map_row_err)?,
                is_official: r.try_get::<bool, _>(10).map_err(map_row_err)?,
                primary_category,
                category,
                tags,
                license: r.try_get::<String, _>(14).map_err(map_row_err)?,
                upstream_url: r.try_get::<String, _>(15).map_err(map_row_err)?,
            });
        }
        Ok(crate::templates::paginate_template_rows(out, filters.limit))
    }

    pub async fn check_can_publish_template(&self, user_id: &str) -> Result<(), CloudError> {
        if !self.is_active_paid_member(user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "仅限 $15/年 有效付费会员发布云端模板".to_string(),
            ));
        }
        let cur_count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM templates WHERE owner_user_id = $1 AND status != 'deleted'",
        )
        .bind(user_id)
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("统计用户已发布模板数失败", e))?;
        if cur_count >= MAX_PUBLISHED_TEMPLATES {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
            )));
        }
        Ok(())
    }

    pub async fn insert_template(&self, rec: &NewTemplateRecord<'_>) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        if !rec.is_official {
            let lock_key = format!("user_templates:{}", rec.owner_user_id);
            sqlx::query(PG_LOCK_USER_TEMPLATES_SQL)
                .bind(lock_key)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("获取用户模板配额事务咨询锁失败", e))?;

            if !Self::is_active_paid_member_tx(&mut tx, rec.owner_user_id).await? {
                return Err(CloudError::ForbiddenQuota(
                    "仅限 $15/年 有效付费会员发布云端模板".to_string(),
                ));
            }
            let cur_count: i64 = sqlx::query_scalar(
                "SELECT COUNT(*)::BIGINT FROM templates WHERE owner_user_id = $1 AND status != 'deleted'",
            )
            .bind(rec.owner_user_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_pg_err("事务内统计用户已发布模板数失败", e))?;
            if cur_count >= MAX_PUBLISHED_TEMPLATES {
                return Err(CloudError::ForbiddenQuota(format!(
                    "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
                )));
            }
        }
        sqlx::query(
            "INSERT INTO templates (id, owner_user_id, slug, name, profile, visibility, latest_version, status, file_path, package_sha256, description, review_status, security_scan_json, rejection_reason, is_official, primary_category, category, tags_json, license, upstream_url, org_id, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, '', $14, $15, $16, $17, $18, $19, $20, $21::timestamptz)",
        )
        .bind(rec.tpl_id)
        .bind(rec.owner_user_id)
        .bind(rec.slug)
        .bind(rec.name)
        .bind(rec.profile)
        .bind(rec.visibility)
        .bind(rec.version)
        .bind(rec.status)
        .bind(rec.file_path)
        .bind(rec.package_sha256)
        .bind(rec.description)
        .bind(rec.review_status)
        .bind(rec.security_scan_json)
        .bind(rec.is_official)
        .bind(rec.primary_category)
        .bind(rec.category)
        .bind(rec.tags_json)
        .bind(rec.license)
        .bind(rec.upstream_url)
        .bind(rec.org_id)
        .bind(rec.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            map_pg_unique_or_internal(
                "保存云端模板记录失败",
                &format!("同一账号下模板 slug `{}` 已存在", rec.slug),
                e,
            )
        })?;

        sqlx::query(
            "INSERT INTO template_versions (id, template_id, version, file_path, package_sha256, changelog, created_at)
             VALUES ($1, $2, $3, $4, $5, '', $6::timestamptz)",
        )
        .bind(rec.version_id)
        .bind(rec.tpl_id)
        .bind(rec.version)
        .bind(rec.file_path)
        .bind(rec.package_sha256)
        .bind(rec.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入模板初始版本记录失败", e))?;

        if let Some(actor) = rec.admin_actor {
            Self::insert_audit_log_tx(
                &mut tx,
                actor,
                "template.official_publish",
                rec.tpl_id,
                &serde_json::json!({
                    "slug": rec.slug,
                    "profile": rec.profile,
                    "version": rec.version,
                    "primary_category": rec.primary_category,
                    "category": rec.category,
                    "license": rec.license,
                    "upstream_url": rec.upstream_url,
                    "package_sha256": rec.package_sha256
                }),
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交保存模板事务失败", e))?;
        Ok(())
    }

    pub async fn get_template_for_version_publish(
        &self,
        tpl_id: &str,
    ) -> Result<Option<TemplateVersionTarget>, CloudError> {
        let row = sqlx::query(
            "SELECT id, owner_user_id, profile, visibility, is_official, primary_category, category, tags_json, latest_version, status
             FROM templates
             WHERE id = $1 AND status != 'deleted'",
        )
        .bind(tpl_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板版本发布目标失败", e))?;

        let Some(r) = row else {
            return Ok(None);
        };
        let tags_json = r.try_get::<String, _>(7).map_err(map_row_err)?;
        let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
        let category = r.try_get::<String, _>(6).map_err(map_row_err)?;
        let raw_primary = r.try_get::<String, _>(5).map_err(map_row_err)?;
        let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
            wpmmcc_protocol::infer_primary_category(&category).to_string()
        } else {
            raw_primary
        };
        Ok(Some(TemplateVersionTarget {
            id: r.try_get::<String, _>(0).map_err(map_row_err)?,
            owner_user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
            profile: r.try_get::<String, _>(2).map_err(map_row_err)?,
            visibility: r.try_get::<String, _>(3).map_err(map_row_err)?,
            is_official: r.try_get::<bool, _>(4).map_err(map_row_err)?,
            primary_category,
            category,
            tags,
            latest_version: r.try_get::<String, _>(8).map_err(map_row_err)?,
            status: r.try_get::<String, _>(9).map_err(map_row_err)?,
        }))
    }

    pub async fn template_version_exists(
        &self,
        tpl_id: &str,
        version: &str,
    ) -> Result<bool, CloudError> {
        sqlx::query_scalar(TEMPLATE_VERSION_EXISTS_SQL)
            .bind(tpl_id)
            .bind(semver_without_build(version))
            .fetch_one(&self.pool)
            .await
            .map_err(|e| map_pg_err("校验模板版本号唯一性失败", e))
    }

    pub async fn publish_template_version(
        &self,
        rec: &NewTemplateVersionRecord<'_>,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let target: Option<(String, String)> = sqlx::query_as(
            "SELECT status, latest_version FROM templates WHERE id = $1 AND status != 'deleted' FOR UPDATE",
        )
        .bind(rec.tpl_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定目标模板状态失败", e))?;
        let Some((cur_status, latest)) = target else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        if rec.admin_actor.is_none() && matches!(cur_status.as_str(), "suspended" | "banned") {
            return Err(CloudError::ForbiddenQuota(
                "该模板已被平台管理员下架封禁，作者无法通过发布新版本自行恢复，请联系管理员申诉解封。"
                    .to_string(),
            ));
        }

        // Recheck under the template row lock: a concurrent upload may have committed since scan.
        ensure_semver_not_downgrade(&latest, rec.version)?;
        let exists: bool = sqlx::query_scalar(TEMPLATE_VERSION_EXISTS_SQL)
            .bind(rec.tpl_id)
            .bind(semver_without_build(rec.version))
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_pg_err("校验模板版本号唯一性失败", e))?;
        if exists {
            return Err(CloudError::Conflict(format!("模板版本 `{}` 已存在", rec.version)));
        }

        sqlx::query(
            "INSERT INTO template_versions (id, template_id, version, file_path, package_sha256, changelog, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7::timestamptz)",
        )
        .bind(rec.version_id)
        .bind(rec.tpl_id)
        .bind(rec.version)
        .bind(rec.file_path)
        .bind(rec.package_sha256)
        .bind(rec.changelog)
        .bind(rec.created_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            map_pg_unique_or_internal(
                "写入模板新版本记录失败",
                &format!("模板版本 `{}` 已存在", rec.version),
                e,
            )
        })?;

        let is_admin_update = rec.admin_actor.is_some();
        let res = if rec.promote_latest {
            sqlx::query(
                "UPDATE templates
                 SET latest_version = $2,
                     file_path = $3,
                     package_sha256 = $4,
                     security_scan_json = $5,
                     status = CASE WHEN $8 THEN $6 WHEN status IN ('suspended', 'banned') THEN status ELSE $6 END,
                     review_status = $7,
                     rejection_reason = ''
                 WHERE id = $1 AND ($8 OR status NOT IN ('suspended', 'banned'))",
            )
            .bind(rec.tpl_id)
            .bind(rec.version)
            .bind(rec.file_path)
            .bind(rec.package_sha256)
            .bind(rec.security_scan_json)
            .bind(rec.status)
            .bind(rec.review_status)
            .bind(is_admin_update)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新模板最新版本信息失败", e))?
        } else {
            // PUB-07 gray: keep prior latest_version so authorized users are not auto-pushed.
            sqlx::query(
                "UPDATE templates
                 SET security_scan_json = $2
                 WHERE id = $1 AND ($3 OR status NOT IN ('suspended', 'banned'))",
            )
            .bind(rec.tpl_id)
            .bind(rec.security_scan_json)
            .bind(is_admin_update)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入灰度版本扫描报告失败", e))?
        };

        if res.rows_affected() == 0 {
            return Err(CloudError::ForbiddenQuota(
                "该模板已被平台管理员下架封禁，无法发布新版本".to_string(),
            ));
        }

        if let Some(actor) = rec.admin_actor {
            Self::insert_audit_log_tx(
                &mut tx,
                actor,
                "template.official_version",
                rec.tpl_id,
                &serde_json::json!({
                    "version": rec.version,
                    "changelog": rec.changelog,
                    "package_sha256": rec.package_sha256
                }),
            )
            .await?;
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交发布模板新版本事务失败", e))?;
        Ok(())
    }

    /// PUB-07: promote an existing version row to `templates.latest_version` (sqlite twin).
    pub async fn promote_template_version_to_latest(
        &self,
        tpl_id: &str,
        version: &str,
    ) -> Result<PromoteGrayVersionResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let latest: Option<String> = sqlx::query_scalar(
            "SELECT latest_version FROM templates WHERE id = $1 AND status != 'deleted' FOR UPDATE",
        )
        .bind(tpl_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定模板以提升版本失败", e))?;
        let Some(previous_latest) = latest else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };

        let ver_row: Option<(String, String, String)> = sqlx::query_as(
            "SELECT version, file_path, package_sha256 FROM template_versions
             WHERE template_id = $1 AND split_part(version, '+', 1) = $2
             LIMIT 1",
        )
        .bind(tpl_id)
        .bind(semver_without_build(version))
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询待提升模板版本失败", e))?;
        let Some((stored_version, file_path, package_sha256)) = ver_row else {
            return Err(CloudError::NotFound(format!(
                "模板版本 `{version}` 不存在"
            )));
        };

        ensure_semver_not_downgrade(&previous_latest, &stored_version)?;

        let res = sqlx::query(
            "UPDATE templates
             SET latest_version = $2,
                 file_path = $3,
                 package_sha256 = $4
             WHERE id = $1 AND status != 'deleted'",
        )
        .bind(tpl_id)
        .bind(&stored_version)
        .bind(&file_path)
        .bind(&package_sha256)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("提升模板 latest_version 失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }

        let grantee_ids: Vec<String> = sqlx::query_scalar(
            "SELECT grantee_user_id FROM template_grants
             WHERE template_id = $1 AND revoked_at IS NULL
             ORDER BY grantee_user_id",
        )
        .bind(tpl_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_pg_err("列举模板授权用户失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交模板版本提升事务失败", e))?;

        Ok(PromoteGrayVersionResult {
            template_id: tpl_id.to_string(),
            version: stored_version.clone(),
            previous_latest_version: previous_latest,
            latest_version: stored_version,
            grantee_ids,
        })
    }

    pub async fn grant_csv(
        &self,
        tpl_id: &str,
        owner_id: &str,
        csv_text: &str,
    ) -> Result<(u32, u32, u32), CloudError> {
        let tokens = crate::templates::parse_csv_grant_tokens(csv_text);
        self.grant_csv_tokens(tpl_id, owner_id, &tokens).await
    }

    /// PERF-03: set-based CSV grant resolution (chunked IN queries + batch upsert).
    pub async fn grant_csv_tokens(
        &self,
        tpl_id: &str,
        owner_id: &str,
        tokens: &[String],
    ) -> Result<(u32, u32, u32), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;

        let mut granted_count = 0u32;
        let mut skipped_unregistered = 0u32;
        let mut skipped_unpaid = 0u32;

        for chunk in tokens.chunks(crate::templates::CSV_GRANT_CHUNK_SIZE) {
            let emails: Vec<String> = chunk
                .iter()
                .filter(|t| t.contains('@'))
                .cloned()
                .collect();
            let ids: Vec<String> = chunk
                .iter()
                .filter(|t| !t.contains('@'))
                .cloned()
                .collect();
            let mut pending: std::collections::HashSet<String> =
                chunk.iter().cloned().collect();
            let mut resolved_uids: std::collections::HashSet<String> =
                std::collections::HashSet::new();

            if !emails.is_empty() {
                let rows = sqlx::query("SELECT id, email FROM users WHERE email = ANY($1)")
                    .bind(&emails)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("按邮箱批量查找被授权用户失败", e))?;
                for r in rows {
                    let uid: String = r.try_get(0).map_err(map_row_err)?;
                    let email: String = r.try_get(1).map_err(map_row_err)?;
                    pending.remove(&email);
                    resolved_uids.insert(uid);
                }
            }
            if !ids.is_empty() {
                let rows = sqlx::query("SELECT id FROM users WHERE id = ANY($1)")
                    .bind(&ids)
                    .fetch_all(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("按 ID 批量查找被授权用户失败", e))?;
                for r in rows {
                    let uid: String = r.try_get(0).map_err(map_row_err)?;
                    pending.remove(&uid);
                    resolved_uids.insert(uid);
                }
            }

            skipped_unregistered =
                skipped_unregistered.saturating_add(pending.len() as u32);

            for uid in resolved_uids {
                if !Self::is_active_paid_member_tx(&mut tx, &uid).await? {
                    skipped_unpaid = skipped_unpaid.saturating_add(1);
                    continue;
                }
                sqlx::query(
                    "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
                     VALUES ($1, $2, 'csv_batch', NOW(), NULL)
                     ON CONFLICT (template_id, grantee_user_id) DO UPDATE SET
                       grant_source = 'csv_batch',
                       granted_at = NOW(),
                       revoked_at = NULL",
                )
                .bind(tpl_id)
                .bind(&uid)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("写入模板 CSV 授权失败", e))?;
                granted_count = granted_count.saturating_add(1);
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交模板批量授权事务失败", e))?;
        Ok((granted_count, skipped_unregistered, skipped_unpaid))
    }

    pub async fn create_invite_code(
        &self,
        tpl_id: &str,
        owner_id: &str,
        code_hash: &str,
        max_uses: i64,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;

        // STAB-06: app validates 1..=10000; PG INT + CHECK match (no silent i32::MAX clamp).
        let max_uses_i32 = i32::try_from(max_uses).map_err(|_| {
            CloudError::BadRequest("max_uses 超出 PostgreSQL INT 可表示范围".to_string())
        })?;
        sqlx::query(
            "INSERT INTO template_invite_codes (code_hash, template_id, max_uses, used_count, expires_at, created_at)
             VALUES ($1, $2, $3, 0, $4::timestamptz, $5::timestamptz)",
        )
        .bind(code_hash)
        .bind(tpl_id)
        .bind(max_uses_i32)
        .bind(exp_str)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| {
            // PUB-04: unique code_hash → 409 Conflict (not 500).
            map_pg_unique_or_internal(
                "创建模板邀请兑换码失败",
                "兑换码冲突，请更换后重试",
                e,
            )
        })?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交创建邀请码事务失败", e))?;
        Ok(())
    }

    pub async fn deactivate_invite_code(
        &self,
        tpl_id: &str,
        owner_id: &str,
        code_hash: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;
        let res = sqlx::query(
            "UPDATE template_invite_codes SET disabled_at = COALESCE(disabled_at, NOW())
             WHERE template_id = $1 AND code_hash = $2",
        )
        .bind(tpl_id)
        .bind(code_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("停用模板兑换码失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("兑换码无效".to_string()));
        }
        tx.commit().await.map_err(|e| map_pg_err("提交停用邀请码事务失败", e))
    }

    pub async fn redeem_invite_code(
        &self,
        user_id: &str,
        code_hash: &str,
    ) -> Result<(String, bool), CloudError> {
        let mut tx = self.begin_tx().await?;
        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "使用受邀兑换码领取指定模板权限前，请先开通 $15/年 付费会员".to_string(),
            ));
        }

        let row = sqlx::query(
            "SELECT template_id, max_uses::BIGINT, used_count::BIGINT,
                    (expires_at IS NOT NULL AND expires_at < NOW())
             FROM template_invite_codes WHERE code_hash = $1 AND disabled_at IS NULL FOR UPDATE",
        )
        .bind(code_hash)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询模板兑换码失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("兑换码无效".to_string()));
        };
        let tpl_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let max_uses = r.try_get::<i64, _>(1).map_err(map_row_err)?;
        let used_count = r.try_get::<i64, _>(2).map_err(map_row_err)?;
        let expired = r.try_get::<bool, _>(3).map_err(map_row_err)?;

        if expired {
            return Err(CloudError::BadRequest("兑换码已过期".to_string()));
        }

        // H05 thin visibility guard: delisted/suspended templates refuse redeem (reuse status).
        let tpl_status: Option<String> =
            sqlx::query_scalar("SELECT status FROM templates WHERE id = $1")
                .bind(&tpl_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询兑换码关联模板状态失败", e))?;
        match tpl_status.as_deref() {
            Some("active") => {}
            Some(_) => {
                return Err(CloudError::ForbiddenQuota(
                    "该模板已被下架或处于不可兑换状态".to_string(),
                ));
            }
            None => return Err(CloudError::NotFound("兑换码无效".to_string())),
        }

        // K02: Idempotent redemption — return already_granted=true without incrementing used_count
        // or failing on max_uses when the user already holds an active grant.
        let already_granted: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1 FROM template_grants
                WHERE template_id = $1 AND grantee_user_id = $2 AND revoked_at IS NULL
             )",
        )
        .bind(&tpl_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("检查已有模板授权失败", e))?;
        if already_granted {
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交幂等兑换码事务失败", e))?;
            return Ok((tpl_id, true));
        }

        if used_count >= max_uses {
            return Err(CloudError::ForbiddenQuota("兑换码领取人数已满".to_string()));
        }

        sqlx::query(
            "UPDATE template_invite_codes SET used_count = used_count + 1 WHERE code_hash = $1",
        )
        .bind(code_hash)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("递增兑换码使用次数失败", e))?;

        sqlx::query(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES ($1, $2, 'invite_code', NOW(), NULL)
             ON CONFLICT (template_id, grantee_user_id) DO UPDATE SET
               grant_source = 'invite_code',
               granted_at = NOW(),
               revoked_at = NULL",
        )
        .bind(&tpl_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入兑换码授权失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交兑换码事务失败", e))?;
        Ok((tpl_id, false))
    }

    pub async fn record_grant_webhook_nonce(
        &self,
        nonce: &str,
        tpl_id: &str,
        now_unix: i64,
        expires_at: i64,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query("DELETE FROM grant_webhook_nonces WHERE expires_at <= $1")
            .bind(now_unix)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理过期 Grant Webhook Nonce 失败", e))?;
        let res = sqlx::query(
            "INSERT INTO grant_webhook_nonces (nonce, template_id, expires_at, created_at)
             VALUES ($1, $2, $3, NOW())
             ON CONFLICT (nonce) DO NOTHING",
        )
        .bind(nonce)
        .bind(tpl_id)
        .bind(expires_at)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("记录 Grant Webhook Nonce 失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::Conflict(
                "Webhook Nonce 已被使用（检测到重放请求）".to_string(),
            ));
        }
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交 Grant Webhook Nonce 事务失败", e))?;
        Ok(())
    }

    pub async fn grant_webhook(&self, tpl_id: &str, target: &str) -> Result<String, CloudError> {
        // Compat wrapper: nonce-less path retained for internal callers; PUB-09-TX uses
        // `grant_webhook_with_nonce` so failure never burns a webhook nonce.
        self.grant_webhook_with_nonce("", tpl_id, target, 0, 0).await
    }

    /// PUB-09-TX: record webhook nonce and grant in the same transaction.
    /// Empty `nonce` skips nonce insert (compat for nonce-less internal callers).
    pub async fn grant_webhook_with_nonce(
        &self,
        nonce: &str,
        tpl_id: &str,
        target: &str,
        now_unix: i64,
        nonce_expires_at: i64,
    ) -> Result<String, CloudError> {
        let mut tx = self.begin_tx().await?;
        if !nonce.is_empty() {
            sqlx::query("DELETE FROM grant_webhook_nonces WHERE expires_at <= $1")
                .bind(now_unix)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("清理过期 Grant Webhook Nonce 失败", e))?;
            let res = sqlx::query(
                "INSERT INTO grant_webhook_nonces (nonce, template_id, expires_at, created_at)
                 VALUES ($1, $2, $3, NOW())
                 ON CONFLICT (nonce) DO NOTHING",
            )
            .bind(nonce)
            .bind(tpl_id)
            .bind(nonce_expires_at)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("记录 Grant Webhook Nonce 失败", e))?;
            if res.rows_affected() == 0 {
                return Err(CloudError::Conflict(
                    "Webhook Nonce 已被使用（检测到重放请求）".to_string(),
                ));
            }
        }

        let tpl_exists: Option<String> = sqlx::query_scalar(
            "SELECT id FROM templates WHERE id = $1 AND status != 'deleted'",
        )
        .bind(tpl_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("校验 Webhook 授权模板是否存在失败", e))?;
        if tpl_exists.is_none() {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }

        let uid: Option<String> =
            sqlx::query_scalar("SELECT id FROM users WHERE email = $1 OR id = $2")
                .bind(target.to_ascii_lowercase())
                .bind(target)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查找 Webhook 被授权用户失败", e))?;
        let Some(uid) = uid else {
            return Err(CloudError::NotFound("目标用户未注册".to_string()));
        };

        if !Self::is_active_paid_member_tx(&mut tx, &uid).await? {
            return Err(CloudError::ForbiddenQuota(
                "被授权用户须为有效付费会员".to_string(),
            ));
        }

        sqlx::query(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES ($1, $2, 'webhook', NOW(), NULL)
             ON CONFLICT (template_id, grantee_user_id) DO UPDATE SET
               grant_source = 'webhook',
               granted_at = NOW(),
               revoked_at = NULL",
        )
        .bind(tpl_id)
        .bind(&uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入 Webhook 模板授权失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交 Webhook 授权事务失败", e))?;
        Ok(uid)
    }

    /// PUB-09-CDN: persist a one-time CDN download nonce issued at acquire time.
    pub async fn issue_cdn_download_nonce(
        &self,
        nonce: &str,
        tpl_id: &str,
        version: &str,
        user_id: &str,
        expires_at: i64,
    ) -> Result<(), CloudError> {
        sqlx::query(
            "INSERT INTO cdn_download_nonces (nonce, template_id, version, user_id, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, NOW())",
        )
        .bind(nonce)
        .bind(tpl_id)
        .bind(version)
        .bind(user_id)
        .bind(expires_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("记录 CDN 下载 Nonce 失败", e))?;
        Ok(())
    }

    /// PUB-09-CDN: consume a one-time CDN nonce (must be unconsumed and unexpired).
    pub async fn consume_cdn_download_nonce(
        &self,
        nonce: &str,
        tpl_id: &str,
        version: &str,
        user_id: &str,
        now_unix: i64,
    ) -> Result<(), CloudError> {
        let res = sqlx::query(
            "UPDATE cdn_download_nonces
             SET consumed_at = NOW()
             WHERE nonce = $1
               AND template_id = $2
               AND version = $3
               AND user_id = $4
               AND expires_at > $5
               AND consumed_at IS NULL",
        )
        .bind(nonce)
        .bind(tpl_id)
        .bind(version)
        .bind(user_id)
        .bind(now_unix)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("消费 CDN 下载 Nonce 失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::Unauthorized(
                "CDN 下载 Nonce 无效、已使用或已过期".to_string(),
            ));
        }
        Ok(())
    }

    /// PUB-09-CDN: invalidate outstanding (unconsumed) CDN URLs for a revoked grant.
    pub async fn invalidate_cdn_nonces_for_grant(
        &self,
        tpl_id: &str,
        user_id: &str,
    ) -> Result<u64, CloudError> {
        let res = sqlx::query(
            "DELETE FROM cdn_download_nonces
             WHERE template_id = $1 AND user_id = $2 AND consumed_at IS NULL",
        )
        .bind(tpl_id)
        .bind(user_id)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("撤销后清理 CDN Nonce 失败", e))?;
        Ok(res.rows_affected())
    }

    /// Returns `(owner_id, visibility, version, pkg_sha, file_path, is_official, primary_category, category)`.
    pub async fn acquire_template(
        &self,
        tpl_id: &str,
        user_id: Option<&str>,
    ) -> Result<(String, String, String, String, String, bool, String, String), CloudError> {
        let row = sqlx::query(
            "SELECT owner_user_id, visibility, latest_version, status, package_sha256, file_path,
                    is_official, primary_category, category
             FROM templates WHERE id = $1",
        )
        .bind(tpl_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板信息失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        let owner_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let visibility = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let version = r.try_get::<String, _>(2).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(3).map_err(map_row_err)?;
        let pkg_sha = r.try_get::<String, _>(4).map_err(map_row_err)?;
        let file_path = r.try_get::<String, _>(5).map_err(map_row_err)?;
        let is_official = r.try_get::<bool, _>(6).map_err(map_row_err)?;
        let raw_primary = r.try_get::<String, _>(7).map_err(map_row_err)?;
        let category = r.try_get::<String, _>(8).map_err(map_row_err)?;
        let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
            wpmmcc_protocol::infer_primary_category(&category).to_string()
        } else {
            raw_primary
        };

        if status != "active" {
            return Err(CloudError::ForbiddenQuota(
                "该模板已被平台下架或处于待审核状态".to_string(),
            ));
        }

        if visibility != "free_public" {
            let uid = user_id.ok_or_else(|| {
                CloudError::Unauthorized("付费/指定用户模板需登录后验证会员及授权资格".to_string())
            })?;
            if !self.is_active_paid_member(uid).await? {
                return Err(CloudError::ForbiddenQuota(
                    "仅限有效付费会员获取该指定模板".to_string(),
                ));
            }
            if owner_id != uid {
                let granted: Option<i32> = sqlx::query_scalar(
                    "SELECT 1 FROM template_grants WHERE template_id = $1 AND grantee_user_id = $2 AND revoked_at IS NULL",
                )
                .bind(tpl_id)
                .bind(uid)
                .fetch_optional(&self.pool)
                .await
                .map_err(|e| map_pg_err("校验模板授权记录失败", e))?;
                if granted.is_none() {
                    return Err(CloudError::ForbiddenQuota(
                        "当前账号未获得该指定模板授权".to_string(),
                    ));
                }
            }
        }

        Ok((
            owner_id,
            visibility,
            version,
            pkg_sha,
            file_path,
            is_official,
            primary_category,
            category,
        ))
    }

    /// Returns `(status, file_path, pkg_sha, is_official, owner_id, visibility)`.
    pub async fn get_template_download_info(
        &self,
        tpl_id: &str,
        version: &str,
    ) -> Result<(String, String, String, bool, String, String), CloudError> {
        let versioned = sqlx::query(
            "SELECT t.status, tv.file_path, tv.package_sha256, t.is_official,
                    t.owner_user_id, t.visibility
             FROM template_versions tv
             JOIN templates t ON t.id = tv.template_id
             WHERE tv.template_id = $1 AND tv.version = $2",
        )
        .bind(tpl_id)
        .bind(version)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板版本文件定位失败", e))?;

        let row = match versioned {
            Some(r) => Some(r),
            None => sqlx::query(
                "SELECT status, file_path, package_sha256, is_official, owner_user_id, visibility
                 FROM templates WHERE id = $1 AND latest_version = $2",
            )
            .bind(tpl_id)
            .bind(version)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("查询模板文件定位失败", e))?,
        };

        let Some(r) = row else {
            return Err(CloudError::NotFound("模板版本不存在".to_string()));
        };
        Ok((
            r.try_get::<String, _>(0).map_err(map_row_err)?,
            r.try_get::<String, _>(1).map_err(map_row_err)?,
            r.try_get::<String, _>(2).map_err(map_row_err)?,
            r.try_get::<bool, _>(3).map_err(map_row_err)?,
            r.try_get::<String, _>(4).map_err(map_row_err)?,
            r.try_get::<String, _>(5).map_err(map_row_err)?,
        ))
    }

    async fn ensure_template_owner_tx(
        tx: &mut Transaction<'_, Postgres>,
        tpl_id: &str,
        user_id: &str,
    ) -> Result<(), CloudError> {
        let owner: Option<String> = sqlx::query_scalar(
            "SELECT owner_user_id FROM templates WHERE id = $1 AND status != 'deleted'",
        )
        .bind(tpl_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("校验模板所有者失败", e))?;
        let Some(o) = owner else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        if o != user_id {
            return Err(CloudError::Unauthorized("仅模板发布者可执行授权操作".to_string()));
        }
        Ok(())
    }

    /// H05 / PUB-03: author delist via `status='suspended'`, remembering prior status/review.
    pub async fn author_delist_template(
        &self,
        tpl_id: &str,
        owner_id: &str,
    ) -> Result<String, CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;
        let row = sqlx::query(
            "SELECT status, review_status FROM templates WHERE id = $1 AND status != 'deleted' FOR UPDATE",
        )
        .bind(tpl_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询模板状态失败", e))?;
        let Some(r) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        let cur = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let review_status = r.try_get::<String, _>(1).map_err(map_row_err)?;
        if cur != "suspended" {
            sqlx::query(
                "UPDATE templates
                 SET status = 'suspended',
                     review_status = 'suspended',
                     author_delist_prior_status = $2,
                     author_delist_prior_review_status = $3
                 WHERE id = $1 AND status != 'deleted'",
            )
            .bind(tpl_id)
            .bind(&cur)
            .bind(&review_status)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("作者下架模板失败", e))?;
        }
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交作者下架事务失败", e))?;
        Ok("suspended".to_string())
    }

    /// H05 / PUB-03: author re-list — restore pre-delist status/review (never auto-approves).
    pub async fn author_relist_template(
        &self,
        tpl_id: &str,
        owner_id: &str,
    ) -> Result<(String, String), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;
        let row = sqlx::query(
            "SELECT status, review_status,
                    author_delist_prior_status, author_delist_prior_review_status
             FROM templates WHERE id = $1 AND status != 'deleted' FOR UPDATE",
        )
        .bind(tpl_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询模板状态失败", e))?;
        let Some(r) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        let cur = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let review_status = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let prior_status: Option<String> = r.try_get(2).map_err(map_row_err)?;
        let prior_review: Option<String> = r.try_get(3).map_err(map_row_err)?;
        Self::refuse_author_relist_if_admin_hold_tx(&mut tx, tpl_id, &review_status).await?;
        if cur != "suspended" {
            if matches!(cur.as_str(), "active" | "pending_review") {
                tx.commit()
                    .await
                    .map_err(|e| map_pg_err("提交作者复架事务失败", e))?;
                return Ok((cur, review_status));
            }
            return Err(CloudError::BadRequest(format!(
                "当前状态 `{cur}` 不可作者复架"
            )));
        }
        let (restore_status, restore_review) = crate::templates::author_relist_restore_targets(
            prior_status.as_deref(),
            prior_review.as_deref(),
        );
        sqlx::query(
            "UPDATE templates
             SET status = $2,
                 review_status = $3,
                 author_delist_prior_status = NULL,
                 author_delist_prior_review_status = NULL
             WHERE id = $1 AND status = 'suspended'",
        )
        .bind(tpl_id)
        .bind(&restore_status)
        .bind(&restore_review)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("作者复架模板失败", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交作者复架事务失败", e))?;
        Ok((restore_status, restore_review))
    }

    async fn refuse_author_relist_if_admin_hold_tx(
        tx: &mut Transaction<'_, Postgres>,
        tpl_id: &str,
        review_status: &str,
    ) -> Result<(), CloudError> {
        if review_status == "rejected" {
            return Err(CloudError::Forbidden(
                "模板已被平台审核拒绝，作者无法自行复架，请联系管理员".to_string(),
            ));
        }
        let last_admin: Option<String> = sqlx::query_scalar(
            "SELECT action FROM admin_audit_logs
             WHERE target_id = $1
               AND action IN (
                 'template.suspend',
                 'template.review.suspend',
                 'template.review.reject',
                 'template.review.approve',
                 'admin.template.unsuspend'
               )
             ORDER BY created_at DESC
             LIMIT 1",
        )
        .bind(tpl_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("查询管理员下架审计失败", e))?;
        if let Some(action) = last_admin
            && action != "admin.template.unsuspend"
            && action != "template.review.approve"
        {
            return Err(CloudError::Forbidden(
                "模板已被平台管理员下架封禁，作者无法自行复架，请联系管理员申诉解封"
                    .to_string(),
            ));
        }
        Ok(())
    }

    /// H05 / PUB-03: author revoke — set existing `template_grants.revoked_at`.
    pub async fn author_revoke_template_grant(
        &self,
        tpl_id: &str,
        owner_id: &str,
        grantee_token: &str,
    ) -> Result<(String, String), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_template_owner_tx(&mut tx, tpl_id, owner_id).await?;

        let grantee_uid: Option<String> = if grantee_token.contains('@') {
            sqlx::query_scalar("SELECT id FROM users WHERE email = $1")
                .bind(grantee_token.to_ascii_lowercase())
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("按邮箱查找被授权用户失败", e))?
        } else {
            sqlx::query_scalar("SELECT id FROM users WHERE id = $1")
                .bind(grantee_token)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("按 ID 查找被授权用户失败", e))?
        };
        let Some(grantee_uid) = grantee_uid else {
            return Err(CloudError::NotFound("目标用户不存在".to_string()));
        };

        let revoked_at: Option<String> = sqlx::query_scalar(
            "UPDATE template_grants SET revoked_at = NOW()
             WHERE template_id = $1 AND grantee_user_id = $2 AND revoked_at IS NULL
             RETURNING to_char(revoked_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')",
        )
        .bind(tpl_id)
        .bind(&grantee_uid)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("撤销模板授权失败", e))?;
        let Some(revoked_at) = revoked_at else {
            return Err(CloudError::NotFound("未找到有效授权记录".to_string()));
        };

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交撤销授权事务失败", e))?;
        Ok((grantee_uid, revoked_at))
    }

    // =========================================================================
    // Collab / Shared Projects CRUD
    // =========================================================================

    pub async fn create_shared_project(
        &self,
        user_id: &str,
        proj_id: &str,
        name: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let lock_key = format!("user_projects:{user_id}");
        sqlx::query(PG_LOCK_USER_PROJECTS_SQL)
            .bind(lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取用户共享项目配额事务咨询锁失败", e))?;

        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "共享项目协同为 $15/年 付费会员权益".to_string(),
            ));
        }

        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT shared_project_id)::BIGINT FROM shared_project_members WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计共享项目上限失败", e))?;
        if count >= MAX_SHARED_PROJECTS_PER_USER {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个账号创建+加入最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
            )));
        }

        sqlx::query(
            "INSERT INTO shared_projects (id, owner_user_id, name, created_at)
             VALUES ($1, $2, $3, $4::timestamptz)",
        )
        .bind(proj_id)
        .bind(user_id)
        .bind(name)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("创建共享项目失败", e))?;

        sqlx::query(
            "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
             VALUES ($1, $2, 'owner', '', '[]', NULL)",
        )
        .bind(proj_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("加入共享项目所有者记录失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交创建共享项目事务失败", e))?;
        Ok(())
    }

    pub async fn list_shared_projects(
        &self,
        user_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        let rows = sqlx::query(
            "SELECT sp.id, sp.owner_user_id, sp.name,
                    to_char(sp.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    spm.role, sp.key_epoch::BIGINT, sp.org_id
             FROM shared_projects sp
             JOIN shared_project_members spm ON spm.shared_project_id = sp.id
             WHERE spm.user_id = $1
             ORDER BY sp.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询共享项目列表失败", e))?;

        let mut projects = Vec::with_capacity(rows.len());
        for r in rows {
            projects.push(serde_json::json!({
                "shared_project_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "owner_user_id": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "my_role": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "key_epoch": r.try_get::<i64, _>(5).map_err(map_row_err)?,
                "org_id": r.try_get::<Option<String>, _>(6).map_err(map_row_err)?
            }));
        }
        Ok(projects)
    }

    pub async fn add_project_member(
        &self,
        owner_user_id: &str,
        proj_id: &str,
        target: &str,
    ) -> Result<String, CloudError> {
        let mut tx = self.begin_tx().await?;
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员配额事务咨询锁失败", e))?;

        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != owner_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可邀请成员".to_string()));
        }

        let target_uid: Option<String> =
            sqlx::query_scalar("SELECT id FROM users WHERE email = $1 OR id = $2")
                .bind(target.to_ascii_lowercase())
                .bind(target)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查找被邀请用户失败", e))?;
        let Some(target_uid) = target_uid else {
            return Err(CloudError::NotFound("被邀请用户未在官网注册".to_string()));
        };

        let user_proj_lock_key = format!("user_projects:{target_uid}");
        sqlx::query(PG_LOCK_USER_PROJECTS_SQL)
            .bind(user_proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取被邀请用户共享项目数事务咨询锁失败", e))?;

        if !Self::is_active_paid_member_tx(&mut tx, &target_uid).await? {
            return Err(CloudError::ForbiddenQuota(
                "被邀请成员须为有效付费会员（$15/年）".to_string(),
            ));
        }

        let cur_members: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM shared_project_members WHERE shared_project_id = $1",
        )
        .bind(proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计共享项目成员数失败", e))?;
        if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
            )));
        }

        let member_projects: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT shared_project_id)::BIGINT FROM shared_project_members WHERE user_id = $1",
        )
        .bind(&target_uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计被邀请成员项目数失败", e))?;
        if member_projects >= MAX_SHARED_PROJECTS_PER_USER {
            return Err(CloudError::ForbiddenQuota(format!(
                "对方已达最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
            )));
        }

        sqlx::query(
            "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
             VALUES ($1, $2, 'collaborator', '', '[]', NULL)
             ON CONFLICT (shared_project_id, user_id) DO NOTHING",
        )
        .bind(proj_id)
        .bind(&target_uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("添加共享项目成员失败", e))?;

        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'accepted', responded_at = NOW()
             WHERE shared_project_id = $1 AND invitee_user_id = $2 AND status = 'pending'",
        )
        .bind(proj_id)
        .bind(&target_uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("同步更新共享项目待处理邀请状态失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交添加共享项目成员事务失败", e))?;
        Ok(target_uid)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_project_invitation(
        &self,
        owner_user_id: &str,
        proj_id: &str,
        target: &str,
        inv_id: &str,
        token_hash: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<CreatedInvitationResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员锁失败", e))?;

        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != owner_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可发送协作邀请".to_string()));
        }

        let cur_members: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM shared_project_members WHERE shared_project_id = $1",
        )
        .bind(proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计共享项目成员数失败", e))?;
        if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
            )));
        }

        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE shared_project_id = $1 AND status = 'pending' AND expires_at <= NOW()",
        )
        .bind(proj_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("过期历史协作邀请失败", e))?;

        let proj_pending: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM shared_project_invitations
             WHERE shared_project_id = $1 AND status = 'pending'",
        )
        .bind(proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计项目待处理协作邀请数失败", e))?;
        if proj_pending >= MAX_PENDING_INVITATIONS_PER_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "该项目待处理协作邀请已达上限（{MAX_PENDING_INVITATIONS_PER_PROJECT} 条），请先清理过期或冗余邀请"
            )));
        }

        // K29 Strict Anti-Enumeration: silently skip creating the row when target fails any check.
        let target_row = sqlx::query(
            "SELECT id, email, status FROM users WHERE email = $1 OR id = $2",
        )
        .bind(target.to_ascii_lowercase())
        .bind(target)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查找被邀请用户失败", e))?;

        let mut created = false;
        if let Some(tr) = target_row {
            let target_uid = tr.try_get::<String, _>(0).map_err(map_row_err)?;
            let target_email = tr.try_get::<String, _>(1).map_err(map_row_err)?;
            let target_status = tr.try_get::<String, _>(2).map_err(map_row_err)?;

            if target_status == "active"
                && target_uid != owner_id
                && Self::is_active_paid_member_tx(&mut tx, &target_uid).await?
            {
                let already_member: bool = sqlx::query_scalar(
                    "SELECT EXISTS(SELECT 1 FROM shared_project_members WHERE shared_project_id = $1 AND user_id = $2)",
                )
                .bind(proj_id)
                .bind(&target_uid)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("检查成员是否已存在失败", e))?;

                let dup_pending: bool = sqlx::query_scalar(
                    "SELECT EXISTS(
                        SELECT 1 FROM shared_project_invitations
                        WHERE shared_project_id = $1 AND invitee_user_id = $2 AND status = 'pending'
                     )",
                )
                .bind(proj_id)
                .bind(&target_uid)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("检查重复待处理邀请失败", e))?;

                let invitee_pending: i64 = sqlx::query_scalar(
                    "SELECT COUNT(*)::BIGINT FROM shared_project_invitations
                     WHERE invitee_user_id = $1 AND status = 'pending' AND expires_at > NOW()",
                )
                .bind(&target_uid)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("统计被邀请人待处理邀请数失败", e))?;

                let target_projects: i64 = sqlx::query_scalar(
                    "SELECT COUNT(DISTINCT shared_project_id)::BIGINT FROM shared_project_members WHERE user_id = $1",
                )
                .bind(&target_uid)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("统计被邀请人共享项目数失败", e))?;

                if !already_member
                    && !dup_pending
                    && invitee_pending < MAX_PENDING_INVITATIONS_PER_INVITEE
                    && target_projects < MAX_SHARED_PROJECTS_PER_USER
                {
                    sqlx::query(
                        "INSERT INTO shared_project_invitations
                         (id, shared_project_id, inviter_user_id, invitee_user_id, invitee_email, token_hash, status, expires_at, created_at, responded_at)
                         VALUES ($1, $2, $3, $4, $5, $6, 'pending', $7::timestamptz, $8::timestamptz, NULL)",
                    )
                    .bind(inv_id)
                    .bind(proj_id)
                    .bind(owner_user_id)
                    .bind(&target_uid)
                    .bind(&target_email)
                    .bind(token_hash)
                    .bind(exp_str)
                    .bind(now_str)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("写入协作邀请记录失败", e))?;
                    created = true;
                }
            }
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交创建协作邀请事务失败", e))?;

        Ok(CreatedInvitationResult {
            created,
            shared_project_id: proj_id.to_string(),
        })
    }

    pub async fn list_project_invitations(
        &self,
        caller_user_id: &str,
        proj_id: &str,
    ) -> Result<Vec<SharedProjectInvitationItem>, CloudError> {
        let mut tx = self.begin_tx().await?;
        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != caller_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可查看项目邀请列表".to_string()));
        }

        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE shared_project_id = $1 AND status = 'pending' AND expires_at <= NOW()",
        )
        .bind(proj_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新过期邀请状态失败", e))?;

        let rows = sqlx::query(
            "SELECT i.id, i.shared_project_id, sp.name, i.inviter_user_id, COALESCE(inv.email, ''),
                    i.invitee_user_id, i.invitee_email, i.status,
                    to_char(i.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(i.responded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM shared_project_invitations i
             JOIN shared_projects sp ON sp.id = i.shared_project_id
             LEFT JOIN users inv ON inv.id = i.inviter_user_id
             WHERE i.shared_project_id = $1
             ORDER BY i.created_at DESC",
        )
        .bind(proj_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询项目邀请列表失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交项目邀请列表事务失败", e))?;
        map_pg_invitation_rows(rows)
    }

    pub async fn list_user_invitations(
        &self,
        user_id: &str,
    ) -> Result<Vec<SharedProjectInvitationItem>, CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'expired'
             WHERE invitee_user_id = $1 AND status = 'pending' AND expires_at <= NOW()",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新用户过期邀请状态失败", e))?;

        let rows = sqlx::query(
            "SELECT i.id, i.shared_project_id, sp.name, i.inviter_user_id, COALESCE(inv.email, ''),
                    i.invitee_user_id, i.invitee_email, i.status,
                    to_char(i.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(i.responded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM shared_project_invitations i
             JOIN shared_projects sp ON sp.id = i.shared_project_id
             LEFT JOIN users inv ON inv.id = i.inviter_user_id
             WHERE i.invitee_user_id = $1
             ORDER BY i.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询我的协作邀请失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交用户邀请列表事务失败", e))?;
        map_pg_invitation_rows(rows)
    }

    pub async fn revoke_project_invitation(
        &self,
        owner_user_id: &str,
        proj_id: &str,
        inv_id: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员锁失败", e))?;

        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != owner_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可撤回邀请".to_string()));
        }

        let row = sqlx::query(
            "SELECT status, (expires_at <= NOW())
             FROM shared_project_invitations
             WHERE id = $1 AND shared_project_id = $2
             FOR UPDATE",
        )
        .bind(inv_id)
        .bind(proj_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询协作邀请状态失败", e))?;
        let Some(r) = row else {
            return Err(CloudError::NotFound("协作邀请不存在".to_string()));
        };
        let status = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let is_expired = r.try_get::<bool, _>(1).map_err(map_row_err)?;

        if status == "pending" && is_expired {
            sqlx::query("UPDATE shared_project_invitations SET status = 'expired' WHERE id = $1")
                .bind(inv_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("标记过期邀请失败", e))?;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交标记过期邀请事务失败", e))?;
            return Err(CloudError::Conflict("该邀请已过期，无法撤回".to_string()));
        }
        if status != "pending" {
            return Err(CloudError::Conflict(format!(
                "邀请当前状态为 `{status}`，仅待处理邀请可撤回"
            )));
        }

        sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'revoked', responded_at = NOW()
             WHERE id = $1 AND status = 'pending'",
        )
        .bind(inv_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("撤回协作邀请失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交撤回协作邀请事务失败", e))?;
        Ok(())
    }

    pub async fn accept_project_invitation(
        &self,
        user_id: &str,
        token_hash: &str,
    ) -> Result<AcceptInvitationResult, CloudError> {
        self.accept_project_invitation_inner(user_id, None, Some(token_hash))
            .await
    }

    pub async fn accept_project_invitation_by_id(
        &self,
        user_id: &str,
        inv_id: &str,
    ) -> Result<AcceptInvitationResult, CloudError> {
        self.accept_project_invitation_inner(user_id, Some(inv_id), None)
            .await
    }

    async fn accept_project_invitation_inner(
        &self,
        user_id: &str,
        by_id: Option<&str>,
        by_token_hash: Option<&str>,
    ) -> Result<AcceptInvitationResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = if let Some(inv_id) = by_id {
            sqlx::query(
                "SELECT id, shared_project_id, invitee_user_id, status, (expires_at <= NOW())
                 FROM shared_project_invitations
                 WHERE id = $1
                 FOR UPDATE",
            )
            .bind(inv_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("查找协作邀请记录失败", e))?
        } else {
            sqlx::query(
                "SELECT id, shared_project_id, invitee_user_id, status, (expires_at <= NOW())
                 FROM shared_project_invitations
                 WHERE token_hash = $1
                 FOR UPDATE",
            )
            .bind(by_token_hash.unwrap_or_default())
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("查找协作邀请令牌失败", e))?
        };
        let Some(r) = row else {
            return Err(CloudError::NotFound("协作邀请不存在或令牌无效".to_string()));
        };
        let inv_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let proj_id = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let invitee_uid = r.try_get::<String, _>(2).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(3).map_err(map_row_err)?;
        let is_expired = r.try_get::<bool, _>(4).map_err(map_row_err)?;

        if invitee_uid != user_id {
            return Err(CloudError::Unauthorized("该协作邀请不属于当前登录账号".to_string()));
        }
        if status == "accepted" {
            return Err(CloudError::Conflict("该协作邀请已被接受".to_string()));
        }
        if status == "declined" {
            return Err(CloudError::Conflict("该协作邀请已被拒绝".to_string()));
        }
        if status == "revoked" {
            return Err(CloudError::Conflict("该协作邀请已被项目所有者撤回".to_string()));
        }
        if status == "expired" || is_expired {
            if status == "pending" {
                sqlx::query(
                    "UPDATE shared_project_invitations SET status = 'expired' WHERE id = $1",
                )
                .bind(&inv_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("更新过期邀请状态失败", e))?;
                tx.commit()
                    .await
                    .map_err(|e| map_pg_err("提交过期邀请状态事务失败", e))?;
            }
            return Err(CloudError::BadRequest("协作邀请已过期".to_string()));
        }

        // Preserve consistent advisory lock ordering: project_members (1002) -> user_projects (1001).
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员锁失败", e))?;
        let user_proj_lock_key = format!("user_projects:{user_id}");
        sqlx::query(PG_LOCK_USER_PROJECTS_SQL)
            .bind(user_proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取用户项目配额锁失败", e))?;

        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "接受协作邀请须为有效付费会员（$15/年）".to_string(),
            ));
        }

        let already_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(SELECT 1 FROM shared_project_members WHERE shared_project_id = $1 AND user_id = $2)",
        )
        .bind(&proj_id)
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("校验成员资格失败", e))?;
        if already_member {
            return Err(CloudError::Conflict("您已经是该共享项目成员".to_string()));
        }

        let cur_members: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM shared_project_members WHERE shared_project_id = $1",
        )
        .bind(&proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计共享项目成员数失败", e))?;
        if cur_members >= MAX_MEMBERS_PER_SHARED_PROJECT {
            return Err(CloudError::ForbiddenQuota(format!(
                "每个共享项目最多支持 {MAX_MEMBERS_PER_SHARED_PROJECT} 名成员"
            )));
        }

        let member_projects: i64 = sqlx::query_scalar(
            "SELECT COUNT(DISTINCT shared_project_id)::BIGINT FROM shared_project_members WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计用户共享项目数失败", e))?;
        if member_projects >= MAX_SHARED_PROJECTS_PER_USER {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达每个账号最多 {MAX_SHARED_PROJECTS_PER_USER} 个共享项目上限"
            )));
        }

        let upd = sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'accepted', responded_at = NOW()
             WHERE id = $1 AND status = 'pending'",
        )
        .bind(&inv_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新协作邀请为已接受失败", e))?;
        if upd.rows_affected() != 1 {
            return Err(CloudError::Conflict("协作邀请状态已变更，请刷新重试".to_string()));
        }

        sqlx::query(
            "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
             VALUES ($1, $2, 'collaborator', '', '[]', NULL)
             ON CONFLICT (shared_project_id, user_id) DO NOTHING",
        )
        .bind(&proj_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("加入共享项目成员失败", e))?;

        let key_epoch: i64 = sqlx::query_scalar(
            "SELECT key_epoch::BIGINT FROM shared_projects WHERE id = $1",
        )
        .bind(&proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询共享项目密钥纪元失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交接受协作邀请事务失败", e))?;

        Ok(AcceptInvitationResult {
            invitation_id: inv_id,
            shared_project_id: proj_id,
            member_user_id: user_id.to_string(),
            key_epoch,
        })
    }

    pub async fn decline_project_invitation(
        &self,
        user_id: &str,
        inv_id: &str,
    ) -> Result<DeclineInvitationResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT shared_project_id, invitee_user_id, status, (expires_at <= NOW())
             FROM shared_project_invitations
             WHERE id = $1
             FOR UPDATE",
        )
        .bind(inv_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询协作邀请记录失败", e))?;
        let Some(r) = row else {
            return Err(CloudError::NotFound("协作邀请不存在".to_string()));
        };
        let proj_id = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let invitee_uid = r.try_get::<String, _>(1).map_err(map_row_err)?;
        let status = r.try_get::<String, _>(2).map_err(map_row_err)?;
        let is_expired = r.try_get::<bool, _>(3).map_err(map_row_err)?;

        if invitee_uid != user_id {
            return Err(CloudError::Unauthorized("该协作邀请不属于当前登录账号".to_string()));
        }
        if status == "pending" && is_expired {
            sqlx::query("UPDATE shared_project_invitations SET status = 'expired' WHERE id = $1")
                .bind(inv_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("更新过期邀请状态失败", e))?;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交过期邀请状态事务失败", e))?;
            return Err(CloudError::BadRequest("协作邀请已过期".to_string()));
        }
        if status != "pending" {
            return Err(CloudError::Conflict(format!(
                "邀请当前状态为 `{status}`，仅待处理邀请可拒绝"
            )));
        }

        let upd = sqlx::query(
            "UPDATE shared_project_invitations
             SET status = 'declined', responded_at = NOW()
             WHERE id = $1 AND status = 'pending'",
        )
        .bind(inv_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("拒绝协作邀请失败", e))?;
        if upd.rows_affected() != 1 {
            return Err(CloudError::Conflict("协作邀请状态已变更，请刷新重试".to_string()));
        }

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交拒绝协作邀请事务失败", e))?;
        Ok(DeclineInvitationResult {
            invitation_id: inv_id.to_string(),
            shared_project_id: proj_id,
        })
    }

    pub async fn leave_shared_project(
        &self,
        caller_user_id: &str,
        proj_id: &str,
    ) -> Result<i64, CloudError> {
        let mut tx = self.begin_tx().await?;
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员锁失败", e))?;

        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1 FOR UPDATE")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id == caller_user_id {
            return Err(CloudError::BadRequest(
                "项目所有者退出前须先转移所有权".to_string(),
            ));
        }

        let res = sqlx::query(
            "DELETE FROM shared_project_members
             WHERE shared_project_id = $1 AND user_id = $2 AND role != 'owner'",
        )
        .bind(proj_id)
        .bind(caller_user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("退出共享项目失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::Unauthorized("当前账号不属于该共享项目".to_string()));
        }

        let new_epoch: i64 = sqlx::query_scalar(
            "UPDATE shared_projects
             SET key_epoch = key_epoch + 1
             WHERE id = $1
             RETURNING key_epoch::BIGINT",
        )
        .bind(proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("递增共享项目密钥轮换纪元失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交退出共享项目事务失败", e))?;
        Ok(new_epoch)
    }

    pub async fn transfer_project_ownership(
        &self,
        caller_user_id: &str,
        proj_id: &str,
        new_owner_uid: &str,
    ) -> Result<i64, CloudError> {
        let mut tx = self.begin_tx().await?;
        let proj_lock_key = format!("project_members:{proj_id}");
        sqlx::query(PG_LOCK_PROJECT_MEMBERS_SQL)
            .bind(proj_lock_key)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("获取共享项目成员锁失败", e))?;

        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1 FOR UPDATE")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != caller_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可转移所有权".to_string()));
        }
        if new_owner_uid == caller_user_id {
            return Err(CloudError::BadRequest("不能将所有权转移给自己".to_string()));
        }

        let is_active_member: bool = sqlx::query_scalar(
            "SELECT EXISTS(
                SELECT 1
                FROM shared_project_members spm
                JOIN users u ON u.id = spm.user_id
                WHERE spm.shared_project_id = $1
                  AND spm.user_id = $2
                  AND u.status = 'active'
            )",
        )
        .bind(proj_id)
        .bind(new_owner_uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("验证新所有者成员资格失败", e))?;
        if !is_active_member {
            return Err(CloudError::NotFound("目标成员不在该共享项目中".to_string()));
        }
        if !Self::is_active_paid_member_tx(&mut tx, new_owner_uid).await? {
            return Err(CloudError::ForbiddenQuota(
                "新项目所有者须为有效付费会员（$15/年）".to_string(),
            ));
        }

        let new_epoch: i64 = sqlx::query_scalar(
            "UPDATE shared_projects
             SET owner_user_id = $2, key_epoch = key_epoch + 1
             WHERE id = $1
             RETURNING key_epoch::BIGINT",
        )
        .bind(proj_id)
        .bind(new_owner_uid)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("转移共享项目所有权失败", e))?;

        sqlx::query(
            "UPDATE shared_project_members SET role = 'collaborator'
             WHERE shared_project_id = $1 AND user_id = $2",
        )
        .bind(proj_id)
        .bind(&owner_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新原所有者成员角色失败", e))?;

        sqlx::query(
            "UPDATE shared_project_members SET role = 'owner'
             WHERE shared_project_id = $1 AND user_id = $2",
        )
        .bind(proj_id)
        .bind(new_owner_uid)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新新所有者成员角色失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交转移所有权事务失败", e))?;
        Ok(new_epoch)
    }

    pub async fn list_project_members(
        &self,
        caller_user_id: &str,
        proj_id: &str,
    ) -> Result<(i64, Vec<SharedProjectMemberItem>), CloudError> {
        let mut tx = self.begin_tx().await?;
        let key_epoch: Option<i64> =
            sqlx::query_scalar("SELECT key_epoch::BIGINT FROM shared_projects WHERE id = $1")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目是否存在失败", e))?;
        let Some(key_epoch) = key_epoch else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        Self::ensure_project_member_tx(&mut tx, proj_id, caller_user_id).await?;

        let rows = sqlx::query(
            "SELECT spm.user_id, u.email, spm.role, spm.node_id, spm.public_key_b64, spm.workspace_manifest_blake3,
                    to_char(spm.last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = $1
               AND u.status = 'active'
             ORDER BY CASE WHEN spm.role = 'owner' THEN 0 ELSE 1 END, u.email ASC",
        )
        .bind(proj_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_pg_err("查询共享项目成员列表失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交共享项目成员查询事务失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(SharedProjectMemberItem {
                user_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                email: r.try_get::<String, _>(1).map_err(map_row_err)?,
                role: r.try_get::<String, _>(2).map_err(map_row_err)?,
                node_id: r.try_get::<String, _>(3).map_err(map_row_err)?,
                public_key_b64: r.try_get::<Option<String>, _>(4).map_err(map_row_err)?,
                workspace_manifest_blake3: r.try_get::<Option<String>, _>(5).map_err(map_row_err)?,
                last_seen_at: r.try_get::<Option<String>, _>(6).map_err(map_row_err)?,
            });
        }
        Ok((key_epoch, out))
    }

    pub async fn remove_project_member(
        &self,
        caller_user_id: &str,
        proj_id: &str,
        target_user_id: &str,
    ) -> Result<i64, CloudError> {
        let mut tx = self.begin_tx().await?;
        let owner: Option<String> =
            sqlx::query_scalar("SELECT owner_user_id FROM shared_projects WHERE id = $1 FOR UPDATE")
                .bind(proj_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询共享项目所有者失败", e))?;
        let Some(owner_id) = owner else {
            return Err(CloudError::NotFound("共享项目不存在".to_string()));
        };
        if owner_id != caller_user_id {
            return Err(CloudError::Unauthorized("仅共享项目所有者可移除成员".to_string()));
        }
        if target_user_id == owner_id {
            return Err(CloudError::BadRequest("共享项目所有者不能移除自己".to_string()));
        }

        let res = sqlx::query(
            "DELETE FROM shared_project_members WHERE shared_project_id = $1 AND user_id = $2",
        )
        .bind(proj_id)
        .bind(target_user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("移除共享项目成员失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("目标成员不在该共享项目中".to_string()));
        }

        let new_epoch: i64 = sqlx::query_scalar(
            "UPDATE shared_projects
             SET key_epoch = key_epoch + 1
             WHERE id = $1
             RETURNING key_epoch::BIGINT",
        )
        .bind(proj_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("递增共享项目密钥轮换纪元失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交移除共享项目成员事务失败", e))?;
        Ok(new_epoch)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rendezvous(
        &self,
        user_id: &str,
        proj_id: &str,
        node_id: &str,
        addrs_json: &str,
        public_key_b64: Option<&str>,
        workspace_manifest_blake3: Option<&str>,
        now_str: &str,
    ) -> Result<(i64, Vec<PeerEntry>), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::ensure_project_member_tx(&mut tx, proj_id, user_id).await?;

        sqlx::query(
            "UPDATE shared_project_members
             SET node_id = $1,
                 direct_addrs_json = $2,
                 public_key_b64 = COALESCE($3, public_key_b64),
                 workspace_manifest_blake3 = COALESCE($4, workspace_manifest_blake3),
                 last_seen_at = $5::timestamptz
             WHERE shared_project_id = $6 AND user_id = $7",
        )
        .bind(node_id)
        .bind(addrs_json)
        .bind(public_key_b64)
        .bind(workspace_manifest_blake3)
        .bind(now_str)
        .bind(proj_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新 P2P 节点信令地址失败", e))?;

        let key_epoch: i64 = sqlx::query_scalar(
            "SELECT key_epoch::BIGINT FROM shared_projects WHERE id = $1",
        )
        .bind(proj_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("读取共享项目密钥纪元失败", e))?
        .unwrap_or(1);

        let rows = sqlx::query(
            "SELECT spm.user_id, spm.role, spm.node_id, spm.direct_addrs_json, spm.public_key_b64, spm.workspace_manifest_blake3,
                    to_char(spm.last_seen_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = $1
               AND u.status = 'active'",
        )
        .bind(proj_id)
        .fetch_all(&mut *tx)
        .await
        .map_err(|e| map_pg_err("读取协同对等节点列表失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交信令目录事务失败", e))?;

        let mut peers = Vec::with_capacity(rows.len());
        for r in rows {
            let raw_addrs = r.try_get::<String, _>(3).map_err(map_row_err)?;
            let direct_addrs: Vec<String> = serde_json::from_str(&raw_addrs).unwrap_or_default();
            peers.push(PeerEntry {
                user_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                role: r.try_get::<String, _>(1).map_err(map_row_err)?,
                node_id: r.try_get::<String, _>(2).map_err(map_row_err)?,
                direct_addrs,
                public_key_b64: r.try_get::<Option<String>, _>(4).map_err(map_row_err)?,
                workspace_manifest_blake3: r.try_get::<Option<String>, _>(5).map_err(map_row_err)?,
                last_seen_at: r.try_get::<Option<String>, _>(6).map_err(map_row_err)?,
            });
        }
        Ok((key_epoch, peers))
    }

    pub async fn reserve_relay_ticket_quota(
        &self,
        user_id: &str,
        proj_id: &str,
        relay_id: &str,
        requested_bytes: Option<u64>,
        ttl_secs: i64,
        grace_secs: i64,
    ) -> Result<ReservedRelayTicketGrant, CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::lock_user_ledger_tx(&mut tx, user_id).await?;
        let now = Utc::now();
        // K01: Refresh active annual-cycle included quota window before checking eligibility & quota.
        let has_grants: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM membership_grants WHERE user_id = $1",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计会员授权批次失败", e))?;
        if has_grants > 0 {
            let membership_time = membership_now(&mut *tx).await?;
            Self::recompute_membership_from_grants_tx(&mut tx, user_id, membership_time).await?;
        }
        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "仅有效付费会员可签发官方中转 RelayTicket".to_string(),
            ));
        }
        Self::ensure_project_member_tx(&mut tx, proj_id, user_id).await?;

        let now_unix = now.timestamp();
        let reclaim_cutoff = now_unix.saturating_sub(grace_secs.max(0));
        sqlx::query(
            "UPDATE relay_quota_reservations
             SET status = 'expired', updated_at = NOW()
             WHERE user_id = $1 AND status = 'active' AND expires_at <= $2",
        )
        .bind(user_id)
        .bind(reclaim_cutoff)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("回收过期中转配额预留失败", e))?;

        sqlx::query(
            "UPDATE relay_quota_reservations
             SET status = 'settled', updated_at = NOW()
             WHERE user_id = $1 AND status = 'active' AND consumed_bytes >= reserved_bytes",
        )
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("关闭已耗尽中转配额预留失败", e))?;

        let quota_row = sqlx::query(
            "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes
             FROM relay_quotas WHERE user_id = $1 FOR UPDATE",
        )
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定中转票据余量失败", e))?;

        let (inc, top, used) = match quota_row {
            Some(r) => (
                r.try_get::<i64, _>(0).map_err(map_row_err)?,
                r.try_get::<i64, _>(1).map_err(map_row_err)?,
                r.try_get::<i64, _>(2).map_err(map_row_err)?,
            ),
            None => (0, 0, 0),
        };
        let q_db = inc.max(0).saturating_add(top.max(0)) as u64;
        if q_db == 0 {
            return Err(CloudError::PaymentRequired(
                "中转流量包余量为 0，直连仍免费可用；如需中转请在官网加购 $3/1TB".to_string(),
            ));
        }

        let active_locked_i64: i64 = sqlx::query_scalar(
            "SELECT COALESCE(SUM(GREATEST(0, reserved_bytes - consumed_bytes)), 0)::BIGINT
             FROM relay_quota_reservations
             WHERE user_id = $1 AND status = 'active'",
        )
        .bind(user_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计活跃中转配额预留失败", e))?;
        let active_locked = active_locked_i64.max(0) as u64;
        let available = q_db.saturating_sub(active_locked);

        let (reservation_id, reserved_bytes, expires_at) = if let Some(req_bytes) = requested_bytes
        {
            if available == 0 {
                return Err(CloudError::PaymentRequired(
                    "中转可用配额已全部分配至活跃中转节点预留，请先释放或等待现有预留结算"
                        .to_string(),
                ));
            }
            let grant = req_bytes
                .min(MAX_RELAY_RESERVATION_BYTES)
                .min(available);
            let rsv_id = format!("rsv_{}", Uuid::new_v4().simple());
            let exp = now_unix.saturating_add(ttl_secs.max(1));
            sqlx::query(
                "INSERT INTO relay_quota_reservations
                 (reservation_id, user_id, relay_id, shared_project_id, reserved_bytes, consumed_bytes, status, expires_at, created_at, updated_at)
                 VALUES ($1, $2, $3, $4, $5, 0, 'active', $6, NOW(), NOW())",
            )
            .bind(&rsv_id)
            .bind(user_id)
            .bind(relay_id)
            .bind(proj_id)
            .bind(grant as i64)
            .bind(exp)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("创建中转配额预留失败", e))?;
            (rsv_id, grant, exp)
        } else {
            let existing = sqlx::query(
                "SELECT reservation_id, reserved_bytes, expires_at
                 FROM relay_quota_reservations
                 WHERE user_id = $1 AND relay_id = $2 AND status = 'active'
                   AND expires_at > $3 AND reserved_bytes > consumed_bytes
                 ORDER BY expires_at DESC, created_at DESC
                 LIMIT 1
                 FOR UPDATE",
            )
            .bind(user_id)
            .bind(relay_id)
            .bind(now_unix)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("查询可复用活跃中转预留失败", e))?;

            if let Some(row) = existing {
                (
                    row.try_get::<String, _>(0).map_err(map_row_err)?,
                    row.try_get::<i64, _>(1).map_err(map_row_err)?.max(0) as u64,
                    row.try_get::<i64, _>(2).map_err(map_row_err)?,
                )
            } else {
                if available == 0 {
                    return Err(CloudError::PaymentRequired(
                        "中转可用配额已全部分配至活跃中转节点预留，请先释放或等待现有预留结算"
                            .to_string(),
                    ));
                }
                let grant = available.min(DEFAULT_RELAY_RESERVATION_BYTES);
                let rsv_id = format!("rsv_{}", Uuid::new_v4().simple());
                let exp = now_unix.saturating_add(ttl_secs.max(1));
                sqlx::query(
                    "INSERT INTO relay_quota_reservations
                     (reservation_id, user_id, relay_id, shared_project_id, reserved_bytes, consumed_bytes, status, expires_at, created_at, updated_at)
                     VALUES ($1, $2, $3, $4, $5, 0, 'active', $6, NOW(), NOW())",
                )
                .bind(&rsv_id)
                .bind(user_id)
                .bind(relay_id)
                .bind(proj_id)
                .bind(grant as i64)
                .bind(exp)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("创建默认中转配额预留失败", e))?;
                (rsv_id, grant, exp)
            }
        };

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交中转配额预留事务失败", e))?;
        Ok(ReservedRelayTicketGrant {
            reservation_id,
            reserved_bytes,
            remaining_bytes: q_db,
            issued_used_bytes: used.max(0) as u64,
            expires_at,
        })
    }

    pub async fn claim_relay_reservation(
        &self,
        reservation_id: &str,
        relay_id: &str,
        instance_id: &str,
        req_ledger_id: Option<&str>,
        req_fencing_epoch: Option<i64>,
        expected_user_id: Option<&str>,
    ) -> Result<RelayReservationClaimResult, CloudError> {
        let mut tx = self.begin_tx().await?;
        let row = sqlx::query(
            "SELECT user_id, relay_id, reserved_bytes, consumed_bytes, status, expires_at,
                    claimed_instance_id, claimed_ledger_id, claimed_fencing_epoch
             FROM relay_quota_reservations
             WHERE reservation_id = $1
             FOR UPDATE",
        )
        .bind(reservation_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定中转流量预留行失败", e))?;

        let Some(row) = row else {
            return Err(CloudError::NotFound("中转流量预留不存在".to_string()));
        };
        let row_user_id = row.try_get::<String, _>(0).map_err(map_row_err)?;
        let row_relay_id = row.try_get::<String, _>(1).map_err(map_row_err)?;
        let reserved_bytes = row.try_get::<i64, _>(2).map_err(map_row_err)?;
        let consumed_bytes = row.try_get::<i64, _>(3).map_err(map_row_err)?;
        let status = row.try_get::<String, _>(4).map_err(map_row_err)?;
        let expires_at = row.try_get::<i64, _>(5).map_err(map_row_err)?;
        let claimed_instance_id = row.try_get::<Option<String>, _>(6).map_err(map_row_err)?;
        let claimed_ledger_id = row.try_get::<Option<String>, _>(7).map_err(map_row_err)?;
        let claimed_fencing_epoch = row.try_get::<Option<i64>, _>(8).map_err(map_row_err)?;

        if let Some(uid) = expected_user_id
            && uid != row_user_id
        {
            return Err(CloudError::Unauthorized(
                "中转流量预留与票据用户不匹配".to_string(),
            ));
        }
        if row_relay_id != relay_id {
            return Err(CloudError::Conflict(format!(
                "中转流量预留 `{reservation_id}` 目标节点 `{row_relay_id}` 与请求 `{relay_id}` 不匹配"
            )));
        }

        let now_unix = Utc::now().timestamp();
        if status != "active" || now_unix > expires_at {
            return Err(CloudError::PaymentRequired(
                "中转流量预留已结算、释放或过期，请重新向云端申请票据".to_string(),
            ));
        }
        if consumed_bytes >= reserved_bytes {
            return Err(CloudError::PaymentRequired(
                "中转流量预留配额已耗尽，请重新向云端申请票据".to_string(),
            ));
        }

        let existing_instance = claimed_instance_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing_ledger = claimed_ledger_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let existing_epoch = claimed_fencing_epoch.unwrap_or(0);

        let (already_claimed_by_self, reclaimed, final_ledger, final_epoch) =
            match existing_instance {
                None => {
                    let res = sqlx::query(
                        "UPDATE relay_quota_reservations
                         SET claimed_instance_id = $2,
                             claimed_ledger_id = $3,
                             claimed_fencing_epoch = $4,
                             claimed_at = NOW(),
                             updated_at = NOW()
                         WHERE reservation_id = $1
                           AND status = 'active'
                           AND (claimed_instance_id IS NULL OR claimed_instance_id = '')",
                    )
                    .bind(reservation_id)
                    .bind(instance_id)
                    .bind(req_ledger_id)
                    .bind(req_fencing_epoch)
                    .execute(&mut *tx)
                    .await
                    .map_err(|e| map_pg_err("原子写入中转流量预留认领实例失败", e))?;
                    if res.rows_affected() != 1 {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{reservation_id}` 认领竞争失败，已被其他中转实例认领"
                        )));
                    }
                    (false, false, req_ledger_id.map(ToString::to_string), req_fencing_epoch)
                }
                Some(owner_inst) if owner_inst == instance_id => {
                    if let (Some(ex_ldg), Some(req_ldg)) = (existing_ledger, req_ledger_id)
                        && ex_ldg != req_ldg
                    {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{reservation_id}` 已绑定其他持久化账本 `{ex_ldg}`"
                        )));
                    }
                    if let Some(req_ep) = req_fencing_epoch
                        && req_ep < existing_epoch
                    {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{reservation_id}` 已被更新纪元 (epoch {existing_epoch} > {req_ep}) 接管，拒绝过期实例认领"
                        )));
                    }
                    let bumped_epoch = match (claimed_fencing_epoch, req_fencing_epoch) {
                        (Some(ex), Some(req_ep)) => Some(ex.max(req_ep)),
                        (None, Some(req_ep)) => Some(req_ep),
                        (ex, None) => ex,
                    };
                    let final_ldg = existing_ledger.or(req_ledger_id).map(ToString::to_string);
                    if final_ldg.as_deref() != existing_ledger
                        || bumped_epoch != claimed_fencing_epoch
                    {
                        sqlx::query(
                            "UPDATE relay_quota_reservations
                             SET claimed_ledger_id = $2,
                                 claimed_fencing_epoch = $3,
                                 updated_at = NOW()
                             WHERE reservation_id = $1 AND status = 'active'",
                        )
                        .bind(reservation_id)
                        .bind(&final_ldg)
                        .bind(bumped_epoch)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| map_pg_err("更新中转流量预留纪元失败", e))?;
                    }
                    (true, false, final_ldg, bumped_epoch)
                }
                Some(_) => {
                    if let (Some(ex_ldg), Some(req_ldg), Some(req_ep)) =
                        (existing_ledger, req_ledger_id, req_fencing_epoch)
                        && ex_ldg == req_ldg
                    {
                        if req_ep < existing_epoch {
                            return Err(CloudError::Conflict(format!(
                                "中转流量预留 `{reservation_id}` 已被更新纪元 (epoch {existing_epoch} > {req_ep}) 接管，拒绝过期重启实例认领"
                            )));
                        }
                        sqlx::query(
                            "UPDATE relay_quota_reservations
                             SET claimed_instance_id = $2,
                                 claimed_fencing_epoch = $3,
                                 claimed_at = NOW(),
                                 updated_at = NOW()
                             WHERE reservation_id = $1 AND status = 'active'",
                        )
                        .bind(reservation_id)
                        .bind(instance_id)
                        .bind(req_ep)
                        .execute(&mut *tx)
                        .await
                        .map_err(|e| map_pg_err("持久化中转重启接管预留失败", e))?;
                        (true, true, Some(ex_ldg.to_string()), Some(req_ep))
                    } else {
                        return Err(CloudError::Conflict(format!(
                            "中转流量预留 `{reservation_id}` 已被其他中转实例认领，禁止跨实例重复消费"
                        )));
                    }
                }
            };

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交中转预留认领事务失败", e))?;
        Ok(RelayReservationClaimResult {
            reservation_id: reservation_id.to_string(),
            relay_id: row_relay_id,
            claimed_instance_id: instance_id.to_string(),
            claimed_ledger_id: final_ledger,
            claimed_fencing_epoch: final_epoch,
            reserved_bytes: reserved_bytes.max(0) as u64,
            consumed_bytes: consumed_bytes.max(0) as u64,
            already_claimed_by_self,
            reclaimed,
        })
    }

    async fn ensure_project_member_tx(
        tx: &mut Transaction<'_, Postgres>,
        proj_id: &str,
        user_id: &str,
    ) -> Result<(), CloudError> {
        let exists: Option<i32> = sqlx::query_scalar(
            "SELECT 1
             FROM shared_project_members spm
             JOIN users u ON u.id = spm.user_id
             WHERE spm.shared_project_id = $1
               AND spm.user_id = $2
               AND u.status = 'active'",
        )
        .bind(proj_id)
        .bind(user_id)
        .fetch_optional(&mut **tx)
        .await
        .map_err(|e| map_pg_err("校验共享项目成员资格失败", e))?;
        if exists.is_none() {
            return Err(CloudError::Unauthorized("当前账号不属于该共享项目".to_string()));
        }
        Ok(())
    }

    // =========================================================================
    // Admin Console & Audit Logs CRUD
    // =========================================================================

    pub async fn admin_overview(&self) -> Result<AdminOverview, CloudError> {
        let r = sqlx::query(
            "SELECT
                (SELECT COUNT(*) FROM users WHERE status != 'system')::BIGINT,
                (SELECT COUNT(*) FROM users WHERE status = 'active')::BIGINT,
                (SELECT COUNT(*) FROM users WHERE status = 'banned')::BIGINT,
                (SELECT COUNT(*) FROM memberships WHERE status = 'active' AND expires_at > NOW())::BIGINT,
                (SELECT COUNT(*) FROM templates WHERE status != 'deleted')::BIGINT,
                (SELECT COUNT(*) FROM templates WHERE status = 'pending_review' OR (status != 'deleted' AND review_status = 'pending_review'))::BIGINT,
                (SELECT COUNT(*) FROM templates WHERE status = 'active')::BIGINT,
                (SELECT COUNT(*) FROM templates WHERE status = 'suspended')::BIGINT,
                (SELECT COUNT(*) FROM billing_orders)::BIGINT,
                (SELECT COUNT(*) FROM billing_orders WHERE status = 'paid')::BIGINT,
                (SELECT COUNT(*) FROM billing_orders WHERE status = 'refunded')::BIGINT,
                COALESCE((SELECT SUM(total_used_bytes) FROM relay_quotas), 0)::BIGINT",
        )
        .fetch_one(&self.pool)
        .await
        .map_err(|e| map_pg_err("统计管理员概览指标失败", e))?;

        let rev_rows = sqlx::query(
            "SELECT UPPER(currency), COALESCE(SUM(amount_cents), 0)::BIGINT
             FROM billing_orders
             WHERE status = 'paid'
             GROUP BY UPPER(currency)",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("按币种统计已支付收入失败", e))?;

        let mut revenue_by_currency: BTreeMap<String, i64> = BTreeMap::new();
        revenue_by_currency.insert("USD".to_string(), 0);
        revenue_by_currency.insert("CNY".to_string(), 0);
        for rr in rev_rows {
            let cur = rr.try_get::<String, _>(0).map_err(map_row_err)?;
            let sum = rr.try_get::<i64, _>(1).map_err(map_row_err)?;
            revenue_by_currency.insert(cur, sum);
        }
        let total_revenue_usd_cents = *revenue_by_currency.get("USD").unwrap_or(&0);
        let total_revenue_cny_fen = *revenue_by_currency.get("CNY").unwrap_or(&0);
        let total_revenue_cents = total_revenue_usd_cents;

        Ok(AdminOverview {
            users_total: r.try_get::<i64, _>(0).map_err(map_row_err)?,
            users_active: r.try_get::<i64, _>(1).map_err(map_row_err)?,
            users_banned: r.try_get::<i64, _>(2).map_err(map_row_err)?,
            active_paid_memberships: r.try_get::<i64, _>(3).map_err(map_row_err)?,
            templates_total: r.try_get::<i64, _>(4).map_err(map_row_err)?,
            templates_pending: r.try_get::<i64, _>(5).map_err(map_row_err)?,
            templates_active: r.try_get::<i64, _>(6).map_err(map_row_err)?,
            templates_suspended: r.try_get::<i64, _>(7).map_err(map_row_err)?,
            orders_total: r.try_get::<i64, _>(8).map_err(map_row_err)?,
            orders_paid: r.try_get::<i64, _>(9).map_err(map_row_err)?,
            orders_refunded: r.try_get::<i64, _>(10).map_err(map_row_err)?,
            total_revenue_cents,
            total_revenue_usd_cents,
            total_revenue_cny_fen,
            revenue_by_currency,
            total_relay_bytes_used: r.try_get::<i64, _>(11).map_err(map_row_err)?,
        })
    }

    pub async fn admin_list_templates(
        &self,
        status_filter: Option<&str>,
    ) -> Result<Vec<AdminTemplateItem>, CloudError> {
        let rows = if let Some(st) = status_filter {
            sqlx::query(
                "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                        t.latest_version, t.status, t.review_status, t.security_scan_json,
                        t.rejection_reason, t.package_sha256, t.description,
                        to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        t.is_official, t.primary_category, t.category, t.tags_json
                 FROM templates t
                 JOIN users u ON u.id = t.owner_user_id
                 WHERE t.status = $1 OR t.review_status = $1
                 ORDER BY t.created_at DESC",
            )
            .bind(st)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("查询管理台模板列表失败", e))?
        } else {
            sqlx::query(
                "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                        t.latest_version, t.status, t.review_status, t.security_scan_json,
                        t.rejection_reason, t.package_sha256, t.description,
                        to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        t.is_official, t.primary_category, t.category, t.tags_json
                 FROM templates t
                 JOIN users u ON u.id = t.owner_user_id
                 ORDER BY t.created_at DESC",
            )
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("查询管理台全部模板失败", e))?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(map_pg_admin_template_row(&r)?);
        }
        Ok(out)
    }

    pub async fn admin_review_template(
        &self,
        tpl_id: &str,
        action: &str,
        new_status: &str,
        new_review_status: &str,
        reason: &str,
        actor: &str,
    ) -> Result<AdminTemplateItem, CloudError> {
        let mut tx = self.begin_tx().await?;
        let res = sqlx::query(
            "UPDATE templates
             SET status = $2, review_status = $3, rejection_reason = $4
             WHERE id = $1",
        )
        .bind(tpl_id)
        .bind(new_status)
        .bind(new_review_status)
        .bind(reason)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新模板审核状态失败", e))?;

        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            &format!("template.review.{action}"),
            tpl_id,
            &serde_json::json!({
                "status": new_status,
                "review_status": new_review_status,
                "reason": reason
            }),
        )
        .await?;

        let r = sqlx::query(
            "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                    t.latest_version, t.status, t.review_status, t.security_scan_json,
                    t.rejection_reason, t.package_sha256, t.description,
                    to_char(t.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    t.is_official, t.primary_category, t.category, t.tags_json
             FROM templates t
             JOIN users u ON u.id = t.owner_user_id
             WHERE t.id = $1",
        )
        .bind(tpl_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("读取审核后模板详情失败", e))?;

        let item = map_pg_admin_template_row(&r)?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交模板审核事务失败", e))?;
        Ok(item)
    }

    pub async fn admin_unsuspend_template(
        &self,
        tpl_id: &str,
        reason: &str,
        actor: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let res = sqlx::query(
            "UPDATE templates
             SET status = 'active', review_status = 'approved', rejection_reason = ''
             WHERE id = $1 AND status != 'deleted'",
        )
        .bind(tpl_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("解封恢复模板状态失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "admin.template.unsuspend",
            tpl_id,
            &serde_json::json!({
                "status": "active",
                "review_status": "approved",
                "reason": reason
            }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交模板解封事务失败", e))?;
        Ok(())
    }

    pub async fn admin_list_users(&self) -> Result<Vec<AdminUserItem>, CloudError> {
        let rows = sqlx::query(
            "SELECT u.id, u.email, u.email_verified, u.status, u.role,
                    to_char(u.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    m.status,
                    (m.status = 'active' AND m.expires_at > NOW()),
                    to_char(m.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    COALESCE(q.included_remaining_bytes, 0),
                    COALESCE(q.topup_remaining_bytes, 0),
                    COALESCE(q.total_used_bytes, 0)
             FROM users u
             LEFT JOIN memberships m ON m.user_id = u.id
             LEFT JOIN relay_quotas q ON q.user_id = u.id
             WHERE u.status != 'system'
             ORDER BY u.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询管理台用户列表失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let is_paid = r
                .try_get::<Option<bool>, _>(7)
                .map_err(map_row_err)?
                .unwrap_or(false);
            out.push(AdminUserItem {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                email: r.try_get::<String, _>(1).map_err(map_row_err)?,
                email_verified: r.try_get::<bool, _>(2).map_err(map_row_err)?,
                status: r.try_get::<String, _>(3).map_err(map_row_err)?,
                role: r.try_get::<String, _>(4).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(5).map_err(map_row_err)?,
                membership_status: r.try_get::<Option<String>, _>(6).map_err(map_row_err)?,
                is_paid_member: is_paid,
                membership_expires_at: r.try_get::<Option<String>, _>(8).map_err(map_row_err)?,
                relay_included_bytes: r.try_get::<i64, _>(9).map_err(map_row_err)?,
                relay_topup_bytes: r.try_get::<i64, _>(10).map_err(map_row_err)?,
                relay_total_used_bytes: r.try_get::<i64, _>(11).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    pub async fn admin_update_user_status(
        &self,
        user_id: &str,
        new_status: &str,
        reason: &str,
        actor: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let res = sqlx::query("UPDATE users SET status = $2 WHERE id = $1")
            .bind(user_id)
            .bind(new_status)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("更新用户状态失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("用户不存在".to_string()));
        }

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            &format!("user.status.{new_status}"),
            user_id,
            &serde_json::json!({ "status": new_status, "reason": reason }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交用户状态更新事务失败", e))?;
        Ok(())
    }

    pub async fn admin_grant_membership(
        &self,
        user_id: &str,
        days: i64,
        reason: &str,
        actor: &str,
    ) -> Result<String, CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::lock_user_ledger_tx(&mut tx, user_id).await?;

        let exists: Option<String> = sqlx::query_scalar("SELECT id FROM users WHERE id = $1")
            .bind(user_id)
            .fetch_optional(&mut *tx)
            .await
            .map_err(|e| map_pg_err("检查被赠送会员用户是否存在失败", e))?;
        if exists.is_none() {
            return Err(CloudError::NotFound("用户不存在".to_string()));
        }

        let now = membership_now(&mut *tx).await?;
        Self::ensure_legacy_membership_backfilled_tx(&mut tx, user_id, now).await?;
        let days_i32 = i32::try_from(days)
            .map_err(|_| CloudError::BadRequest("赠送会员天数超出允许范围".to_string()))?;
        let grant_id = next_ledger_id("mgr");
        sqlx::query(
            "INSERT INTO membership_grants (grant_id, user_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at)
             VALUES ($1, $2, NULL, $3, $4, $4, 'active', $5::timestamptz, NULL)",
        )
        .bind(&grant_id)
        .bind(user_id)
        .bind(days_i32)
        .bind(ONE_TB_BYTES)
        .bind(now.to_rfc3339())
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入管理员人工补偿会员授权批次失败", e))?;

        let new_exp = Self::recompute_membership_from_grants_tx(&mut tx, user_id, now)
            .await?
            .unwrap_or_else(|| (now + Duration::days(days)).to_rfc3339());

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "user.membership_grant",
            user_id,
            &serde_json::json!({ "days": days, "expires_at": new_exp, "reason": reason }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交人工补偿会员事务失败", e))?;
        Ok(new_exp)
    }

    pub async fn admin_list_orders(&self) -> Result<Vec<OrderRecord>, CloudError> {
        let rows = sqlx::query(
            "SELECT o.order_id, o.user_id, u.email, o.sku, o.amount_cents::BIGINT, o.currency, o.refunded_amount_cents::BIGINT,
                    o.status, o.provider, o.checkout_url, o.qr_code_url,
                    to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(o.paid_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(o.refunded_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    o.provider_trade_no, o.refund_request_id, o.refund_channel_status, o.refund_provider_id
             FROM billing_orders o
             JOIN users u ON u.id = o.user_id
             ORDER BY o.created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询管理台全部订单失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(OrderRecord {
                order_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
                user_email: Some(r.try_get::<String, _>(2).map_err(map_row_err)?),
                sku: r.try_get::<String, _>(3).map_err(map_row_err)?,
                amount_cents: r.try_get::<i64, _>(4).map_err(map_row_err)?,
                currency: r.try_get::<String, _>(5).map_err(map_row_err)?,
                refunded_amount_cents: r.try_get::<i64, _>(6).map_err(map_row_err)?,
                status: r.try_get::<String, _>(7).map_err(map_row_err)?,
                provider: r.try_get::<String, _>(8).map_err(map_row_err)?,
                checkout_url: r.try_get::<Option<String>, _>(9).map_err(map_row_err)?,
                qr_code_url: r.try_get::<Option<String>, _>(10).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(11).map_err(map_row_err)?,
                paid_at: r.try_get::<Option<String>, _>(12).map_err(map_row_err)?,
                refunded_at: r.try_get::<Option<String>, _>(13).map_err(map_row_err)?,
                provider_trade_no: r.try_get::<Option<String>, _>(14).map_err(map_row_err)?,
                refund_request_id: r.try_get::<Option<String>, _>(15).map_err(map_row_err)?,
                refund_channel_status: r.try_get::<Option<String>, _>(16).map_err(map_row_err)?,
                refund_provider_id: r.try_get::<Option<String>, _>(17).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    /// N-41 / R4-15: Atomically transition `'paid' -> 'refund_pending'` (generating & persisting
    /// `refund_attempt_id = ratt_<uuid>` and clearing stale `refund_provider_id = NULL`) or confirm
    /// existing `'refund_pending'` BEFORE calling upstream refund APIs.
    pub async fn admin_begin_refund_attempt(
        &self,
        order_id: &str,
        candidate_refund_request_id: &str,
        reason: &str,
        actor: &str,
    ) -> Result<BeginRefundAttemptOutcome, CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::lock_order_refund_tx(&mut tx, order_id).await?;

        let row = sqlx::query(
            "SELECT status, refund_request_id, refund_channel_status, refund_provider_id, refund_attempt_id
             FROM billing_orders
             WHERE order_id = $1
             FOR UPDATE",
        )
        .bind(order_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定发起退款订单失败", e))?;

        let Some(r) = row else {
            return Err(CloudError::NotFound("订单不存在".to_string()));
        };
        let cur_status = r.try_get::<String, _>(0).map_err(map_row_err)?;
        let cur_req_id = r.try_get::<Option<String>, _>(1).map_err(map_row_err)?;
        let cur_chan_status = r.try_get::<Option<String>, _>(2).map_err(map_row_err)?;
        let cur_prov_id = r.try_get::<Option<String>, _>(3).map_err(map_row_err)?;
        let cur_attempt_id = r.try_get::<Option<String>, _>(4).map_err(map_row_err)?;

        if cur_status == "refunded" {
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交已退款检查事务失败", e))?;
            return Ok(BeginRefundAttemptOutcome::AlreadyRefunded);
        }

        let clean_cur_req = cur_req_id.as_deref().map(str::trim).filter(|s| !s.is_empty());
        let clean_cur_chan = cur_chan_status
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let clean_cur_prov = cur_prov_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let clean_cur_attempt = cur_attempt_id
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty());

        let (effective_req_id, effective_attempt_id) = if cur_status == "paid" {
            let should_rotate = clean_cur_prov.is_some()
                || matches!(clean_cur_chan, Some("canceled" | "abnormal" | "closed"));
            let req_id = if should_rotate && clean_cur_req == Some(candidate_refund_request_id) {
                format!(
                    "ref_{order_id}_{}",
                    &Uuid::new_v4().simple().to_string()[..8]
                )
            } else {
                candidate_refund_request_id.to_string()
            };
            let attempt_id = format!("ratt_{}", Uuid::new_v4().simple());
            sqlx::query(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_request_id = $2,
                     refund_channel_status = 'pending',
                     refund_provider_id = NULL,
                     refund_attempt_id = $3
                 WHERE order_id = $1 AND status = 'paid'",
            )
            .bind(order_id)
            .bind(&req_id)
            .bind(&attempt_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("原子切换订单为退款中失败", e))?;
            (req_id, attempt_id)
        } else if cur_status == "refund_pending" {
            if clean_cur_chan == Some("pending") {
                let req_id = clean_cur_req
                    .map(str::to_string)
                    .unwrap_or_else(|| candidate_refund_request_id.to_string());
                let attempt_id = clean_cur_attempt
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("ratt_{}", Uuid::new_v4().simple()));
                sqlx::query(
                    "UPDATE billing_orders
                     SET refund_request_id = $2,
                         refund_channel_status = 'pending',
                         refund_attempt_id = $3
                     WHERE order_id = $1 AND status = 'refund_pending'",
                )
                .bind(order_id)
                .bind(&req_id)
                .bind(&attempt_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("确认退款中订单重试状态失败", e))?;
                (req_id, attempt_id)
            } else {
                let req_id = candidate_refund_request_id.to_string();
                let attempt_id = format!("ratt_{}", Uuid::new_v4().simple());
                sqlx::query(
                    "UPDATE billing_orders
                     SET refund_request_id = $2,
                         refund_channel_status = 'pending',
                         refund_provider_id = NULL,
                         refund_attempt_id = $3
                     WHERE order_id = $1 AND status = 'refund_pending'",
                )
                .bind(order_id)
                .bind(&req_id)
                .bind(&attempt_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("确认退款中订单重试状态失败", e))?;
                (req_id, attempt_id)
            }
        } else {
            return Err(CloudError::BadRequest(
                "仅已支付或退款中的订单可发起上游渠道退款".to_string(),
            ));
        };

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "order.refund.attempt",
            order_id,
            &serde_json::json!({
                "refund_request_id": effective_req_id,
                "refund_attempt_id": effective_attempt_id,
                "previous_status": cur_status,
                "refund_channel_status": "pending",
                "reason": reason
            }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交发起退款事务失败", e))?;
        Ok(BeginRefundAttemptOutcome::Proceed {
            refund_request_id: effective_req_id,
            refund_attempt_id: effective_attempt_id,
        })
    }

    pub async fn admin_record_refund_failure(
        &self,
        order_id: &str,
        refund_request_id: &str,
        provider_refund_id: Option<&str>,
        error: &str,
        reason: &str,
        actor: &str,
    ) -> Result<bool, CloudError> {
        let clean_prov = provider_refund_id
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let mut tx = self.begin_tx().await?;
        Self::lock_order_refund_tx(&mut tx, order_id).await?;

        // R4-15: Immediately tombstone any real upstream provider_refund_id (`re_...`, etc.)
        // so late async failure webhooks for this failed attempt are already tombstoned.
        if let Some(re_id) = clean_prov
            && !matches!(re_id, "http_4xx_cached" | "sync_failed" | "attempt_failed")
        {
            let tombstone_key = format!("failed_re:{re_id}");
            sqlx::query(
                "INSERT INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 SELECT $1, order_id, 0, NOW() FROM billing_orders WHERE order_id = $2
                 ON CONFLICT (refund_key) DO NOTHING",
            )
            .bind(&tombstone_key)
            .bind(order_id)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("写入同步退款失败墓碑记录失败", e))?;
        }

        let res = sqlx::query(
            "UPDATE billing_orders
             SET status = 'paid',
                 refund_request_id = $2,
                 refund_channel_status = 'failed',
                 refund_provider_id = $3
             WHERE order_id = $1
               AND (
                   status = 'paid'
                   OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = $2))
               )",
        )
        .bind(order_id)
        .bind(refund_request_id)
        .bind(clean_prov)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("记录上游退款失败状态失败", e))?;

        if res.rows_affected() > 0 {
            Self::insert_audit_log_tx(
                &mut tx,
                actor,
                "order.refund.failed",
                order_id,
                &serde_json::json!({
                    "refund_request_id": refund_request_id,
                    "refund_channel_status": "failed",
                    "order_status": "paid",
                    "error": error,
                    "reason": reason
                }),
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交退款失败记录事务失败", e))?;
        Ok(res.rows_affected() > 0)
    }

    pub async fn admin_mark_refund_pending(
        &self,
        order_id: &str,
        refund_request_id: &str,
        provider_refund_id: Option<&str>,
        reason: &str,
        actor: &str,
    ) -> Result<MarkRefundPendingOutcome, CloudError> {
        let clean_prov_id = provider_refund_id.map(str::trim).filter(|s| !s.is_empty());
        let mut tx = self.begin_tx().await?;
        Self::lock_order_refund_tx(&mut tx, order_id).await?;

        // N-41: Check if an early failure/cancel webhook tombstone ALREADY arrived for this provider_refund_id!
        if let Some(re_id) = clean_prov_id {
            let tombstone_key = format!("failed_re:{re_id}");
            let has_tombstone: bool = sqlx::query_scalar(
                "SELECT EXISTS(SELECT 1 FROM billing_refund_events WHERE refund_key = $1 AND order_id = $2)",
            )
            .bind(&tombstone_key)
            .bind(order_id)
            .fetch_one(&mut *tx)
            .await
            .map_err(|e| map_pg_err("检查退款失败墓碑记录失败", e))?;

            if has_tombstone {
                let res = sqlx::query(
                    "UPDATE billing_orders
                     SET status = 'paid',
                         refund_request_id = $2,
                         refund_channel_status = 'failed',
                         refund_provider_id = $3
                     WHERE order_id = $1
                       AND (
                           status = 'paid'
                           OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = $2))
                       )",
                )
                .bind(order_id)
                .bind(refund_request_id)
                .bind(re_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("根据早到失败回调回滚订单状态失败", e))?;

                if res.rows_affected() > 0 {
                    Self::insert_audit_log_tx(
                        &mut tx,
                        actor,
                        "order.refund.failed",
                        order_id,
                        &serde_json::json!({
                            "refund_request_id": refund_request_id,
                            "refund_channel_status": "failed",
                            "refund_provider_id": re_id,
                            "early_webhook_tombstone": true,
                            "reason": reason
                        }),
                    )
                    .await?;
                    tx.commit()
                        .await
                        .map_err(|e| map_pg_err("提交早到退款失败回滚事务失败", e))?;
                    return Ok(MarkRefundPendingOutcome::EarlyFailedTombstone);
                }

                let cur_status: Option<String> = sqlx::query_scalar(
                    "SELECT status FROM billing_orders WHERE order_id = $1",
                )
                .bind(order_id)
                .fetch_optional(&mut *tx)
                .await
                .map_err(|e| map_pg_err("查询订单当前状态失败", e))?;
                tx.commit()
                    .await
                    .map_err(|e| map_pg_err("提交退款墓碑检查事务失败", e))?;
                if cur_status.as_deref() == Some("refunded") {
                    return Ok(MarkRefundPendingOutcome::AlreadyTerminal);
                }
                return Ok(MarkRefundPendingOutcome::EarlyFailedTombstone);
            }
        }

        let res = sqlx::query(
            "UPDATE billing_orders
             SET status = 'refund_pending',
                 refund_request_id = $2,
                 refund_channel_status = 'pending',
                 refund_provider_id = COALESCE($3, refund_provider_id)
             WHERE order_id = $1
               AND (
                   status = 'paid'
                   OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = $2))
               )",
        )
        .bind(order_id)
        .bind(refund_request_id)
        .bind(clean_prov_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("标记订单为退款处理中失败", e))?;

        if res.rows_affected() > 0 {
            Self::insert_audit_log_tx(
                &mut tx,
                actor,
                "order.refund.pending",
                order_id,
                &serde_json::json!({
                    "refund_request_id": refund_request_id,
                    "refund_channel_status": "pending",
                    "refund_provider_id": clean_prov_id,
                    "reason": reason
                }),
            )
            .await?;
        }
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交退款处理中事务失败", e))?;
        Ok(if res.rows_affected() > 0 {
            MarkRefundPendingOutcome::Pending
        } else {
            MarkRefundPendingOutcome::AlreadyTerminal
        })
    }

    pub async fn admin_refund_order_with_channel(
        &self,
        order_id: &str,
        refund_request_id: &str,
        refund_channel_status: &str,
        refund_provider_id: Option<&str>,
        reason: &str,
        actor: &str,
    ) -> Result<bool, CloudError> {
        let mut tx = self.begin_tx().await?;
        let refunded = Self::apply_order_refund_tx(
            &mut tx,
            order_id,
            Some(refund_request_id),
            Some(refund_channel_status),
            refund_provider_id,
        )
        .await?;
        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "order.refund",
            order_id,
            &serde_json::json!({
                "newly_refunded": refunded,
                "refund_request_id": refund_request_id,
                "refund_channel_status": refund_channel_status,
                "refund_provider_id": refund_provider_id,
                "reason": reason
            }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交管理台退款事务失败", e))?;
        Ok(refunded)
    }

    pub async fn admin_refund_order(
        &self,
        order_id: &str,
        reason: &str,
        actor: &str,
    ) -> Result<bool, CloudError> {
        let req_id = format!("ref_{order_id}");
        self.admin_refund_order_with_channel(
            order_id,
            &req_id,
            "sandbox_ledger_only",
            None,
            reason,
            actor,
        )
        .await
    }

    pub async fn admin_list_audit_logs(
        &self,
        limit: i64,
    ) -> Result<Vec<AdminAuditLogItem>, CloudError> {
        let rows = sqlx::query(
            "SELECT id, admin_actor, action, target_id, detail_json,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM admin_audit_logs
             ORDER BY created_at DESC
             LIMIT $1",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询管理员审计日志失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(AdminAuditLogItem {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                admin_actor: r.try_get::<String, _>(1).map_err(map_row_err)?,
                action: r.try_get::<String, _>(2).map_err(map_row_err)?,
                target_id: r.try_get::<String, _>(3).map_err(map_row_err)?,
                detail_json: r.try_get::<String, _>(4).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(5).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    pub async fn admin_insert_audit_log(
        &self,
        actor: &str,
        action: &str,
        target_id: &str,
        detail: &serde_json::Value,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        Self::insert_audit_log_tx(&mut tx, actor, action, target_id, detail).await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交管理员审计日志事务失败", e))?;
        Ok(())
    }

    // =========================================================================
    // Multi-Admin RBAC CRUD
    // =========================================================================

    pub async fn authenticate_admin_session(
        &self,
        token_hash: &str,
    ) -> Result<Option<(String, String, String, String)>, CloudError> {
        let row = sqlx::query(
            "SELECT u.id, u.email, u.role, u.status
             FROM admin_sessions s
             JOIN admin_users u ON u.id = s.admin_user_id
             WHERE s.token_hash = $1 AND s.expires_at > NOW()",
        )
        .bind(token_hash)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验管理员会话失败", e))?;
        match row {
            Some(r) => Ok(Some((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
                r.try_get::<String, _>(2).map_err(map_row_err)?,
                r.try_get::<String, _>(3).map_err(map_row_err)?,
            ))),
            None => Ok(None),
        }
    }

    pub async fn seed_bootstrap_admin(
        &self,
        admin_id: &str,
        email: &str,
        pw_hash: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        sqlx::query(
            "INSERT INTO admin_users (id, email, password_hash, role, totp_secret, status, created_at, updated_at)
             VALUES ($1, $2, $3, 'super_admin', NULL, 'active', $4::timestamptz, $4::timestamptz)
             ON CONFLICT (email) DO NOTHING",
        )
        .bind(admin_id)
        .bind(email)
        .bind(pw_hash)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("幂等写入初始超级管理员失败", e))?;
        Ok(())
    }

    pub async fn get_admin_user_for_login(
        &self,
        email: &str,
    ) -> Result<Option<(String, String, String, Option<String>, String)>, CloudError> {
        let row = sqlx::query(
            "SELECT id, role, password_hash, totp_secret, status
             FROM admin_users WHERE email = $1",
        )
        .bind(email)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询管理员账号失败", e))?;
        match row {
            Some(r) => Ok(Some((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
                r.try_get::<String, _>(2).map_err(map_row_err)?,
                r.try_get::<Option<String>, _>(3).map_err(map_row_err)?,
                r.try_get::<String, _>(4).map_err(map_row_err)?,
            ))),
            None => Ok(None),
        }
    }

    pub async fn create_admin_session(
        &self,
        token_hash: &str,
        admin_user_id: &str,
        email: &str,
        role: &str,
        now_str: &str,
        exp_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query("DELETE FROM admin_sessions WHERE expires_at <= NOW()")
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("清理过期管理员会话失败", e))?;
        sqlx::query(
            "INSERT INTO admin_sessions (token_hash, admin_user_id, created_at, expires_at)
             VALUES ($1, $2, $3::timestamptz, $4::timestamptz)",
        )
        .bind(token_hash)
        .bind(admin_user_id)
        .bind(now_str)
        .bind(exp_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("创建管理员会话失败", e))?;
        Self::insert_audit_log_tx(
            &mut tx,
            email,
            "admin.auth.login",
            admin_user_id,
            &serde_json::json!({ "role": role }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交管理员登录事务失败", e))?;
        Ok(())
    }

    pub async fn revoke_admin_session(
        &self,
        token_hash: &str,
        actor: &str,
        admin_id: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        sqlx::query("DELETE FROM admin_sessions WHERE token_hash = $1")
            .bind(token_hash)
            .execute(&mut *tx)
            .await
            .map_err(|e| map_pg_err("吊销管理员会话失败", e))?;
        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "admin.auth.logout",
            admin_id,
            &serde_json::json!({}),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交管理员注销事务失败", e))?;
        Ok(())
    }

    pub async fn list_admin_users(&self) -> Result<Vec<AdminAccountItem>, CloudError> {
        let rows = sqlx::query(
            "SELECT id, email, role, status, totp_secret,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM admin_users
             ORDER BY created_at DESC",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询管理员账号列表失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let totp = r.try_get::<Option<String>, _>(4).map_err(map_row_err)?;
            out.push(AdminAccountItem {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                email: r.try_get::<String, _>(1).map_err(map_row_err)?,
                role: r.try_get::<String, _>(2).map_err(map_row_err)?,
                status: r.try_get::<String, _>(3).map_err(map_row_err)?,
                has_totp: totp.as_deref().is_some_and(|s| !s.trim().is_empty()),
                created_at: r.try_get::<String, _>(5).map_err(map_row_err)?,
                updated_at: r.try_get::<String, _>(6).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_admin_user(
        &self,
        admin_id: &str,
        email: &str,
        pw_hash: &str,
        role: &str,
        totp_secret: Option<&str>,
        now_str: &str,
        actor: &str,
    ) -> Result<AdminAccountItem, CloudError> {
        let mut tx = self.begin_tx().await?;
        let exists: bool =
            sqlx::query_scalar("SELECT EXISTS(SELECT 1 FROM admin_users WHERE email = $1)")
                .bind(email)
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("检查管理员邮箱重复失败", e))?;
        if exists {
            return Err(CloudError::Conflict("该管理员邮箱已存在".to_string()));
        }

        sqlx::query(
            "INSERT INTO admin_users (id, email, password_hash, role, totp_secret, status, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, 'active', $6::timestamptz, $6::timestamptz)",
        )
        .bind(admin_id)
        .bind(email)
        .bind(pw_hash)
        .bind(role)
        .bind(totp_secret)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_unique_or_internal("创建管理员账号失败", "该管理员邮箱已存在", e))?;

        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            "admin_user.create",
            admin_id,
            &serde_json::json!({ "email": email, "role": role }),
        )
        .await?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交创建管理员账号事务失败", e))?;

        Ok(AdminAccountItem {
            id: admin_id.to_string(),
            email: email.to_string(),
            role: role.to_string(),
            status: "active".to_string(),
            has_totp: totp_secret.is_some(),
            created_at: now_str.to_string(),
            updated_at: now_str.to_string(),
        })
    }

    pub async fn update_admin_user_status(
        &self,
        target_id: &str,
        new_status: &str,
        now_str: &str,
        actor: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        let res = sqlx::query(
            "UPDATE admin_users SET status = $2, updated_at = $3::timestamptz WHERE id = $1",
        )
        .bind(target_id)
        .bind(new_status)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新管理员状态失败", e))?;
        if res.rows_affected() == 0 {
            return Err(CloudError::NotFound("管理员账号不存在".to_string()));
        }
        if new_status == "disabled" {
            sqlx::query("DELETE FROM admin_sessions WHERE admin_user_id = $1")
                .bind(target_id)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("清理已禁用管理员会话失败", e))?;
        }
        Self::insert_audit_log_tx(
            &mut tx,
            actor,
            &format!("admin_user.status.{new_status}"),
            target_id,
            &serde_json::json!({ "status": new_status }),
        )
        .await?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交管理员状态更新事务失败", e))?;
        Ok(())
    }

    // =========================================================================
    // Shared Rate Limiting
    // =========================================================================

    pub async fn check_and_record_rate_limit(
        &self,
        key: &str,
        limit_per_min: u32,
        window_ms: i64,
    ) -> Result<Result<(), u64>, CloudError> {
        if limit_per_min == 0 {
            return Ok(Ok(()));
        }
        let mut tx = self.begin_tx().await?;
        let now_ms: i64 =
            sqlx::query_scalar("SELECT (EXTRACT(EPOCH FROM NOW()) * 1000)::BIGINT")
                .fetch_one(&mut *tx)
                .await
                .map_err(|e| map_pg_err("获取数据库时钟失败", e))?;

        let window_ms = window_ms.max(1000);
        if now_ms.rem_euclid(64) == 0 {
            sqlx::query("DELETE FROM rate_limit_buckets WHERE updated_at_ms < $1")
                .bind(now_ms - 2 * window_ms)
                .execute(&mut *tx)
                .await
                .map_err(|e| map_pg_err("清理过期限流桶失败", e))?;
        }

        sqlx::query(
            "INSERT INTO rate_limit_buckets
             (bucket_key, window_start_ms, current_count, prev_count, updated_at_ms)
             VALUES ($1, $2, 0, 0, $2)
             ON CONFLICT (bucket_key) DO NOTHING",
        )
        .bind(key)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("初始化限流桶失败", e))?;

        let row = sqlx::query(
            "SELECT window_start_ms, current_count, prev_count
             FROM rate_limit_buckets
             WHERE bucket_key = $1
             FOR UPDATE",
        )
        .bind(key)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("锁定限流桶失败", e))?;

        let ws = row.try_get::<i64, _>(0).map_err(map_row_err)?;
        let c = row.try_get::<i32, _>(1).map_err(map_row_err)? as i64;
        let p = row.try_get::<i32, _>(2).map_err(map_row_err)? as i64;

        let elapsed = now_ms - ws;
        let (win_start, cur, prev) = if elapsed >= 2 * window_ms {
            (now_ms, 0_i64, 0_i64)
        } else if elapsed >= window_ms {
            (ws + window_ms, 0_i64, c.max(0))
        } else {
            (ws, c.max(0), p.max(0))
        };

        let elapsed_ms = (now_ms - win_start).clamp(0, window_ms);
        let prev_weight = (window_ms - elapsed_ms) as f64 / window_ms as f64;
        let effective = cur + (prev as f64 * prev_weight).floor() as i64;

        if effective >= limit_per_min as i64 {
            let retry_after =
                (((win_start + window_ms - now_ms) + 999) / 1000).clamp(1, 60) as u64;
            tx.commit()
                .await
                .map_err(|e| map_pg_err("提交限流拒绝事务失败", e))?;
            return Ok(Err(retry_after));
        }

        sqlx::query(
            "UPDATE rate_limit_buckets
             SET window_start_ms = $2,
                 current_count = $3,
                 prev_count = $4,
                 updated_at_ms = $5
             WHERE bucket_key = $1",
        )
        .bind(key)
        .bind(win_start)
        .bind((cur + 1) as i32)
        .bind(prev as i32)
        .bind(now_ms)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("更新限流桶计数失败", e))?;

        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交限流计数事务失败", e))?;
        Ok(Ok(()))
    }

    // =========================================================================
    // Transactional Email Outbox
    // =========================================================================

    #[allow(clippy::too_many_arguments)]
    pub async fn enqueue_email_outbox(
        &self,
        id: &str,
        idempotency_key: &str,
        user_id: Option<&str>,
        to_email: &str,
        from_email: &str,
        subject: &str,
        html_body: &str,
        category: &str,
        max_attempts: i32,
        now_str: &str,
    ) -> Result<bool, CloudError> {
        let res = sqlx::query(
            "INSERT INTO email_outbox
             (id, idempotency_key, user_id, to_email, from_email, subject, html_body, category,
              status, attempt_count, max_attempts, next_attempt_at, last_error, provider_message_id, sent_at, created_at, updated_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'pending', 0, $9, $10::timestamptz, '', NULL, NULL, $10::timestamptz, $10::timestamptz)
             ON CONFLICT (idempotency_key) DO NOTHING",
        )
        .bind(id)
        .bind(idempotency_key)
        .bind(user_id)
        .bind(to_email)
        .bind(from_email)
        .bind(subject)
        .bind(html_body)
        .bind(category)
        .bind(max_attempts)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("入队事务邮件失败", e))?;
        Ok(res.rows_affected() > 0)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn finalize_email_outbox_attempt(
        &self,
        id: &str,
        status: &str,
        attempt_count: i32,
        next_attempt_at: &str,
        last_error: &str,
        provider_message_id: Option<&str>,
        sent_at: Option<&str>,
        now_str: &str,
    ) -> Result<(), CloudError> {
        sqlx::query(
            "UPDATE email_outbox
             SET status = $2,
                 attempt_count = $3,
                 next_attempt_at = $4::timestamptz,
                 last_error = $5,
                 provider_message_id = COALESCE($6, provider_message_id),
                 sent_at = COALESCE($7::timestamptz, sent_at),
                 updated_at = $8::timestamptz
             WHERE id = $1",
        )
        .bind(id)
        .bind(status)
        .bind(attempt_count)
        .bind(next_attempt_at)
        .bind(last_error)
        .bind(provider_message_id)
        .bind(sent_at)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("更新事务邮件投递结果失败", e))?;
        Ok(())
    }

    pub async fn claim_due_email_outbox(
        &self,
        limit: i64,
    ) -> Result<Vec<EmailOutboxRecord>, CloudError> {
        let rows = sqlx::query(
            "WITH due AS (
                 SELECT id
                 FROM email_outbox
                 WHERE status = 'pending' AND next_attempt_at <= NOW()
                 ORDER BY next_attempt_at ASC, created_at ASC
                 LIMIT $1
                 FOR UPDATE SKIP LOCKED
             )
             UPDATE email_outbox e
             SET next_attempt_at = NOW() + INTERVAL '60 seconds',
                 updated_at = NOW()
             FROM due
             WHERE e.id = due.id
             RETURNING e.id, e.idempotency_key, e.user_id, e.to_email, e.from_email,
                       e.subject, e.html_body, e.category, e.attempt_count, e.max_attempts",
        )
        .bind(limit)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("认领待投递事务邮件失败", e))?;

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(EmailOutboxRecord {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                idempotency_key: r.try_get::<String, _>(1).map_err(map_row_err)?,
                user_id: r.try_get::<Option<String>, _>(2).map_err(map_row_err)?,
                to_email: r.try_get::<String, _>(3).map_err(map_row_err)?,
                from_email: r.try_get::<String, _>(4).map_err(map_row_err)?,
                subject: r.try_get::<String, _>(5).map_err(map_row_err)?,
                html_body: r.try_get::<String, _>(6).map_err(map_row_err)?,
                category: r.try_get::<String, _>(7).map_err(map_row_err)?,
                attempt_count: r.try_get::<i32, _>(8).map_err(map_row_err)?,
                max_attempts: r.try_get::<i32, _>(9).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    pub async fn email_outbox_status_counts(&self) -> Result<EmailOutboxStatusCounts, CloudError> {
        let rows = sqlx::query("SELECT status, COUNT(*)::BIGINT FROM email_outbox GROUP BY status")
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("统计邮件队列状态失败", e))?;
        let mut counts = EmailOutboxStatusCounts::default();
        for r in rows {
            let st = r.try_get::<String, _>(0).map_err(map_row_err)?;
            let cnt = r.try_get::<i64, _>(1).map_err(map_row_err)?;
            match st.as_str() {
                "pending" => counts.pending = cnt,
                "sent" => counts.sent = cnt,
                "failed" => counts.failed = cnt,
                _ => {}
            }
        }
        Ok(counts)
    }

    pub async fn admin_list_email_outbox(
        &self,
        status_filter: Option<&str>,
        limit: i64,
    ) -> Result<Vec<EmailOutboxAdminItem>, CloudError> {
        let rows = if let Some(st) = status_filter {
            sqlx::query(
                "SELECT id, idempotency_key, user_id, to_email, from_email, subject, category,
                        status, attempt_count, max_attempts,
                        to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        last_error, provider_message_id,
                        to_char(sent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                 FROM email_outbox
                 WHERE status = $1
                 ORDER BY created_at DESC
                 LIMIT $2",
            )
            .bind(st)
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("按状态查询邮件队列失败", e))?
        } else {
            sqlx::query(
                "SELECT id, idempotency_key, user_id, to_email, from_email, subject, category,
                        status, attempt_count, max_attempts,
                        to_char(next_attempt_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        last_error, provider_message_id,
                        to_char(sent_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                        to_char(updated_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
                 FROM email_outbox
                 ORDER BY created_at DESC
                 LIMIT $1",
            )
            .bind(limit)
            .fetch_all(&self.pool)
            .await
            .map_err(|e| map_pg_err("查询邮件队列失败", e))?
        };

        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(EmailOutboxAdminItem {
                id: r.try_get::<String, _>(0).map_err(map_row_err)?,
                idempotency_key: r.try_get::<String, _>(1).map_err(map_row_err)?,
                user_id: r.try_get::<Option<String>, _>(2).map_err(map_row_err)?,
                to_email: r.try_get::<String, _>(3).map_err(map_row_err)?,
                from_email: r.try_get::<String, _>(4).map_err(map_row_err)?,
                subject: r.try_get::<String, _>(5).map_err(map_row_err)?,
                category: r.try_get::<String, _>(6).map_err(map_row_err)?,
                status: r.try_get::<String, _>(7).map_err(map_row_err)?,
                attempt_count: r.try_get::<i32, _>(8).map_err(map_row_err)?,
                max_attempts: r.try_get::<i32, _>(9).map_err(map_row_err)?,
                next_attempt_at: r.try_get::<String, _>(10).map_err(map_row_err)?,
                last_error: r.try_get::<String, _>(11).map_err(map_row_err)?,
                provider_message_id: r.try_get::<Option<String>, _>(12).map_err(map_row_err)?,
                sent_at: r.try_get::<Option<String>, _>(13).map_err(map_row_err)?,
                created_at: r.try_get::<String, _>(14).map_err(map_row_err)?,
                updated_at: r.try_get::<String, _>(15).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    // =========================================================================
    // Storage Orphan Cleanup Helper
    // =========================================================================

    pub async fn list_referenced_template_file_paths(
        &self,
    ) -> Result<Vec<(String, String, String)>, CloudError> {
        let mut out = Vec::new();
        let rows1 = sqlx::query(
            "SELECT id, latest_version, file_path FROM templates WHERE status != 'deleted'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板引用路径失败", e))?;
        for r in rows1 {
            out.push((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
                r.try_get::<String, _>(2).map_err(map_row_err)?,
            ));
        }

        let rows2 = sqlx::query(
            "SELECT tv.template_id, tv.version, tv.file_path
             FROM template_versions tv
             JOIN templates t ON t.id = tv.template_id
             WHERE t.status != 'deleted'",
        )
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询模板版本引用路径失败", e))?;
        for r in rows2 {
            out.push((
                r.try_get::<String, _>(0).map_err(map_row_err)?,
                r.try_get::<String, _>(1).map_err(map_row_err)?,
                r.try_get::<String, _>(2).map_err(map_row_err)?,
            ));
        }
        Ok(out)
    }

    async fn insert_audit_log_tx(
        tx: &mut Transaction<'_, Postgres>,
        actor: &str,
        action: &str,
        target_id: &str,
        detail: &serde_json::Value,
    ) -> Result<(), CloudError> {
        let id = format!("aud_{}", Uuid::new_v4().simple());
        let detail_json = serde_json::to_string(detail)?;
        sqlx::query(
            "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
             VALUES ($1, $2, $3, $4, $5, NOW())",
        )
        .bind(id)
        .bind(actor)
        .bind(action)
        .bind(target_id)
        .bind(detail_json)
        .execute(&mut **tx)
        .await
        .map_err(|e| map_pg_err("写入管理员审计日志失败", e))?;
        Ok(())
    }

    async fn begin_tx(&self) -> Result<Transaction<'_, Postgres>, CloudError> {
        self.pool
            .begin()
            .await
            .map_err(|e| map_pg_err("开启 PostgreSQL 事务失败", e))
    }

    // =========================================================================
    // Organizations (seat-gated; $0 org container)
    // =========================================================================

    pub async fn create_organization(
        &self,
        user_id: &str,
        org_id: &str,
        slug: &str,
        name: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "创建或加入组织需要有效付费席位（$15/年/人）".to_string(),
            ));
        }
        sqlx::query(
            "INSERT INTO organizations (id, slug, name, owner_user_id, created_at)
             VALUES ($1, $2, $3, $4, $5::timestamptz)",
        )
        .bind(org_id)
        .bind(slug)
        .bind(name)
        .bind(user_id)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_unique_or_internal("创建组织失败", "组织 slug 已存在", e))?;
        sqlx::query(
            "INSERT INTO org_members (org_id, user_id, role, joined_at)
             VALUES ($1, $2, 'owner', $3::timestamptz)",
        )
        .bind(org_id)
        .bind(user_id)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入组织所有者失败", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交创建组织事务失败", e))?;
        Ok(())
    }

    pub async fn list_organizations(
        &self,
        user_id: &str,
    ) -> Result<Vec<crate::orgs::OrgItem>, CloudError> {
        let rows = sqlx::query(
            "SELECT o.id, o.slug, o.name, o.owner_user_id, om.role,
                    to_char(o.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    (SELECT COUNT(*)::BIGINT FROM org_members m WHERE m.org_id = o.id)
             FROM organizations o
             JOIN org_members om ON om.org_id = o.id
             WHERE om.user_id = $1
             ORDER BY o.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织列表失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(crate::orgs::OrgItem {
                org_id: r.try_get(0).map_err(map_row_err)?,
                slug: r.try_get(1).map_err(map_row_err)?,
                name: r.try_get(2).map_err(map_row_err)?,
                owner_user_id: r.try_get(3).map_err(map_row_err)?,
                my_role: r.try_get(4).map_err(map_row_err)?,
                created_at: r.try_get(5).map_err(map_row_err)?,
                member_count: r.try_get(6).map_err(map_row_err)?,
            });
        }
        Ok(out)
    }

    pub async fn list_org_members(
        &self,
        user_id: &str,
        org_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let rows = sqlx::query(
            "SELECT om.user_id, u.email, om.role,
                    to_char(om.joined_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM org_members om
             JOIN users u ON u.id = om.user_id
             WHERE om.org_id = $1 AND u.status = 'active'
             ORDER BY CASE om.role
               WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 WHEN 'member' THEN 2 ELSE 3 END,
               u.email ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织成员失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::json!({
                "user_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "email": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "role": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "joined_at": r.try_get::<String, _>(3).map_err(map_row_err)?
            }));
        }
        Ok(out)
    }

    pub async fn ensure_org_member(&self, user_id: &str, org_id: &str) -> Result<String, CloudError> {
        let role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验组织成员失败", e))?;
        role.ok_or_else(|| CloudError::ForbiddenQuota("您不是该组织成员".to_string()))
    }

    async fn ensure_org_admin(&self, user_id: &str, org_id: &str) -> Result<String, CloudError> {
        let role = self.ensure_org_member(user_id, org_id).await?;
        if !matches!(role.as_str(), "owner" | "admin") {
            return Err(CloudError::ForbiddenQuota(
                "需要组织 owner 或 admin 权限".to_string(),
            ));
        }
        Ok(role)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_org_invitation(
        &self,
        inviter_user_id: &str,
        org_id: &str,
        target: &str,
        role: &str,
        inv_id: &str,
        token_hash: &str,
        expires_at: &str,
        created_at: &str,
    ) -> Result<OrgInviteCreateResult, CloudError> {
        if !self.is_active_paid_member(inviter_user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "创建或加入组织需要有效付费席位（$15/年/人）".to_string(),
            ));
        }
        self.ensure_org_admin(inviter_user_id, org_id).await?;
        let soft = "若该邮箱已注册并持有有效席位，将收到组织邀请".to_string();
        let row = sqlx::query(
            "SELECT id, email, status FROM users WHERE id = $1 OR lower(email) = lower($1)",
        )
        .bind(target)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查找邀请对象失败", e))?;
        let Some(r) = row else {
            return Ok(OrgInviteCreateResult {
                created: false,
                message: soft,
            });
        };
        let invitee_id: String = r.try_get(0).map_err(map_row_err)?;
        let invitee_email: String = r.try_get(1).map_err(map_row_err)?;
        let status: String = r.try_get(2).map_err(map_row_err)?;
        if status != "active" || !self.is_active_paid_member(&invitee_id).await? {
            return Ok(OrgInviteCreateResult {
                created: false,
                message: soft,
            });
        }
        let already: Option<String> = sqlx::query_scalar(
            "SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(&invitee_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("检查组织成员失败", e))?;
        if already.is_some() {
            return Err(CloudError::BadRequest("对方已是组织成员".to_string()));
        }
        sqlx::query(
            "INSERT INTO org_invitations
             (id, org_id, inviter_user_id, invitee_user_id, invitee_email, role, token_hash, status, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, 'pending', $8::timestamptz, $9::timestamptz)",
        )
        .bind(inv_id)
        .bind(org_id)
        .bind(inviter_user_id)
        .bind(&invitee_id)
        .bind(&invitee_email)
        .bind(role)
        .bind(token_hash)
        .bind(expires_at)
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("写入组织邀请失败", e))?;
        Ok(OrgInviteCreateResult {
            created: true,
            message: format!("已向 {invitee_email} 发送邀请"),
        })
    }

    pub async fn list_my_org_invitations(
        &self,
        user_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        let rows = sqlx::query(
            "SELECT i.id, i.org_id, o.name, i.inviter_user_id, u.email, i.role, i.status,
                    to_char(i.expires_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"'),
                    to_char(i.created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM org_invitations i
             JOIN organizations o ON o.id = i.org_id
             JOIN users u ON u.id = i.inviter_user_id
             WHERE i.invitee_user_id = $1 AND i.status = 'pending' AND i.expires_at > NOW()
             ORDER BY i.created_at DESC",
        )
        .bind(user_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织邀请失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::json!({
                "invitation_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "org_id": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "org_name": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "inviter_user_id": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "inviter_email": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "role": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "status": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "expires_at": r.try_get::<String, _>(7).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(8).map_err(map_row_err)?
            }));
        }
        Ok(out)
    }

    pub async fn accept_org_invitation(
        &self,
        user_id: &str,
        invitation_id: Option<&str>,
        invite_token: Option<&str>,
        now_str: &str,
    ) -> Result<OrgAcceptResult, CloudError> {
        if !self.is_active_paid_member(user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "创建或加入组织需要有效付费席位（$15/年/人）".to_string(),
            ));
        }
        let row = if let Some(token) = invite_token {
            let th = crate::storage::sha256_hex(token.as_bytes());
            sqlx::query(
                "SELECT id, org_id, invitee_user_id, role FROM org_invitations
                 WHERE token_hash = $1 AND status = 'pending' AND expires_at > NOW()",
            )
            .bind(th)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按 token 查找组织邀请失败", e))?
        } else if let Some(id) = invitation_id {
            sqlx::query(
                "SELECT id, org_id, invitee_user_id, role FROM org_invitations
                 WHERE id = $1 AND status = 'pending' AND expires_at > NOW()",
            )
            .bind(id)
            .fetch_optional(&self.pool)
            .await
            .map_err(|e| map_pg_err("按 id 查找组织邀请失败", e))?
        } else {
            return Err(CloudError::BadRequest(
                "需要 invitation_id 或 invite_token".to_string(),
            ));
        };
        let Some(r) = row else {
            return Err(CloudError::NotFound("邀请不存在或已失效".to_string()));
        };
        let inv_id: String = r.try_get(0).map_err(map_row_err)?;
        let org_id: String = r.try_get(1).map_err(map_row_err)?;
        let invitee: String = r.try_get(2).map_err(map_row_err)?;
        let role: String = r.try_get(3).map_err(map_row_err)?;
        if invitee != user_id {
            return Err(CloudError::ForbiddenQuota(
                "只能接受发给自己的邀请".to_string(),
            ));
        }
        let mut tx = self.begin_tx().await?;
        sqlx::query(
            "UPDATE org_invitations SET status = 'accepted', responded_at = $1::timestamptz WHERE id = $2",
        )
        .bind(now_str)
        .bind(&inv_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("接受组织邀请失败", e))?;
        sqlx::query(
            "INSERT INTO org_members (org_id, user_id, role, joined_at)
             VALUES ($1, $2, $3, $4::timestamptz)
             ON CONFLICT (org_id, user_id) DO NOTHING",
        )
        .bind(&org_id)
        .bind(user_id)
        .bind(&role)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("加入组织失败", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交接受组织邀请失败", e))?;
        Ok(OrgAcceptResult {
            invitation_id: inv_id,
            org_id,
            role,
        })
    }

    pub async fn decline_org_invitation(
        &self,
        user_id: &str,
        invitation_id: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let invitee: Option<String> = sqlx::query_scalar(
            "SELECT invitee_user_id FROM org_invitations WHERE id = $1 AND status = 'pending'",
        )
        .bind(invitation_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查找组织邀请失败", e))?;
        let Some(invitee) = invitee else {
            return Err(CloudError::NotFound("邀请不存在或已处理".to_string()));
        };
        if invitee != user_id {
            return Err(CloudError::ForbiddenQuota(
                "只能拒绝发给自己的邀请".to_string(),
            ));
        }
        sqlx::query(
            "UPDATE org_invitations SET status = 'declined', responded_at = $1::timestamptz WHERE id = $2",
        )
        .bind(now_str)
        .bind(invitation_id)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("拒绝组织邀请失败", e))?;
        Ok(())
    }

    pub async fn leave_organization(&self, user_id: &str, org_id: &str) -> Result<(), CloudError> {
        let role = self.ensure_org_member(user_id, org_id).await?;
        if role == "owner" {
            return Err(CloudError::BadRequest(
                "owner 不能直接离开，请先转让组织所有权".to_string(),
            ));
        }
        sqlx::query("DELETE FROM org_members WHERE org_id = $1 AND user_id = $2")
            .bind(org_id)
            .bind(user_id)
            .execute(&self.pool)
            .await
            .map_err(|e| map_pg_err("离开组织失败", e))?;
        Ok(())
    }

    pub async fn list_org_skills(
        &self,
        user_id: &str,
        org_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let rows = sqlx::query(
            "SELECT id, slug, name, description, version, package_sha256, signature_b64, publisher_user_id,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM org_skills WHERE org_id = $1 AND status = 'active'
             ORDER BY created_at DESC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织 Skill 失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::json!({
                "skill_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "slug": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "description": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "version": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "package_sha256": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "signature_b64": r.try_get::<String, _>(6).map_err(map_row_err)?,
                "publisher_user_id": r.try_get::<String, _>(7).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(8).map_err(map_row_err)?
            }));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn publish_org_skill(
        &self,
        user_id: &str,
        org_id: &str,
        skill_id: &str,
        slug: &str,
        name: &str,
        description: &str,
        version: &str,
        sha: &str,
        signature_b64: &str,
        rel_path: &str,
        now_str: &str,
        raw: &[u8],
    ) -> Result<(), CloudError> {
        self.ensure_org_admin(user_id, org_id).await?;
        // Persist bytes beside DB metadata via local path convention; object store can wrap later.
        let abs = std::env::temp_dir()
            .join("wpmmcc-org-skills")
            .join(org_id)
            .join(format!("{skill_id}.skillpkg"));
        if let Some(parent) = abs.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(&abs, raw)?;
        let path = abs.to_string_lossy().to_string();
        let _ = rel_path;
        sqlx::query(
            "INSERT INTO org_skills
             (id, org_id, slug, name, description, version, package_sha256, signature_b64, file_path, publisher_user_id, status, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, 'active', $11::timestamptz)",
        )
        .bind(skill_id)
        .bind(org_id)
        .bind(slug)
        .bind(name)
        .bind(description)
        .bind(version)
        .bind(sha)
        .bind(signature_b64)
        .bind(path)
        .bind(user_id)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("发布组织 Skill 失败", e))?;
        Ok(())
    }

    pub async fn download_org_skill(
        &self,
        user_id: &str,
        org_id: &str,
        skill_id: &str,
    ) -> Result<(Vec<u8>, String), CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let row = sqlx::query(
            "SELECT file_path, package_sha256 FROM org_skills
             WHERE id = $1 AND org_id = $2 AND status = 'active'",
        )
        .bind(skill_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织 Skill 失败", e))?;
        let Some(r) = row else {
            return Err(CloudError::NotFound("组织 Skill 不存在".to_string()));
        };
        let path: String = r.try_get(0).map_err(map_row_err)?;
        let sha: String = r.try_get(1).map_err(map_row_err)?;
        let bytes = std::fs::read(&path)
            .map_err(|e| CloudError::Internal(format!("读取 Skill 包失败: {e}")))?;
        Ok((bytes, sha))
    }

    pub async fn list_org_env_bindings(
        &self,
        user_id: &str,
        org_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let rows = sqlx::query(
            "SELECT id, name, env_type, connection_hint, keyring_key_names_json, created_by,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM org_env_bindings WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织环境绑定失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            let keys_json: String = r.try_get(4).map_err(map_row_err)?;
            let keys: serde_json::Value =
                serde_json::from_str(&keys_json).unwrap_or_else(|_| serde_json::json!([]));
            out.push(serde_json::json!({
                "binding_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "env_type": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "connection_hint": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "keyring_key_names": keys,
                "created_by": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(6).map_err(map_row_err)?
            }));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_org_env_binding(
        &self,
        user_id: &str,
        org_id: &str,
        id: &str,
        name: &str,
        env_type: &str,
        connection_hint: &str,
        keys_json: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        self.ensure_org_admin(user_id, org_id).await?;
        sqlx::query(
            "INSERT INTO org_env_bindings
             (id, org_id, name, env_type, connection_hint, keyring_key_names_json, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)",
        )
        .bind(id)
        .bind(org_id)
        .bind(name)
        .bind(env_type)
        .bind(connection_hint)
        .bind(keys_json)
        .bind(user_id)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建组织环境绑定失败", e))?;
        Ok(())
    }

    pub async fn list_org_remote_targets(
        &self,
        user_id: &str,
        org_id: &str,
    ) -> Result<Vec<serde_json::Value>, CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let rows = sqlx::query(
            "SELECT id, name, host_hint, broker_endpoint, notes, created_by,
                    to_char(created_at AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS.US\"Z\"')
             FROM org_remote_targets WHERE org_id = $1 ORDER BY name ASC",
        )
        .bind(org_id)
        .fetch_all(&self.pool)
        .await
        .map_err(|e| map_pg_err("查询组织 Staging 目标失败", e))?;
        let mut out = Vec::with_capacity(rows.len());
        for r in rows {
            out.push(serde_json::json!({
                "target_id": r.try_get::<String, _>(0).map_err(map_row_err)?,
                "name": r.try_get::<String, _>(1).map_err(map_row_err)?,
                "host_hint": r.try_get::<String, _>(2).map_err(map_row_err)?,
                "broker_endpoint": r.try_get::<String, _>(3).map_err(map_row_err)?,
                "notes": r.try_get::<String, _>(4).map_err(map_row_err)?,
                "created_by": r.try_get::<String, _>(5).map_err(map_row_err)?,
                "created_at": r.try_get::<String, _>(6).map_err(map_row_err)?
            }));
        }
        Ok(out)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_org_remote_target(
        &self,
        user_id: &str,
        org_id: &str,
        id: &str,
        name: &str,
        host_hint: &str,
        broker_endpoint: &str,
        notes: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        self.ensure_org_admin(user_id, org_id).await?;
        sqlx::query(
            "INSERT INTO org_remote_targets
             (id, org_id, name, host_hint, broker_endpoint, notes, created_by, created_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8::timestamptz)",
        )
        .bind(id)
        .bind(org_id)
        .bind(name)
        .bind(host_hint)
        .bind(broker_endpoint)
        .bind(notes)
        .bind(user_id)
        .bind(now_str)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建组织 Staging 目标失败", e))?;
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn create_org_p2p_expose(
        &self,
        user_id: &str,
        org_id: &str,
        shared_project_id: &str,
        service_name: &str,
        id: &str,
        expires_at: &str,
        created_at: &str,
    ) -> Result<(), CloudError> {
        self.ensure_org_member(user_id, org_id).await?;
        let belongs: Option<String> = sqlx::query_scalar(
            "SELECT id FROM shared_projects WHERE id = $1 AND org_id = $2",
        )
        .bind(shared_project_id)
        .bind(org_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验共享项目归属失败", e))?;
        if belongs.is_none() {
            return Err(CloudError::BadRequest(
                "共享项目不属于该组织".to_string(),
            ));
        }
        let is_member: Option<i32> = sqlx::query_scalar(
            "SELECT 1 FROM shared_project_members WHERE shared_project_id = $1 AND user_id = $2",
        )
        .bind(shared_project_id)
        .bind(user_id)
        .fetch_optional(&self.pool)
        .await
        .map_err(|e| map_pg_err("校验共享项目成员失败", e))?;
        if is_member.is_none() {
            return Err(CloudError::ForbiddenQuota(
                "须为共享项目成员才能暴露服务".to_string(),
            ));
        }
        sqlx::query(
            "INSERT INTO org_p2p_expose_tickets
             (id, org_id, shared_project_id, service_name, created_by, expires_at, created_at)
             VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::timestamptz)",
        )
        .bind(id)
        .bind(org_id)
        .bind(shared_project_id)
        .bind(service_name)
        .bind(user_id)
        .bind(expires_at)
        .bind(created_at)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("创建 P2P 暴露票据失败", e))?;
        Ok(())
    }

    pub async fn revoke_org_p2p_expose(
        &self,
        user_id: &str,
        org_id: &str,
        ticket_id: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        self.ensure_org_admin(user_id, org_id).await?;
        let n = sqlx::query(
            "UPDATE org_p2p_expose_tickets SET revoked_at = $1::timestamptz
             WHERE id = $2 AND org_id = $3 AND revoked_at IS NULL",
        )
        .bind(now_str)
        .bind(ticket_id)
        .bind(org_id)
        .execute(&self.pool)
        .await
        .map_err(|e| map_pg_err("撤销 P2P 暴露票据失败", e))?;
        if n.rows_affected() == 0 {
            return Err(CloudError::NotFound("暴露票据不存在或已撤销".to_string()));
        }
        Ok(())
    }

    pub async fn create_shared_project_in_org(
        &self,
        user_id: &str,
        proj_id: &str,
        name: &str,
        org_id: &str,
        now_str: &str,
    ) -> Result<(), CloudError> {
        let mut tx = self.begin_tx().await?;
        if !Self::is_active_paid_member_tx(&mut tx, user_id).await? {
            return Err(CloudError::ForbiddenQuota(
                "共享项目协同为付费席位权益".to_string(),
            ));
        }
        let role: Option<String> = sqlx::query_scalar(
            "SELECT role FROM org_members WHERE org_id = $1 AND user_id = $2",
        )
        .bind(org_id)
        .bind(user_id)
        .fetch_optional(&mut *tx)
        .await
        .map_err(|e| map_pg_err("校验组织成员失败", e))?;
        if role.is_none() {
            return Err(CloudError::ForbiddenQuota(
                "您不是该组织成员".to_string(),
            ));
        }
        let count: i64 = sqlx::query_scalar(
            "SELECT COUNT(*)::BIGINT FROM shared_projects WHERE org_id = $1",
        )
        .bind(org_id)
        .fetch_one(&mut *tx)
        .await
        .map_err(|e| map_pg_err("统计组织共享项目失败", e))?;
        if count >= crate::db::MAX_SHARED_PROJECTS_PER_ORG {
            return Err(CloudError::ForbiddenQuota(format!(
                "组织共享项目已达上限 {}",
                crate::db::MAX_SHARED_PROJECTS_PER_ORG
            )));
        }
        sqlx::query(
            "INSERT INTO shared_projects (id, owner_user_id, name, org_id, created_at)
             VALUES ($1, $2, $3, $4, $5::timestamptz)",
        )
        .bind(proj_id)
        .bind(user_id)
        .bind(name)
        .bind(org_id)
        .bind(now_str)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("创建组织共享项目失败", e))?;
        sqlx::query(
            "INSERT INTO shared_project_members (shared_project_id, user_id, role, node_id, direct_addrs_json, last_seen_at)
             VALUES ($1, $2, 'owner', '', '[]', NULL)",
        )
        .bind(proj_id)
        .bind(user_id)
        .execute(&mut *tx)
        .await
        .map_err(|e| map_pg_err("写入共享项目所有者失败", e))?;
        tx.commit()
            .await
            .map_err(|e| map_pg_err("提交组织共享项目失败", e))?;
        Ok(())
    }
}

pub struct OrgInviteCreateResult {
    pub created: bool,
    pub message: String,
}

pub struct OrgAcceptResult {
    pub invitation_id: String,
    pub org_id: String,
    pub role: String,
}

fn map_pg_invitation_rows(
    rows: Vec<sqlx::postgres::PgRow>,
) -> Result<Vec<SharedProjectInvitationItem>, CloudError> {
    let mut out = Vec::with_capacity(rows.len());
    for r in rows {
        out.push(SharedProjectInvitationItem {
            invitation_id: r.try_get::<String, _>(0).map_err(map_row_err)?,
            shared_project_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
            project_name: r.try_get::<String, _>(2).map_err(map_row_err)?,
            inviter_user_id: r.try_get::<String, _>(3).map_err(map_row_err)?,
            inviter_email: r.try_get::<String, _>(4).map_err(map_row_err)?,
            invitee_user_id: r.try_get::<String, _>(5).map_err(map_row_err)?,
            invitee_email: r.try_get::<String, _>(6).map_err(map_row_err)?,
            status: r.try_get::<String, _>(7).map_err(map_row_err)?,
            expires_at: r.try_get::<String, _>(8).map_err(map_row_err)?,
            created_at: r.try_get::<String, _>(9).map_err(map_row_err)?,
            responded_at: r.try_get::<Option<String>, _>(10).map_err(map_row_err)?,
        });
    }
    Ok(out)
}

fn map_pg_admin_template_row(
    r: &sqlx::postgres::PgRow,
) -> Result<AdminTemplateItem, CloudError> {
    let tags_json = r.try_get::<String, _>(18).map_err(map_row_err)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let category = r.try_get::<String, _>(17).map_err(map_row_err)?;
    let raw_primary = r.try_get::<String, _>(16).map_err(map_row_err)?;
    let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
        wpmmcc_protocol::infer_primary_category(&category).to_string()
    } else {
        raw_primary
    };
    Ok(AdminTemplateItem {
        id: r.try_get::<String, _>(0).map_err(map_row_err)?,
        owner_user_id: r.try_get::<String, _>(1).map_err(map_row_err)?,
        owner_email: r.try_get::<String, _>(2).map_err(map_row_err)?,
        slug: r.try_get::<String, _>(3).map_err(map_row_err)?,
        name: r.try_get::<String, _>(4).map_err(map_row_err)?,
        profile: r.try_get::<String, _>(5).map_err(map_row_err)?,
        visibility: r.try_get::<String, _>(6).map_err(map_row_err)?,
        latest_version: r.try_get::<String, _>(7).map_err(map_row_err)?,
        status: r.try_get::<String, _>(8).map_err(map_row_err)?,
        review_status: r.try_get::<String, _>(9).map_err(map_row_err)?,
        security_scan_json: r.try_get::<String, _>(10).map_err(map_row_err)?,
        rejection_reason: r.try_get::<String, _>(11).map_err(map_row_err)?,
        package_sha256: r.try_get::<String, _>(12).map_err(map_row_err)?,
        description: r.try_get::<String, _>(13).map_err(map_row_err)?,
        created_at: r.try_get::<String, _>(14).map_err(map_row_err)?,
        is_official: r.try_get::<bool, _>(15).map_err(map_row_err)?,
        primary_category,
        category,
        tags,
    })
}

// Compare grant windows against the clock that timestamps PostgreSQL backfills.
async fn membership_now<'e>(
    executor: impl sqlx::Executor<'e, Database = Postgres>,
) -> Result<DateTime<Utc>, CloudError> {
    let micros: i64 =
        sqlx::query_scalar("SELECT (EXTRACT(EPOCH FROM statement_timestamp()) * 1000000)::BIGINT")
            .fetch_one(executor)
            .await
            .map_err(|e| map_pg_err("读取会员授权时钟失败", e))?;
    DateTime::from_timestamp_micros(micros)
        .ok_or_else(|| CloudError::Internal("会员授权时钟超出时间戳范围".to_string()))
}

fn map_pg_err(context: &str, err: sqlx::Error) -> CloudError {
    CloudError::Internal(format!("{context}: {err}"))
}

fn map_pg_unique_or_internal(context: &str, conflict_msg: &str, err: sqlx::Error) -> CloudError {
    if err
        .as_database_error()
        .and_then(|d| d.code())
        .as_deref()
        == Some("23505")
    {
        CloudError::Conflict(conflict_msg.to_string())
    } else {
        CloudError::Internal(format!("{context}: {err}"))
    }
}

fn map_row_err(err: sqlx::Error) -> CloudError {
    CloudError::Internal(format!("解析 PostgreSQL 行字段失败: {err}"))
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

/// Offline parity validation checking that the registered migrations
/// define all core tables/columns and avoid SQLite-only `PRAGMA` statements.
pub fn validate_pg_schema_parity() -> Result<Vec<String>, String> {
    let combined = MIGRATIONS.iter().map(|(_, sql)| *sql).collect::<Vec<_>>().join("\n");
    let upper = combined.to_ascii_uppercase();
    if upper.contains("PRAGMA ") {
        return Err("PostgreSQL 迁移文件不得包含 SQLite PRAGMA 语法".to_string());
    }
    let stmts = parse_pg_migration_statements(&combined);
    if stmts.is_empty() {
        return Err("PostgreSQL 迁移文件未包含任何可执行 DDL".to_string());
    }

    let mut found = Vec::new();
    for table in EXPECTED_TABLES {
        let needle = format!("CREATE TABLE IF NOT EXISTS {table}");
        if !combined.contains(&needle) {
            return Err(format!("PostgreSQL 迁移缺少核心表 `{table}`"));
        }
        found.push((*table).to_string());
    }

    for col in [
        "email_verified",
        "status",
        "role",
        "provider",
        "checkout_url",
        "qr_code_url",
        "paid_at",
        "refunded_at",
        "review_status",
        "security_scan_json",
        "rejection_reason",
    ] {
        if !PG_MIGRATION_0002.contains(col) {
            return Err(format!("0002 PostgreSQL 迁移缺少增量字段 `{col}`"));
        }
    }

    for item in [
        "is_official",
        "category",
        "tags_json",
        "license",
        "upstream_url",
        "usr_official_system",
        "idx_template_versions_tpl",
    ] {
        if !PG_MIGRATION_0003.contains(item) {
            return Err(format!("0003 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "provider_trade_no",
        "refund_request_id",
        "refund_channel_status",
        "refund_provider_id",
        "refund_pending",
        "membership_grants",
        "quota_topup_batches",
        "included_remaining_bytes",
        "public_key_b64",
    ] {
        if !PG_MIGRATION_0004.contains(item) {
            return Err(format!("0004 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "currency",
        "refunded_amount_cents",
        "billing_refund_events",
        "workspace_manifest_blake3",
        "key_epoch",
        "mgr_legacy_",
        "bat_legacy_",
    ] {
        if !PG_MIGRATION_0005.contains(item) {
            return Err(format!("0005 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in ["CNY", "mgr_legacy_%", "bat_legacy_%"] {
        if !PG_MIGRATION_0006.contains(item) {
            return Err(format!("0006 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "stripe_cum:",
        "stripe_evt:%",
        "stripe_ch:%",
        "mgr_legacy_%",
        "bat_legacy_%",
        "public_key_b64",
        "key_epoch",
    ] {
        if !PG_MIGRATION_0007.contains(item) {
            return Err(format!("0007 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "mgr_legacy_%",
        "bat_legacy_%",
        "membership_annual%",
        "relay_topup_1tb%",
        "included_remaining_bytes",
        "topup_remaining_bytes",
        "make_interval",
    ] {
        if !PG_MIGRATION_0008.contains(item) {
            return Err(format!("0008 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    if !PG_MIGRATION_0009.contains("refund_attempt_id") {
        return Err("0009 PostgreSQL 迁移缺少增量定义 `refund_attempt_id`".to_string());
    }

    for item in [
        "relay_quota_reservations",
        "reserved_bytes",
        "consumed_bytes",
        "reservation_id",
    ] {
        if !PG_MIGRATION_0010.contains(item) {
            return Err(format!("0010 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "shared_project_invitations",
        "token_hash",
        "admin_users",
        "admin_sessions",
        "rate_limit_buckets",
        "email_outbox",
        "idempotency_key",
        "attempt_count",
        "next_attempt_at",
    ] {
        if !PG_MIGRATION_0011.contains(item) {
            return Err(format!("0011 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in ["relay_quota_reservations", "claimed_instance_id", "claimed_at"] {
        if !PG_MIGRATION_0012.contains(item) {
            return Err(format!("0012 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
    }

    for item in [
        "grant_webhook_nonces",
        "auth_exchange_codes",
        "declined",
        "claimed_ledger_id",
        "claimed_fencing_epoch",
    ] {
        if !PG_MIGRATION_0013.contains(item) {
            return Err(format!("0013 PostgreSQL 迁移缺少增量定义 `{item}`"));
        }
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
        assert_eq!(MIGRATIONS.len(), 20);
        for (ver, sql) in MIGRATIONS {
            let stmts = parse_pg_migration_statements(sql);
            assert!(!stmts.is_empty(), "migration {ver} must contain statements");
            assert!(
                !stmts.iter().any(|s| s.starts_with("--")),
                "migration {ver} statements must not start with comments"
            );
        }
    }

    #[test]
    fn verifies_postgres_transactional_advisory_lock_queries_for_iss_17() {
        assert_eq!(
            PG_LOCK_USER_PROJECTS_SQL,
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1001))"
        );
        assert_eq!(
            PG_LOCK_PROJECT_MEMBERS_SQL,
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1002))"
        );
        assert_eq!(
            PG_LOCK_USER_TEMPLATES_SQL,
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1003))"
        );
        assert_eq!(
            PG_LOCK_USER_LEDGER_SQL,
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1004))"
        );
        assert_eq!(
            PG_LOCK_ORDER_REFUND_SQL,
            "SELECT pg_advisory_xact_lock(hashtextextended($1, 1005))"
        );
    }
}
