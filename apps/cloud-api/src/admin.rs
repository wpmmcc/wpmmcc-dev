//! Admin RBAC + TOTP MFA console API & immutable audit logs.

use std::collections::BTreeMap;

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use chrono::{Duration, Utc};
use ring::hmac;
use rusqlite::{OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState, auth, billing,
    billing::OrderRecord,
    payment_providers::{self, UpstreamRefundOutcome},
    storage::sha256_hex,
};

#[derive(Debug, Clone, Serialize)]
pub struct AdminOverview {
    pub users_total: i64,
    pub users_active: i64,
    pub users_banned: i64,
    pub active_paid_memberships: i64,
    pub templates_total: i64,
    pub templates_pending: i64,
    pub templates_active: i64,
    pub templates_suspended: i64,
    pub orders_total: i64,
    pub orders_paid: i64,
    pub orders_refunded: i64,
    pub total_revenue_cents: i64,
    pub total_revenue_usd_cents: i64,
    pub total_revenue_cny_fen: i64,
    pub revenue_by_currency: BTreeMap<String, i64>,
    pub total_relay_bytes_used: i64,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminTemplateItem {
    pub id: String,
    pub owner_user_id: String,
    pub owner_email: String,
    pub slug: String,
    pub name: String,
    pub profile: String,
    pub visibility: String,
    pub latest_version: String,
    pub status: String,
    pub review_status: String,
    pub security_scan_json: String,
    pub rejection_reason: String,
    pub package_sha256: String,
    pub description: String,
    pub is_official: bool,
    pub primary_category: String,
    pub category: String,
    pub tags: Vec<String>,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminTemplatesQuery {
    pub status: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ReviewTemplateReq {
    pub action: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminUserItem {
    pub id: String,
    pub email: String,
    pub email_verified: bool,
    pub status: String,
    pub role: String,
    pub created_at: String,
    pub membership_status: Option<String>,
    pub is_paid_member: bool,
    pub membership_expires_at: Option<String>,
    pub relay_included_bytes: i64,
    pub relay_topup_bytes: i64,
    pub relay_total_used_bytes: i64,
}

#[derive(Debug, Deserialize)]
pub struct UpdateUserStatusReq {
    pub status: String,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct GrantMembershipReq {
    pub days: i64,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Default, Deserialize)]
pub struct AdminRefundReq {
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminAuditLogItem {
    pub id: String,
    pub admin_actor: String,
    pub action: String,
    pub target_id: String,
    pub detail_json: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct AuditLogsQuery {
    pub limit: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AdminRole {
    SuperAdmin,
    BillingAdmin,
    TemplateReviewer,
}

impl AdminRole {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::SuperAdmin => "super_admin",
            Self::BillingAdmin => "billing_admin",
            Self::TemplateReviewer => "template_reviewer",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "super_admin" => Some(Self::SuperAdmin),
            "billing_admin" => Some(Self::BillingAdmin),
            "template_reviewer" => Some(Self::TemplateReviewer),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct AuthedAdmin {
    pub admin_id: String,
    pub actor: String,
    pub role: AdminRole,
    pub auth_method: &'static str,
}

#[derive(Debug, Clone, Serialize)]
pub struct AdminAccountItem {
    pub id: String,
    pub email: String,
    pub role: String,
    pub status: String,
    pub has_totp: bool,
    pub created_at: String,
    pub updated_at: String,
}

#[derive(Debug, Deserialize)]
pub struct AdminLoginReq {
    pub email: String,
    pub password: String,
    #[serde(default)]
    pub totp_code: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CreateAdminUserReq {
    pub email: String,
    pub password: String,
    pub role: String,
    #[serde(default)]
    pub totp_secret: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct UpdateAdminUserStatusReq {
    pub status: String,
}

/// Validate either a Bearer `adm_...` admin session (`admin_users` + `admin_sessions`) or the
/// single-admin bootstrap secret (`X-Admin-Secret` + optional `X-Admin-Totp`).
///
/// Security invariant: `admin_actor` is ALWAYS derived server-side (`admin_user.email` for session
/// tokens or `"bootstrap:root-admin"` for bootstrap secret auth); client-supplied `X-Admin-Actor`
/// headers are strictly ignored on all paths.
pub async fn verify_admin_role(
    state: &CloudState,
    headers: &HeaderMap,
    allowed_roles: &[AdminRole],
) -> Result<AuthedAdmin, CloudError> {
    if let Some(bearer) = auth::extract_bearer_token(headers)
        && bearer.starts_with("adm_")
    {
        let token_hash = sha256_hex(bearer.as_bytes());
        let found = if let Some(pg) = &state.pg_store {
            pg.authenticate_admin_session(&token_hash).await?
        } else {
            let now = Utc::now().to_rfc3339();
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT u.id, u.email, u.role, u.status
                 FROM admin_sessions s
                 JOIN admin_users u ON u.id = s.admin_user_id
                 WHERE s.token_hash = ?1 AND s.expires_at > ?2",
                params![token_hash, now],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, String>(3)?,
                    ))
                },
            )
            .optional()?
        };

        let Some((admin_id, email, role_raw, status)) = found else {
            return Err(CloudError::Unauthorized(
                "管理员会话无效或已过期".to_string(),
            ));
        };
        if status != "active" {
            return Err(CloudError::Unauthorized("管理员账号已被禁用".to_string()));
        }
        let role = AdminRole::parse(&role_raw).ok_or_else(|| {
            CloudError::Unauthorized("管理员角色配置无效".to_string())
        })?;
        if !allowed_roles.contains(&role) {
            return Err(CloudError::Forbidden(format!(
                "当前管理员角色 `{}` 无权执行此操作",
                role.as_str()
            )));
        }
        return Ok(AuthedAdmin {
            admin_id,
            actor: email,
            role,
            auth_method: "session",
        });
    }

    // Legacy / bootstrap single-admin path (`X-Admin-Secret` + optional `X-Admin-Totp`).
    // Grants SuperAdmin and derives `actor = "bootstrap:root-admin"` server-side (ignoring `X-Admin-Actor`).
    let secret = headers
        .get("X-Admin-Secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if state.admin_secret.trim().is_empty() || secret.trim().is_empty() {
        return Err(CloudError::Unauthorized(
            "服务端未配置有效的管理员密钥".to_string(),
        ));
    }
    if !constant_time_eq(secret.as_bytes(), state.admin_secret.as_bytes()) {
        return Err(CloudError::Unauthorized("管理员密钥无效".to_string()));
    }

    if let Some(ref totp_secret) = state.admin_totp_secret
        && !totp_secret.trim().is_empty()
    {
        let code = headers
            .get("X-Admin-Totp")
            .and_then(|v| v.to_str().ok())
            .map(str::trim)
            .unwrap_or("");
        let now_unix = Utc::now().timestamp().max(0) as u64;
        if !verify_totp_code(totp_secret, code, now_unix) {
            return Err(CloudError::Unauthorized(
                "管理员 TOTP 动态口令无效或已过期".to_string(),
            ));
        }
    }

    let role = AdminRole::SuperAdmin;
    if !allowed_roles.contains(&role) {
        return Err(CloudError::Forbidden(
            "当前管理员角色无权执行此操作".to_string(),
        ));
    }

    Ok(AuthedAdmin {
        admin_id: "bootstrap".to_string(),
        actor: "bootstrap:root-admin".to_string(),
        role,
        auth_method: "bootstrap_secret",
    })
}

pub fn seed_sqlite_bootstrap_admin_from_env(db: &crate::db::CloudDb) -> Result<(), CloudError> {
    let Ok(raw_email) = std::env::var("WPMMCC_BOOTSTRAP_ADMIN_EMAIL") else {
        return Ok(());
    };
    let Ok(raw_pw) = std::env::var("WPMMCC_BOOTSTRAP_ADMIN_PASSWORD") else {
        return Ok(());
    };
    if raw_email.trim().is_empty() || raw_pw.trim().is_empty() {
        return Ok(());
    }
    let email = auth::normalize_email(&raw_email)?;
    let pw_hash = auth::hash_password(&raw_pw)?;
    let admin_id = format!("adm_usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now_str = Utc::now().to_rfc3339();
    let conn = db.conn.lock().expect("db lock");
    conn.execute(
        "INSERT INTO admin_users (id, email, password_hash, role, totp_secret, status, created_at, updated_at)
         VALUES (?1, ?2, ?3, 'super_admin', NULL, 'active', ?4, ?4)
         ON CONFLICT (email) DO NOTHING",
        params![admin_id, email, pw_hash, now_str],
    )?;
    Ok(())
}

pub async fn seed_bootstrap_admin_from_env(state: &CloudState) -> Result<(), CloudError> {
    seed_sqlite_bootstrap_admin_from_env(&state.db)?;
    let Some(ref pg) = state.pg_store else {
        return Ok(());
    };
    let Ok(raw_email) = std::env::var("WPMMCC_BOOTSTRAP_ADMIN_EMAIL") else {
        return Ok(());
    };
    let Ok(raw_pw) = std::env::var("WPMMCC_BOOTSTRAP_ADMIN_PASSWORD") else {
        return Ok(());
    };
    if raw_email.trim().is_empty() || raw_pw.trim().is_empty() {
        return Ok(());
    }
    let email = auth::normalize_email(&raw_email)?;
    let pw_hash = auth::hash_password(&raw_pw)?;
    let admin_id = format!("adm_usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now_str = Utc::now().to_rfc3339();
    pg.seed_bootstrap_admin(&admin_id, &email, &pw_hash, &now_str)
        .await?;
    Ok(())
}

pub async fn admin_login(
    State(state): State<CloudState>,
    Json(req): Json<AdminLoginReq>,
) -> Result<impl IntoResponse, CloudError> {
    let email = auth::normalize_email(&req.email)?;
    let raw_token = format!("adm_{}", Uuid::new_v4().simple());
    let token_hash = sha256_hex(raw_token.as_bytes());
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::hours(12)).to_rfc3339();

    let (admin_id, role, stored_hash, totp_secret, status) = if let Some(pg) = &state.pg_store {
        let Some(row) = pg.get_admin_user_for_login(&email).await? else {
            return Err(CloudError::Unauthorized("管理员邮箱或密码错误".to_string()));
        };
        row
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, role, password_hash, totp_secret, status
             FROM admin_users WHERE email = ?1",
            params![email],
            |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                    r.get::<_, Option<String>>(3)?,
                    r.get::<_, String>(4)?,
                ))
            },
        )
        .optional()?
        .ok_or_else(|| CloudError::Unauthorized("管理员邮箱或密码错误".to_string()))?
    };

    if status != "active" {
        return Err(CloudError::Unauthorized("管理员账号已被禁用".to_string()));
    }
    if !auth::verify_password(&req.password, &stored_hash) {
        return Err(CloudError::Unauthorized("管理员邮箱或密码错误".to_string()));
    }
    if let Some(ref ts) = totp_secret
        && !ts.trim().is_empty()
    {
        let code = req.totp_code.as_deref().map(str::trim).unwrap_or("");
        let now_unix = now.timestamp().max(0) as u64;
        if !verify_totp_code(ts, code, now_unix) {
            return Err(CloudError::Unauthorized(
                "管理员 TOTP 动态口令无效或已过期".to_string(),
            ));
        }
    }

    if let Some(pg) = &state.pg_store {
        pg.create_admin_session(&token_hash, &admin_id, &email, &role, &now_str, &exp_str)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM admin_sessions WHERE expires_at <= ?1",
            params![now_str],
        )?;
        tx.execute(
            "INSERT INTO admin_sessions (token_hash, admin_user_id, created_at, expires_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![token_hash, admin_id, now_str, exp_str],
        )?;
        insert_sqlite_audit_log(
            &tx,
            &email,
            "admin.auth.login",
            &admin_id,
            &serde_json::json!({ "role": role }),
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "admin_id": admin_id,
        "email": email,
        "role": role,
        "access_token": raw_token,
        "expires_at": exp_str
    })))
}

pub async fn admin_me(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_admin_role(
        &state,
        &headers,
        &[
            AdminRole::SuperAdmin,
            AdminRole::BillingAdmin,
            AdminRole::TemplateReviewer,
        ],
    )
    .await?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "admin_id": authed.admin_id,
        "email": authed.actor,
        "role": authed.role.as_str(),
        "auth_method": authed.auth_method
    })))
}

pub async fn admin_logout(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_admin_role(
        &state,
        &headers,
        &[
            AdminRole::SuperAdmin,
            AdminRole::BillingAdmin,
            AdminRole::TemplateReviewer,
        ],
    )
    .await?;
    let Some(bearer) = auth::extract_bearer_token(&headers) else {
        return Err(CloudError::Unauthorized(
            "注销管理员会话需要 Bearer Token".to_string(),
        ));
    };
    if !bearer.starts_with("adm_") {
        return Err(CloudError::Unauthorized(
            "注销管理员会话需要 adm_ Bearer Token".to_string(),
        ));
    }
    let token_hash = sha256_hex(bearer.as_bytes());
    if let Some(pg) = &state.pg_store {
        pg.revoke_admin_session(&token_hash, &authed.actor, &authed.admin_id)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM admin_sessions WHERE token_hash = ?1",
            params![token_hash],
        )?;
        insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "admin.auth.logout",
            &authed.admin_id,
            &serde_json::json!({}),
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "logged_out": true
    })))
}

pub async fn list_admin_users(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    let admin_users = if let Some(pg) = &state.pg_store {
        pg.list_admin_users().await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, email, role, status, totp_secret, created_at, updated_at
             FROM admin_users
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let totp: Option<String> = r.get(4)?;
            Ok(AdminAccountItem {
                id: r.get(0)?,
                email: r.get(1)?,
                role: r.get(2)?,
                status: r.get(3)?,
                has_totp: totp.as_deref().is_some_and(|s| !s.trim().is_empty()),
                created_at: r.get(5)?,
                updated_at: r.get(6)?,
            })
        })?;
        rows.collect::<Result<Vec<_>, _>>()?
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "admin_users": admin_users
    })))
}

pub async fn create_admin_user(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<CreateAdminUserReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    let email = auth::normalize_email(&req.email)?;
    if req.password.len() < 6 {
        return Err(CloudError::BadRequest(
            "管理员密码长度至少需要 6 个字符".to_string(),
        ));
    }
    let role = AdminRole::parse(&req.role).ok_or_else(|| {
        CloudError::BadRequest(
            "管理员角色仅支持 super_admin / billing_admin / template_reviewer".to_string(),
        )
    })?;
    let pw_hash = auth::hash_password(&req.password)?;
    let totp = req
        .totp_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let admin_id = format!("adm_usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now_str = Utc::now().to_rfc3339();

    let item = if let Some(pg) = &state.pg_store {
        pg.create_admin_user(
            &admin_id,
            &email,
            &pw_hash,
            role.as_str(),
            totp.as_deref(),
            &now_str,
            &authed.actor,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let exists: bool = tx
            .query_row(
                "SELECT 1 FROM admin_users WHERE email = ?1",
                params![email],
                |_| Ok(true),
            )
            .optional()?
            .unwrap_or(false);
        if exists {
            return Err(CloudError::Conflict("该管理员邮箱已存在".to_string()));
        }
        tx.execute(
            "INSERT INTO admin_users (id, email, password_hash, role, totp_secret, status, created_at, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, 'active', ?6, ?6)",
            params![admin_id, email, pw_hash, role.as_str(), totp, now_str],
        )?;
        insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            "admin_user.create",
            &admin_id,
            &serde_json::json!({ "email": email, "role": role.as_str() }),
        )?;
        tx.commit()?;
        AdminAccountItem {
            id: admin_id,
            email,
            role: role.as_str().to_string(),
            status: "active".to_string(),
            has_totp: totp.is_some(),
            created_at: now_str.clone(),
            updated_at: now_str,
        }
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "admin_user": item
    })))
}

pub async fn update_admin_user_status(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(target_id): AxumPath<String>,
    Json(req): Json<UpdateAdminUserStatusReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    let target_id = target_id.trim();
    let new_status = req.status.trim().to_ascii_lowercase();
    if !matches!(new_status.as_str(), "active" | "disabled") {
        return Err(CloudError::BadRequest(
            "管理员状态仅支持 active 或 disabled".to_string(),
        ));
    }
    if target_id == authed.admin_id && new_status == "disabled" {
        return Err(CloudError::BadRequest(
            "不能禁用当前登录的管理员账号".to_string(),
        ));
    }
    let now_str = Utc::now().to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.update_admin_user_status(target_id, &new_status, &now_str, &authed.actor)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        let changed = tx.execute(
            "UPDATE admin_users SET status = ?2, updated_at = ?3 WHERE id = ?1",
            params![target_id, new_status, now_str],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("管理员账号不存在".to_string()));
        }
        if new_status == "disabled" {
            tx.execute(
                "DELETE FROM admin_sessions WHERE admin_user_id = ?1",
                params![target_id],
            )?;
        }
        insert_sqlite_audit_log(
            &tx,
            &authed.actor,
            &format!("admin_user.status.{new_status}"),
            target_id,
            &serde_json::json!({ "status": new_status }),
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "admin_id": target_id,
        "status": new_status
    })))
}

/// Compute 6-digit RFC 6238 TOTP (`HMAC-SHA1`, 30-second step).
pub fn compute_totp_code(secret: &str, unix_secs: u64) -> String {
    let key_bytes = decode_totp_secret(secret);
    let step = unix_secs / 30;
    compute_hotp(&key_bytes, step)
}

fn verify_totp_code(secret: &str, candidate: &str, unix_secs: u64) -> bool {
    if candidate.len() != 6 || !candidate.bytes().all(|b| b.is_ascii_digit()) {
        return false;
    }
    let key_bytes = decode_totp_secret(secret);
    let current_step = (unix_secs / 30) as i64;
    for delta in [-1_i64, 0, 1] {
        let step = current_step + delta;
        if step < 0 {
            continue;
        }
        let expected = compute_hotp(&key_bytes, step as u64);
        if constant_time_eq(candidate.as_bytes(), expected.as_bytes()) {
            return true;
        }
    }
    false
}

fn compute_hotp(key_bytes: &[u8], counter: u64) -> String {
    let msg = counter.to_be_bytes();
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, key_bytes);
    let tag = hmac::sign(&key, &msg);
    let digest = tag.as_ref();
    let offset = (digest[digest.len() - 1] & 0x0f) as usize;
    let bin_code = ((digest[offset] as u32 & 0x7f) << 24)
        | ((digest[offset + 1] as u32) << 16)
        | ((digest[offset + 2] as u32) << 8)
        | (digest[offset + 3] as u32);
    let otp = bin_code % 1_000_000;
    format!("{otp:06}")
}

fn decode_totp_secret(raw: &str) -> Vec<u8> {
    let clean: String = raw
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '=')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !clean.is_empty()
        && clean
            .bytes()
            .all(|b| matches!(b, b'A'..=b'Z' | b'2'..=b'7'))
    {
        let mut out = Vec::with_capacity(clean.len() * 5 / 8);
        let mut buffer: u32 = 0;
        let mut bits: u8 = 0;
        for b in clean.bytes() {
            let val = match b {
                b'A'..=b'Z' => (b - b'A') as u32,
                b'2'..=b'7' => (b - b'2' + 26) as u32,
                _ => unreachable!(),
            };
            buffer = (buffer << 5) | val;
            bits += 5;
            if bits >= 8 {
                bits -= 8;
                out.push(((buffer >> bits) & 0xff) as u8);
            }
        }
        if !out.is_empty() {
            return out;
        }
    }
    raw.trim().as_bytes().to_vec()
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub(crate) fn insert_sqlite_audit_log(
    conn: &rusqlite::Connection,
    actor: &str,
    action: &str,
    target_id: &str,
    detail: &serde_json::Value,
) -> Result<(), CloudError> {
    let id = format!("aud_{}", Uuid::new_v4().simple());
    let detail_json = serde_json::to_string(detail)?;
    let now = Utc::now().to_rfc3339();
    conn.execute(
        "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
        params![id, actor, action, target_id, detail_json, now],
    )?;
    Ok(())
}

pub async fn compute_overview_data(state: &CloudState) -> Result<AdminOverview, CloudError> {
    if let Some(pg) = &state.pg_store {
        return pg.admin_overview().await;
    }

    let now = Utc::now().to_rfc3339();
    let conn = state.db.conn.lock().expect("db lock");

    let users_total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE status != 'system'",
        [],
        |r| r.get(0),
    )?;
    let users_active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE status = 'active'",
        [],
        |r| r.get(0),
    )?;
    let users_banned: i64 = conn.query_row(
        "SELECT COUNT(*) FROM users WHERE status = 'banned'",
        [],
        |r| r.get(0),
    )?;
    let active_paid_memberships: i64 = conn.query_row(
        "SELECT COUNT(*) FROM memberships WHERE status = 'active' AND expires_at > ?1",
        params![now],
        |r| r.get(0),
    )?;
    let templates_total: i64 = conn.query_row(
        "SELECT COUNT(*) FROM templates WHERE status != 'deleted'",
        [],
        |r| r.get(0),
    )?;
    let templates_pending: i64 = conn.query_row(
        "SELECT COUNT(*) FROM templates WHERE status = 'pending_review' OR (status != 'deleted' AND review_status = 'pending_review')",
        [],
        |r| r.get(0),
    )?;
    let templates_active: i64 = conn.query_row(
        "SELECT COUNT(*) FROM templates WHERE status = 'active'",
        [],
        |r| r.get(0),
    )?;
    let templates_suspended: i64 = conn.query_row(
        "SELECT COUNT(*) FROM templates WHERE status = 'suspended'",
        [],
        |r| r.get(0),
    )?;
    let orders_total: i64 =
        conn.query_row("SELECT COUNT(*) FROM billing_orders", [], |r| r.get(0))?;
    let orders_paid: i64 = conn.query_row(
        "SELECT COUNT(*) FROM billing_orders WHERE status = 'paid'",
        [],
        |r| r.get(0),
    )?;
    let orders_refunded: i64 = conn.query_row(
        "SELECT COUNT(*) FROM billing_orders WHERE status = 'refunded'",
        [],
        |r| r.get(0),
    )?;
    let mut revenue_by_currency: BTreeMap<String, i64> = BTreeMap::new();
    revenue_by_currency.insert("USD".to_string(), 0);
    revenue_by_currency.insert("CNY".to_string(), 0);
    {
        let mut stmt = conn.prepare(
            "SELECT UPPER(currency), COALESCE(SUM(amount_cents), 0)
             FROM billing_orders
             WHERE status = 'paid'
             GROUP BY UPPER(currency)",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok((r.get::<_, String>(0)?, r.get::<_, i64>(1)?))
        })?;
        for row in rows {
            let (cur, sum) = row?;
            revenue_by_currency.insert(cur, sum);
        }
    }
    let total_revenue_usd_cents = *revenue_by_currency.get("USD").unwrap_or(&0);
    let total_revenue_cny_fen = *revenue_by_currency.get("CNY").unwrap_or(&0);
    let total_revenue_cents = total_revenue_usd_cents;
    let total_relay_bytes_used: i64 = conn.query_row(
        "SELECT COALESCE(SUM(total_used_bytes), 0) FROM relay_quotas",
        [],
        |r| r.get(0),
    )?;

    Ok(AdminOverview {
        users_total,
        users_active,
        users_banned,
        active_paid_memberships,
        templates_total,
        templates_pending,
        templates_active,
        templates_suspended,
        orders_total,
        orders_paid,
        orders_refunded,
        total_revenue_cents,
        total_revenue_usd_cents,
        total_revenue_cny_fen,
        revenue_by_currency,
        total_relay_bytes_used,
    })
}

pub async fn overview(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(
        &state,
        &headers,
        &[
            AdminRole::SuperAdmin,
            AdminRole::BillingAdmin,
            AdminRole::TemplateReviewer,
        ],
    )
    .await?;
    let ov = compute_overview_data(&state).await?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "users_total": ov.users_total,
        "users_active": ov.users_active,
        "users_banned": ov.users_banned,
        "active_paid_memberships": ov.active_paid_memberships,
        "templates_total": ov.templates_total,
        "templates_pending": ov.templates_pending,
        "templates_active": ov.templates_active,
        "templates_suspended": ov.templates_suspended,
        "orders_total": ov.orders_total,
        "orders_paid": ov.orders_paid,
        "orders_refunded": ov.orders_refunded,
        "total_revenue_cents": ov.total_revenue_cents,
        "total_revenue_usd_cents": ov.total_revenue_usd_cents,
        "total_revenue_cny_fen": ov.total_revenue_cny_fen,
        "revenue_by_currency": ov.revenue_by_currency,
        "total_relay_bytes_used": ov.total_relay_bytes_used,
        "overview": ov
    })))
}

pub async fn list_templates(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(q): Query<AdminTemplatesQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    let filter = q
        .status
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let templates = if let Some(pg) = &state.pg_store {
        pg.admin_list_templates(filter).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut out = Vec::new();
        if let Some(st) = filter {
            let mut stmt = conn.prepare(
                "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                        t.latest_version, t.status, t.review_status, t.security_scan_json,
                        t.rejection_reason, t.package_sha256, t.description, t.created_at,
                        t.is_official, t.primary_category, t.category, t.tags_json
                 FROM templates t
                 JOIN users u ON u.id = t.owner_user_id
                 WHERE t.status = ?1 OR t.review_status = ?1
                 ORDER BY t.created_at DESC",
            )?;
            let rows = stmt.query_map(params![st], map_admin_template_row)?;
            for r in rows {
                out.push(r?);
            }
        } else {
            let mut stmt = conn.prepare(
                "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                        t.latest_version, t.status, t.review_status, t.security_scan_json,
                        t.rejection_reason, t.package_sha256, t.description, t.created_at,
                        t.is_official, t.primary_category, t.category, t.tags_json
                 FROM templates t
                 JOIN users u ON u.id = t.owner_user_id
                 ORDER BY t.created_at DESC",
            )?;
            let rows = stmt.query_map([], map_admin_template_row)?;
            for r in rows {
                out.push(r?);
            }
        }
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "templates": templates
    })))
}

fn map_admin_template_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<AdminTemplateItem> {
    let tags_json: String = row.get(18)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let category: String = row.get(17)?;
    let raw_primary: String = row.get(16)?;
    let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
        wpmmcc_protocol::infer_primary_category(&category).to_string()
    } else {
        raw_primary
    };
    Ok(AdminTemplateItem {
        id: row.get(0)?,
        owner_user_id: row.get(1)?,
        owner_email: row.get(2)?,
        slug: row.get(3)?,
        name: row.get(4)?,
        profile: row.get(5)?,
        visibility: row.get(6)?,
        latest_version: row.get(7)?,
        status: row.get(8)?,
        review_status: row.get(9)?,
        security_scan_json: row.get(10)?,
        rejection_reason: row.get(11)?,
        package_sha256: row.get(12)?,
        description: row.get(13)?,
        created_at: row.get(14)?,
        is_official: row.get::<_, i64>(15)? != 0,
        primary_category,
        category,
        tags,
    })
}

pub async fn review_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<ReviewTemplateReq>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;
    let action = req.action.trim().to_ascii_lowercase();
    let reason = req.reason.unwrap_or_default().trim().to_string();

    let (new_status, new_review_status, effective_reason) = match action.as_str() {
        "approve" => ("active", "approved", String::new()),
        "reject" => (
            "suspended",
            "rejected",
            if reason.is_empty() {
                "未通过平台安全与合规审核".to_string()
            } else {
                reason
            },
        ),
        "suspend" => ("suspended", "suspended", reason),
        other => {
            return Err(CloudError::BadRequest(format!(
                "不支持的模板审核动作: {other}（仅支持 approve / reject / suspend）"
            )));
        }
    };

    let item = if let Some(pg) = &state.pg_store {
        pg.admin_review_template(
            &tpl_id,
            &action,
            new_status,
            new_review_status,
            &effective_reason,
            &actor,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE templates
             SET status = ?2, review_status = ?3, rejection_reason = ?4
             WHERE id = ?1",
            params![tpl_id, new_status, new_review_status, effective_reason],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }
        insert_sqlite_audit_log(
            &tx,
            &actor,
            &format!("template.review.{action}"),
            &tpl_id,
            &serde_json::json!({
                "status": new_status,
                "review_status": new_review_status,
                "reason": effective_reason
            }),
        )?;
        let item = tx.query_row(
            "SELECT t.id, t.owner_user_id, u.email, t.slug, t.name, t.profile, t.visibility,
                    t.latest_version, t.status, t.review_status, t.security_scan_json,
                    t.rejection_reason, t.package_sha256, t.description, t.created_at,
                    t.is_official, t.primary_category, t.category, t.tags_json
             FROM templates t
             JOIN users u ON u.id = t.owner_user_id
             WHERE t.id = ?1",
            params![tpl_id],
            map_admin_template_row,
        )?;
        tx.commit()?;
        item
    };

    tracing::info!(
        actor = %actor,
        template_id = %item.id,
        action = %action,
        status = %item.status,
        review_status = %item.review_status,
        "admin.template.reviewed"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": item.id,
        "status": item.status,
        "review_status": item.review_status,
        "rejection_reason": item.rejection_reason,
        "template": item
    })))
}

#[derive(Debug, Default, Deserialize)]
pub struct UnsuspendTemplateReq {
    #[serde(default)]
    pub reason: Option<String>,
}

/// Admin-only route `POST /v1/admin/templates/{id}/unsuspend` restoring a suspended template to `active`.
pub async fn unsuspend_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;
    let req: UnsuspendTemplateReq = if body.is_empty() {
        UnsuspendTemplateReq::default()
    } else {
        serde_json::from_slice(&body)?
    };
    let reason = req.reason.unwrap_or_default().trim().to_string();

    if let Some(pg) = &state.pg_store {
        pg.admin_unsuspend_template(&tpl_id, &reason, &actor)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE templates
             SET status = 'active', review_status = 'approved', rejection_reason = ''
             WHERE id = ?1 AND status != 'deleted'",
            params![tpl_id],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }
        insert_sqlite_audit_log(
            &tx,
            &actor,
            "admin.template.unsuspend",
            &tpl_id,
            &serde_json::json!({
                "status": "active",
                "review_status": "approved",
                "reason": reason
            }),
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "status": "active",
        "review_status": "approved"
    })))
}

pub async fn list_users(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?;
    let users = if let Some(pg) = &state.pg_store {
        pg.admin_list_users().await?
    } else {
        let now = Utc::now().to_rfc3339();
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT u.id, u.email, u.email_verified, u.status, u.role, u.created_at,
                    m.status, m.expires_at,
                    COALESCE(q.included_remaining_bytes, 0),
                    COALESCE(q.topup_remaining_bytes, 0),
                    COALESCE(q.total_used_bytes, 0)
             FROM users u
             LEFT JOIN memberships m ON m.user_id = u.id
             LEFT JOIN relay_quotas q ON q.user_id = u.id
             WHERE u.status != 'system'
             ORDER BY u.created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            let m_status: Option<String> = r.get(6)?;
            let m_exp: Option<String> = r.get(7)?;
            let is_paid = m_status.as_deref() == Some("active")
                && m_exp.as_deref().is_some_and(|ts| ts > now.as_str());
            Ok(AdminUserItem {
                id: r.get(0)?,
                email: r.get(1)?,
                email_verified: r.get(2)?,
                status: r.get(3)?,
                role: r.get(4)?,
                created_at: r.get(5)?,
                membership_status: m_status,
                is_paid_member: is_paid,
                membership_expires_at: m_exp,
                relay_included_bytes: r.get(8)?,
                relay_topup_bytes: r.get(9)?,
                relay_total_used_bytes: r.get(10)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "users": users
    })))
}

pub async fn update_user_status(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(req): Json<UpdateUserStatusReq>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin])
        .await?
        .actor;
    let new_status = req.status.trim().to_ascii_lowercase();
    if !matches!(new_status.as_str(), "active" | "banned") {
        return Err(CloudError::BadRequest(
            "用户状态仅支持 active 或 banned".to_string(),
        ));
    }
    let reason = req.reason.unwrap_or_default().trim().to_string();

    if let Some(pg) = &state.pg_store {
        pg.admin_update_user_status(&user_id, &new_status, &reason, &actor)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE users SET status = ?2 WHERE id = ?1",
            params![user_id, new_status],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("用户不存在".to_string()));
        }
        insert_sqlite_audit_log(
            &tx,
            &actor,
            &format!("user.status.{new_status}"),
            &user_id,
            &serde_json::json!({ "status": new_status, "reason": reason }),
        )?;
        tx.commit()?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": user_id,
        "status": new_status
    })))
}

pub async fn grant_membership(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(user_id): AxumPath<String>,
    Json(req): Json<GrantMembershipReq>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?
    .actor;
    if req.days < 1 || req.days > 3650 {
        return Err(CloudError::BadRequest(
            "赠送会员天数须在 1 ~ 3650 天之间".to_string(),
        ));
    }
    let reason = req.reason.unwrap_or_default().trim().to_string();

    let new_exp = if let Some(pg) = &state.pg_store {
        pg.admin_grant_membership(&user_id, req.days, &reason, &actor)
            .await?
    } else {
        let now = Utc::now();
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let exists: Option<String> = tx
            .query_row(
                "SELECT id FROM users WHERE id = ?1",
                params![user_id],
                |r| r.get(0),
            )
            .optional()?;
        if exists.is_none() {
            return Err(CloudError::NotFound("用户不存在".to_string()));
        }

        let new_exp = billing::grant_sqlite_comp_membership(&tx, &user_id, req.days, now)?;
        insert_sqlite_audit_log(
            &tx,
            &actor,
            "user.membership_grant",
            &user_id,
            &serde_json::json!({ "days": req.days, "expires_at": new_exp, "reason": reason }),
        )?;
        tx.commit()?;
        new_exp
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": user_id,
        "days": req.days,
        "membership_expires_at": new_exp
    })))
}

pub async fn list_orders(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?;
    let orders = if let Some(pg) = &state.pg_store {
        pg.admin_list_orders().await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT o.order_id, o.user_id, u.email, o.sku, o.amount_cents, o.currency, o.refunded_amount_cents,
                    o.status, o.provider, o.checkout_url, o.qr_code_url, o.created_at, o.paid_at, o.refunded_at,
                    o.provider_trade_no, o.refund_request_id, o.refund_channel_status, o.refund_provider_id
             FROM billing_orders o
             JOIN users u ON u.id = o.user_id
             ORDER BY o.created_at DESC",
        )?;
        let rows = stmt.query_map([], |r| {
            Ok(OrderRecord {
                order_id: r.get(0)?,
                user_id: r.get(1)?,
                user_email: Some(r.get(2)?),
                sku: r.get(3)?,
                amount_cents: r.get(4)?,
                currency: r.get(5)?,
                refunded_amount_cents: r.get(6)?,
                status: r.get(7)?,
                provider: r.get(8)?,
                checkout_url: r.get(9)?,
                qr_code_url: r.get(10)?,
                created_at: r.get(11)?,
                paid_at: r.get(12)?,
                refunded_at: r.get(13)?,
                provider_trade_no: r.get(14)?,
                refund_request_id: r.get(15)?,
                refund_channel_status: r.get(16)?,
                refund_provider_id: r.get(17)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "orders": orders
    })))
}

async fn load_order_state(
    state: &CloudState,
    order_id: &str,
) -> Result<Option<OrderRecord>, CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.get_order_by_id(order_id).await
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        billing::load_sqlite_order_by_id(&conn, order_id)
    }
}

fn refunded_terminal_response(order: &OrderRecord) -> Response {
    let channel_status = order
        .refund_channel_status
        .as_deref()
        .unwrap_or("succeeded");
    (
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "order_id": order.order_id,
            "refunded": false,
            "status": "refunded",
            "order_status": "refunded",
            "refund_request_id": order.refund_request_id,
            "refund_channel_status": channel_status,
            "refund_provider_id": order.refund_provider_id
        })),
    )
        .into_response()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BeginRefundAttemptOutcome {
    Proceed {
        refund_request_id: String,
        refund_attempt_id: String,
    },
    AlreadyRefunded,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MarkRefundPendingOutcome {
    Pending,
    EarlyFailedTombstone,
    AlreadyTerminal,
}

/// N-42 + ISS-13: Resolve attempt-scoped refund idempotency key (`refund_request_id`).
/// - In-flight `refund_pending` (`refund_channel_status = 'pending'`) reuses its existing key.
/// - On a `paid` order:
///   * If a prior refund attempt created/cached an upstream refund outcome (`existing_provider_id`
///     is present, or channel status is terminal `'canceled'`/`'abnormal'`/`'closed'`), rotate
///     to a fresh `ref_{order_id}_{rand8}` key so Stripe/Alipay/WeChat creates a new refund
///     instead of replaying the dead cached response (`N-42`).
///   * Otherwise (first attempt, OR retry after transient 5xx/network failure where no upstream
///     refund object was created -> `existing_provider_id` is `None`), reuse the deterministic
///     key (`clean_req.unwrap_or("ref_{order_id}")`) so retrying an uncertain HTTP failure never
///     causes a duplicate refund (`ISS-13`).
pub(crate) fn resolve_admin_refund_request_id_from_fields(
    order_id: &str,
    status: &str,
    existing_req_id: Option<&str>,
    channel_status: Option<&str>,
    existing_provider_id: Option<&str>,
) -> String {
    let clean_req = existing_req_id.map(str::trim).filter(|s| !s.is_empty());
    let clean_chan = channel_status.map(str::trim).filter(|s| !s.is_empty());
    let clean_prov = existing_provider_id
        .map(str::trim)
        .filter(|s| !s.is_empty());

    if status == "refund_pending" && clean_chan == Some("pending") {
        return clean_req
            .map(str::to_string)
            .unwrap_or_else(|| format!("ref_{order_id}"));
    }

    if status == "paid" {
        let should_rotate = clean_prov.is_some()
            || matches!(clean_chan, Some("canceled" | "abnormal" | "closed"));
        if should_rotate {
            return format!(
                "ref_{order_id}_{}",
                &Uuid::new_v4().simple().to_string()[..8]
            );
        }
        return clean_req
            .map(str::to_string)
            .unwrap_or_else(|| format!("ref_{order_id}"));
    }

    clean_req
        .map(str::to_string)
        .unwrap_or_else(|| format!("ref_{order_id}"))
}

/// N-41 / R4-15: Atomically enter `refund_pending` BEFORE calling upstream refund APIs,
/// generating & persisting a per-attempt `refund_attempt_id = ratt_<uuid>` and clearing stale
/// `refund_provider_id = NULL` on fresh `'paid' -> 'refund_pending'` transitions.
async fn begin_admin_refund_attempt(
    state: &CloudState,
    order_id: &str,
    candidate_refund_request_id: &str,
    reason: &str,
    actor: &str,
) -> Result<BeginRefundAttemptOutcome, CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.admin_begin_refund_attempt(order_id, candidate_refund_request_id, reason, actor)
            .await
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let row = tx
            .query_row(
                "SELECT status, refund_request_id, refund_channel_status, refund_provider_id, refund_attempt_id
                 FROM billing_orders
                 WHERE order_id = ?1",
                params![order_id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, Option<String>>(1)?,
                        r.get::<_, Option<String>>(2)?,
                        r.get::<_, Option<String>>(3)?,
                        r.get::<_, Option<String>>(4)?,
                    ))
                },
            )
            .optional()?;
        let Some((cur_status, cur_req_id, cur_chan_status, cur_prov_id, cur_attempt_id)) = row else {
            return Err(CloudError::NotFound("订单不存在".to_string()));
        };

        if cur_status == "refunded" {
            tx.commit()?;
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
            tx.execute(
                "UPDATE billing_orders
                 SET status = 'refund_pending',
                     refund_request_id = ?2,
                     refund_channel_status = 'pending',
                     refund_provider_id = NULL,
                     refund_attempt_id = ?3
                 WHERE order_id = ?1 AND status = 'paid'",
                params![order_id, req_id, attempt_id],
            )?;
            (req_id, attempt_id)
        } else if cur_status == "refund_pending" {
            if clean_cur_chan == Some("pending") {
                let req_id = clean_cur_req
                    .map(str::to_string)
                    .unwrap_or_else(|| candidate_refund_request_id.to_string());
                let attempt_id = clean_cur_attempt
                    .map(str::to_string)
                    .unwrap_or_else(|| format!("ratt_{}", Uuid::new_v4().simple()));
                tx.execute(
                    "UPDATE billing_orders
                     SET refund_request_id = ?2,
                         refund_channel_status = 'pending',
                         refund_attempt_id = ?3
                     WHERE order_id = ?1 AND status = 'refund_pending'",
                    params![order_id, req_id, attempt_id],
                )?;
                (req_id, attempt_id)
            } else {
                let req_id = candidate_refund_request_id.to_string();
                let attempt_id = format!("ratt_{}", Uuid::new_v4().simple());
                tx.execute(
                    "UPDATE billing_orders
                     SET refund_request_id = ?2,
                         refund_channel_status = 'pending',
                         refund_provider_id = NULL,
                         refund_attempt_id = ?3
                     WHERE order_id = ?1 AND status = 'refund_pending'",
                    params![order_id, req_id, attempt_id],
                )?;
                (req_id, attempt_id)
            }
        } else {
            return Err(CloudError::BadRequest(
                "仅已支付或退款中的订单可发起上游渠道退款".to_string(),
            ));
        };

        insert_sqlite_audit_log(
            &tx,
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
        )?;
        tx.commit()?;
        Ok(BeginRefundAttemptOutcome::Proceed {
            refund_request_id: effective_req_id,
            refund_attempt_id: effective_attempt_id,
        })
    }
}

/// S-03 + N-41 + R4-15: Guarded failure recorder that reverts `refund_pending` -> `paid` (and keeps `paid`
/// as `paid`) with `refund_channel_status = 'failed'`, tombstones any failed `provider_refund_id`
/// immediately via `failed_re:{re_id}`, and NEVER overwrites an already-`refunded` terminal order
/// or a newer concurrent refund attempt.
#[allow(clippy::too_many_arguments)]
async fn record_admin_refund_failure(
    state: &CloudState,
    order_id: &str,
    refund_request_id: &str,
    provider_refund_id: Option<&str>,
    error: &str,
    reason: &str,
    actor: &str,
    order_status: &str,
) -> Result<bool, CloudError> {
    let clean_prov = provider_refund_id
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(pg) = &state.pg_store {
        pg.admin_record_refund_failure(
            order_id,
            refund_request_id,
            clean_prov,
            error,
            reason,
            actor,
        )
        .await
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        // R4-15: Immediately tombstone any real upstream provider_refund_id (`re_...`, etc.)
        // so late async failure webhooks for this failed attempt are already tombstoned.
        if let Some(re_id) = clean_prov
            && !matches!(re_id, "http_4xx_cached" | "sync_failed" | "attempt_failed")
        {
            let tombstone_key = format!("failed_re:{re_id}");
            let now_str = Utc::now().to_rfc3339();
            tx.execute(
                "INSERT OR IGNORE INTO billing_refund_events (refund_key, order_id, amount_cents, created_at)
                 SELECT ?1, order_id, 0, ?3 FROM billing_orders WHERE order_id = ?2",
                params![tombstone_key, order_id, now_str],
            )?;
        }
        let changed = tx.execute(
            "UPDATE billing_orders
             SET status = 'paid',
                 refund_request_id = ?2,
                 refund_channel_status = 'failed',
                 refund_provider_id = ?3
             WHERE order_id = ?1
               AND (
                   status = 'paid'
                   OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = ?2))
               )",
            params![order_id, refund_request_id, clean_prov],
        )?;
        if changed > 0 {
            insert_sqlite_audit_log(
                &tx,
                actor,
                "order.refund.failed",
                order_id,
                &serde_json::json!({
                    "refund_request_id": refund_request_id,
                    "refund_channel_status": "failed",
                    "order_status": if order_status == "refund_pending" { "paid" } else { order_status },
                    "error": error,
                    "reason": reason
                }),
            )?;
        }
        tx.commit()?;
        Ok(changed > 0)
    }
}

/// R-16 + N-41: Guarded pending marker that checks for an early `failed_re:<id>` failure tombstone
/// BEFORE keeping/marking `refund_pending`, and NEVER regresses `refunded` -> `refund_pending`.
async fn mark_admin_refund_pending(
    state: &CloudState,
    order_id: &str,
    refund_request_id: &str,
    provider_refund_id: Option<&str>,
    reason: &str,
    actor: &str,
) -> Result<MarkRefundPendingOutcome, CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.admin_mark_refund_pending(
            order_id,
            refund_request_id,
            provider_refund_id,
            reason,
            actor,
        )
        .await
    } else {
        let clean_prov_id = provider_refund_id.map(str::trim).filter(|s| !s.is_empty());
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;

        // N-41: Check if an early failure/cancel webhook tombstone ALREADY arrived for this provider_refund_id!
        if let Some(re_id) = clean_prov_id {
            let tombstone_key = format!("failed_re:{re_id}");
            let has_tombstone: bool = tx
                .query_row(
                    "SELECT 1 FROM billing_refund_events WHERE refund_key = ?1 AND order_id = ?2",
                    params![tombstone_key, order_id],
                    |_| Ok(true),
                )
                .optional()?
                .unwrap_or(false);
            if has_tombstone {
                let changed = tx.execute(
                    "UPDATE billing_orders
                     SET status = 'paid',
                         refund_request_id = ?2,
                         refund_channel_status = 'failed',
                         refund_provider_id = ?3
                     WHERE order_id = ?1
                       AND (
                           status = 'paid'
                           OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = ?2))
                       )",
                    params![order_id, refund_request_id, re_id],
                )?;
                if changed > 0 {
                    insert_sqlite_audit_log(
                        &tx,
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
                    )?;
                    tx.commit()?;
                    return Ok(MarkRefundPendingOutcome::EarlyFailedTombstone);
                }
                let cur_status: Option<String> = tx
                    .query_row(
                        "SELECT status FROM billing_orders WHERE order_id = ?1",
                        params![order_id],
                        |r| r.get(0),
                    )
                    .optional()?;
                tx.commit()?;
                if cur_status.as_deref() == Some("refunded") {
                    return Ok(MarkRefundPendingOutcome::AlreadyTerminal);
                }
                return Ok(MarkRefundPendingOutcome::EarlyFailedTombstone);
            }
        }

        let changed = tx.execute(
            "UPDATE billing_orders
             SET status = 'refund_pending',
                 refund_request_id = ?2,
                 refund_channel_status = 'pending',
                 refund_provider_id = COALESCE(?3, refund_provider_id)
             WHERE order_id = ?1
               AND (
                   status = 'paid'
                   OR (status = 'refund_pending' AND (refund_request_id IS NULL OR refund_request_id = ?2))
               )",
            params![order_id, refund_request_id, clean_prov_id],
        )?;
        if changed > 0 {
            insert_sqlite_audit_log(
                &tx,
                actor,
                "order.refund.pending",
                order_id,
                &serde_json::json!({
                    "refund_request_id": refund_request_id,
                    "refund_channel_status": "pending",
                    "refund_provider_id": clean_prov_id,
                    "reason": reason
                }),
            )?;
        }
        tx.commit()?;
        Ok(if changed > 0 {
            MarkRefundPendingOutcome::Pending
        } else {
            MarkRefundPendingOutcome::AlreadyTerminal
        })
    }
}

pub async fn refund_order(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(order_id): AxumPath<String>,
    body: Bytes,
) -> Result<Response, CloudError> {
    let actor = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::BillingAdmin],
    )
    .await?
    .actor;
    let req: AdminRefundReq = if body.is_empty() {
        AdminRefundReq::default()
    } else {
        serde_json::from_slice(&body)?
    };
    let reason = req.reason.unwrap_or_default().trim().to_string();

    let Some(order) = load_order_state(&state, &order_id).await? else {
        return Err(CloudError::NotFound("订单不存在".to_string()));
    };

    if order.status == "refunded" {
        return Ok(refunded_terminal_response(&order));
    }

    let candidate_refund_request_id = resolve_admin_refund_request_id_from_fields(
        &order_id,
        &order.status,
        order.refund_request_id.as_deref(),
        order.refund_channel_status.as_deref(),
        order.refund_provider_id.as_deref(),
    );

    // R-12: ONLY `sandbox` orders may use local `sandbox_ledger_only` refunds.
    if order.provider != "sandbox" {
        if !payment_providers::has_live_gateway(&state, &order.provider) {
            let error = format!(
                "正式渠道订单 ({}) 缺少上游退款配置，拒绝仅撤销本地账本",
                order.provider
            );
            let updated = record_admin_refund_failure(
                &state,
                &order_id,
                &candidate_refund_request_id,
                None,
                &error,
                &reason,
                &actor,
                &order.status,
            )
            .await?;
            if !updated
                && let Some(cur) = load_order_state(&state, &order_id).await?
                && cur.status == "refunded"
            {
                return Ok(refunded_terminal_response(&cur));
            }
            let reported_status = if updated { "paid" } else { order.status.as_str() };
            return Ok((
                StatusCode::BAD_GATEWAY,
                Json(serde_json::json!({
                    "ok": false,
                    "code": "BAD_GATEWAY",
                    "error": error,
                    "order_id": order_id,
                    "status": reported_status,
                    "order_status": reported_status,
                    "refunded": false,
                    "refund_request_id": candidate_refund_request_id,
                    "refund_channel_status": "failed"
                })),
            )
                .into_response());
        }

        if order.status != "paid" && order.status != "refund_pending" {
            return Err(CloudError::BadRequest(
                "仅已支付或退款中的订单可发起上游渠道退款".to_string(),
            ));
        }

        // N-41 / R4-15: Atomically mark `refund_pending` & mint `refund_attempt_id` BEFORE calling upstream refund API.
        let (refund_request_id, refund_attempt_id) = match begin_admin_refund_attempt(
            &state,
            &order_id,
            &candidate_refund_request_id,
            &reason,
            &actor,
        )
        .await?
        {
            BeginRefundAttemptOutcome::AlreadyRefunded => {
                if let Some(cur) = load_order_state(&state, &order_id).await? {
                    return Ok(refunded_terminal_response(&cur));
                }
                return Ok(refunded_terminal_response(&order));
            }
            BeginRefundAttemptOutcome::Proceed {
                refund_request_id,
                refund_attempt_id,
            } => (refund_request_id, refund_attempt_id),
        };

        match payment_providers::execute_upstream_refund(
            &state,
            &order,
            &refund_request_id,
            &refund_attempt_id,
            &reason,
        )
        .await
        {
            UpstreamRefundOutcome::Failed {
                error,
                provider_refund_id,
                terminal_attempt,
            } => {
                tracing::warn!(
                    actor = %actor,
                    order_id = %order_id,
                    provider = %order.provider,
                    refund_request_id = %refund_request_id,
                    terminal_attempt = terminal_attempt,
                    "admin.refund.failed"
                );
                let persisted_prov_id = if terminal_attempt {
                    provider_refund_id.as_deref().or(Some("attempt_failed"))
                } else {
                    None
                };
                let updated = record_admin_refund_failure(
                    &state,
                    &order_id,
                    &refund_request_id,
                    persisted_prov_id,
                    &error,
                    &reason,
                    &actor,
                    "paid",
                )
                .await?;
                if !updated
                    && let Some(cur) = load_order_state(&state, &order_id).await?
                    && cur.status == "refunded"
                {
                    return Ok(refunded_terminal_response(&cur));
                }
                return Ok((
                    StatusCode::BAD_GATEWAY,
                    Json(serde_json::json!({
                        "ok": false,
                        "code": "BAD_GATEWAY",
                        "error": error,
                        "order_id": order_id,
                        "status": "paid",
                        "order_status": "paid",
                        "refunded": false,
                        "refund_request_id": refund_request_id,
                        "refund_channel_status": "failed"
                    })),
                )
                    .into_response());
            }
            UpstreamRefundOutcome::Pending { provider_refund_id } => {
                tracing::info!(
                    actor = %actor,
                    order_id = %order_id,
                    provider = %order.provider,
                    refund_request_id = %refund_request_id,
                    "admin.refund.pending"
                );
                match mark_admin_refund_pending(
                    &state,
                    &order_id,
                    &refund_request_id,
                    provider_refund_id.as_deref(),
                    &reason,
                    &actor,
                )
                .await?
                {
                    MarkRefundPendingOutcome::Pending => {
                        return Ok((
                            StatusCode::ACCEPTED,
                            Json(serde_json::json!({
                                "ok": true,
                                "order_id": order_id,
                                "refunded": false,
                                "status": "refund_pending",
                                "order_status": "refund_pending",
                                "refund_request_id": refund_request_id,
                                "refund_channel_status": "pending",
                                "refund_provider_id": provider_refund_id
                            })),
                        )
                            .into_response());
                    }
                    MarkRefundPendingOutcome::EarlyFailedTombstone => {
                        tracing::warn!(
                            actor = %actor,
                            order_id = %order_id,
                            provider = %order.provider,
                            refund_request_id = %refund_request_id,
                            refund_provider_id = ?provider_refund_id,
                            "admin.refund.early_webhook_failed_tombstone"
                        );
                        return Ok((
                            StatusCode::BAD_GATEWAY,
                            Json(serde_json::json!({
                                "ok": false,
                                "code": "BAD_GATEWAY",
                                "error": "上游退款已在异步回调中失败，订单已恢复为 paid 状态，可重新发起退款",
                                "order_id": order_id,
                                "status": "paid",
                                "order_status": "paid",
                                "refunded": false,
                                "refund_request_id": refund_request_id,
                                "refund_channel_status": "failed",
                                "refund_provider_id": provider_refund_id
                            })),
                        )
                            .into_response());
                    }
                    MarkRefundPendingOutcome::AlreadyTerminal => {
                        if let Some(cur) = load_order_state(&state, &order_id).await? {
                            if cur.status == "refunded" {
                                return Ok(refunded_terminal_response(&cur));
                            }
                            return Ok((
                                StatusCode::ACCEPTED,
                                Json(serde_json::json!({
                                    "ok": true,
                                    "order_id": cur.order_id,
                                    "refunded": false,
                                    "status": cur.status,
                                    "order_status": cur.status,
                                    "refund_request_id": cur.refund_request_id,
                                    "refund_channel_status": cur.refund_channel_status,
                                    "refund_provider_id": cur.refund_provider_id
                                })),
                            )
                                .into_response());
                        }
                        return Ok((
                            StatusCode::ACCEPTED,
                            Json(serde_json::json!({
                                "ok": true,
                                "order_id": order_id,
                                "refunded": false,
                                "status": "refund_pending",
                                "order_status": "refund_pending",
                                "refund_request_id": refund_request_id,
                                "refund_channel_status": "pending",
                                "refund_provider_id": provider_refund_id
                            })),
                        )
                            .into_response());
                    }
                }
            }
            UpstreamRefundOutcome::Succeeded { provider_refund_id } => {
                let newly_refunded = if let Some(pg) = &state.pg_store {
                    pg.admin_refund_order_with_channel(
                        &order_id,
                        &refund_request_id,
                        "succeeded",
                        provider_refund_id.as_deref(),
                        &reason,
                        &actor,
                    )
                    .await?
                } else {
                    let mut conn = state.db.conn.lock().expect("db lock");
                    let tx = conn.transaction()?;
                    let refunded = billing::apply_order_refund_with_channel(
                        &tx,
                        &order_id,
                        Some(&refund_request_id),
                        Some("succeeded"),
                        provider_refund_id.as_deref(),
                    )?;
                    insert_sqlite_audit_log(
                        &tx,
                        &actor,
                        "order.refund",
                        &order_id,
                        &serde_json::json!({
                            "newly_refunded": refunded,
                            "refund_request_id": refund_request_id,
                            "refund_channel_status": "succeeded",
                            "refund_provider_id": provider_refund_id,
                            "reason": reason
                        }),
                    )?;
                    tx.commit()?;
                    refunded
                };
                tracing::info!(
                    actor = %actor,
                    order_id = %order_id,
                    provider = %order.provider,
                    refund_request_id = %refund_request_id,
                    newly_refunded = newly_refunded,
                    "admin.refund.succeeded"
                );
                return Ok((
                    StatusCode::OK,
                    Json(serde_json::json!({
                        "ok": true,
                        "order_id": order_id,
                        "refunded": newly_refunded,
                        "status": "refunded",
                        "order_status": "refunded",
                        "refund_request_id": refund_request_id,
                        "refund_channel_status": "succeeded",
                        "refund_provider_id": provider_refund_id
                    })),
                )
                    .into_response());
            }
        }
    }

    // Local sandbox order (`provider == "sandbox"` only).
    let refund_request_id = candidate_refund_request_id;
    let newly_refunded = if let Some(pg) = &state.pg_store {
        pg.admin_refund_order_with_channel(
            &order_id,
            &refund_request_id,
            "sandbox_ledger_only",
            None,
            &reason,
            &actor,
        )
        .await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let refunded = billing::apply_order_refund_with_channel(
            &tx,
            &order_id,
            Some(&refund_request_id),
            Some("sandbox_ledger_only"),
            None,
        )?;
        insert_sqlite_audit_log(
            &tx,
            &actor,
            "order.refund",
            &order_id,
            &serde_json::json!({
                "newly_refunded": refunded,
                "refund_request_id": refund_request_id,
                "refund_channel_status": "sandbox_ledger_only",
                "reason": reason
            }),
        )?;
        tx.commit()?;
        refunded
    };

    tracing::info!(
        actor = %actor,
        order_id = %order_id,
        provider = "sandbox",
        refund_request_id = %refund_request_id,
        newly_refunded = newly_refunded,
        "admin.refund.sandbox_succeeded"
    );

    Ok((
        StatusCode::OK,
        Json(serde_json::json!({
            "ok": true,
            "order_id": order_id,
            "refunded": newly_refunded,
            "status": "refunded",
            "order_status": "refunded",
            "refund_request_id": refund_request_id,
            "refund_channel_status": "sandbox_ledger_only",
            "refund_provider_id": serde_json::Value::Null
        })),
    )
        .into_response())
}

pub async fn list_audit_logs(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(q): Query<AuditLogsQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let _authed = verify_admin_role(&state, &headers, &[AdminRole::SuperAdmin]).await?;
    let limit = q.limit.unwrap_or(100).clamp(1, 500);

    let audit_logs = if let Some(pg) = &state.pg_store {
        pg.admin_list_audit_logs(limit).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT id, admin_actor, action, target_id, detail_json, created_at
             FROM admin_audit_logs
             ORDER BY created_at DESC, rowid DESC
             LIMIT ?1",
        )?;
        let rows = stmt.query_map(params![limit], |r| {
            Ok(AdminAuditLogItem {
                id: r.get(0)?,
                admin_actor: r.get(1)?,
                action: r.get(2)?,
                target_id: r.get(3)?,
                detail_json: r.get(4)?,
                created_at: r.get(5)?,
            })
        })?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "audit_logs": audit_logs
    })))
}
