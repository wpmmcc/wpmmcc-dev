//! PBKDF2-SHA256 user auth, email verification, password reset, 5-device session cap & `/v1/me` quotas.

use std::num::NonZeroU32;
use std::time::Duration as StdDuration;

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::HeaderMap,
    response::IntoResponse,
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use ring::pbkdf2;
use ring::rand::{SecureRandom, SystemRandom};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    db::{
        MAX_ACTIVE_DEVICES_PER_USER, MAX_MEMBERS_PER_SHARED_PROJECT, MAX_PUBLISHED_TEMPLATES,
        MAX_RELAY_BPS, MAX_SHARED_PROJECTS_PER_USER, count_user_published_templates,
        count_user_shared_projects, is_user_active_paid_member,
    },
};

const PBKDF2_ITERS: u32 = 100_000;

#[derive(Debug, Deserialize)]
pub struct AuthCredentialsReq {
    pub email: String,
    pub password: String,
    #[serde(default = "default_device_id")]
    pub device_id: String,
}

#[derive(Debug, Serialize)]
pub struct AuthTokenResp {
    pub ok: bool,
    pub user_id: String,
    pub email: String,
    pub access_token: String,
    pub deeplink_url: String,
}

#[derive(Debug, Clone)]
pub struct AuthedUser {
    pub user_id: String,
    pub email: String,
    pub status: String,
    pub role: String,
    pub email_verified: bool,
}

#[derive(Debug, Deserialize)]
pub struct VerifyEmailReq {
    pub token: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordResetRequestReq {
    pub email: String,
}

#[derive(Debug, Deserialize)]
pub struct PasswordResetConfirmReq {
    pub token: String,
    pub new_password: String,
}

#[derive(Debug, Deserialize)]
pub struct DeleteAccountReq {
    pub password: String,
    #[serde(default)]
    pub confirm: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct SessionInfo {
    pub device_id: String,
    pub created_at: String,
    pub expires_at: String,
    pub is_current: bool,
}

#[derive(Debug, Clone)]
pub struct MeQuotaData {
    pub is_paid_member: bool,
    pub membership_expires_at: Option<String>,
    pub included_bytes: i64,
    pub topup_bytes: i64,
    pub used_bytes: i64,
    pub published_templates_count: i64,
    pub shared_projects_count: i64,
}

fn default_device_id() -> String {
    "web-portal".to_string()
}

pub async fn register(
    State(state): State<CloudState>,
    Json(req): Json<AuthCredentialsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let email = normalize_email(&req.email)?;
    if req.password.len() < 6 {
        return Err(CloudError::BadRequest(
            "密码长度至少需要 6 个字符".to_string(),
        ));
    }
    let device_id = if req.device_id.trim().is_empty() {
        default_device_id()
    } else {
        req.device_id.trim().to_string()
    };
    let pw_hash = hash_password(&req.password)?;
    let user_id = format!("usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let token = format!("wpt_{}", Uuid::new_v4().simple());
    let exp_str = (now + Duration::days(30)).to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.auth_register(&user_id, &email, &pw_hash, &device_id, &token, &now_str, &exp_str)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let existing: Option<String> = conn
            .query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![email],
                |r| r.get(0),
            )
            .optional()?;
        if existing.is_some() {
            return Err(CloudError::Conflict("该邮箱已注册，请直接登录".to_string()));
        }

        let tx = conn.transaction()?;
        tx.execute(
            "INSERT INTO users (id, email, password_hash, email_verified, status, role, created_at)
             VALUES (?1, ?2, ?3, 0, 'active', 'user', ?4)",
            params![user_id, email, pw_hash, now_str],
        )?;
        tx.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES (?1, 0, 0, 0, ?2)",
            params![user_id, now_str],
        )?;
        tx.execute(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token, user_id, device_id, now_str, exp_str],
        )?;
        tx.commit()?;
    }

    tracing::info!(
        user_id = %user_id,
        device_id = %device_id,
        "auth.register.succeeded"
    );

    Ok(Json(AuthTokenResp {
        ok: true,
        user_id,
        deeplink_url: build_deeplink_url(&email, &token),
        email,
        access_token: token,
    }))
}

pub async fn login(
    State(state): State<CloudState>,
    Json(req): Json<AuthCredentialsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let email = normalize_email(&req.email)?;
    let device_id = if req.device_id.trim().is_empty() {
        default_device_id()
    } else {
        req.device_id.trim().to_string()
    };

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::days(30)).to_rfc3339();
    let token = format!("wpt_{}", Uuid::new_v4().simple());

    let user_id = if let Some(pg) = &state.pg_store {
        let Some((uid, stored_hash, status)) = pg.get_user_for_login(&email).await? else {
            tracing::warn!("auth.login.failed_unknown_email");
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        };
        if status == "system" {
            tracing::warn!(user_id = %uid, "auth.login.rejected_system_account");
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if status == "deleted" {
            tracing::warn!(user_id = %uid, "auth.login.rejected_deleted_account");
            return Err(CloudError::Unauthorized("账号已注销".to_string()));
        }
        if !verify_password(&req.password, &stored_hash) {
            tracing::warn!(user_id = %uid, "auth.login.failed_bad_password");
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        }
        if status == "banned" {
            tracing::warn!(user_id = %uid, "auth.login.rejected_banned_account");
            return Err(CloudError::ForbiddenQuota(
                "账号已被管理员封禁".to_string(),
            ));
        }
        pg.create_login_session(&uid, &device_id, &token, &now_str, &exp_str)
            .await?;
        uid
    } else {
        let (user_id, stored_hash, status): (String, String, String) = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT id, password_hash, status FROM users WHERE email = ?1",
                params![email],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?
            .ok_or_else(|| {
                tracing::warn!("auth.login.failed_unknown_email");
                CloudError::Unauthorized("邮箱或密码错误".to_string())
            })?
        };

        if status == "system" {
            tracing::warn!(user_id = %user_id, "auth.login.rejected_system_account");
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if status == "deleted" {
            tracing::warn!(user_id = %user_id, "auth.login.rejected_deleted_account");
            return Err(CloudError::Unauthorized("账号已注销".to_string()));
        }
        if !verify_password(&req.password, &stored_hash) {
            tracing::warn!(user_id = %user_id, "auth.login.failed_bad_password");
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        }
        if status == "banned" {
            tracing::warn!(user_id = %user_id, "auth.login.rejected_banned_account");
            return Err(CloudError::ForbiddenQuota(
                "账号已被管理员封禁".to_string(),
            ));
        }

        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        tx.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND (device_id = ?2 OR expires_at <= ?3)",
            params![user_id, device_id, now_str],
        )?;

        let active_count: i64 = tx.query_row(
            "SELECT COUNT(*) FROM sessions WHERE user_id = ?1",
            params![user_id],
            |r| r.get(0),
        )?;
        if active_count >= MAX_ACTIVE_DEVICES_PER_USER {
            let excess = active_count - MAX_ACTIVE_DEVICES_PER_USER + 1;
            tx.execute(
                "DELETE FROM sessions WHERE token IN (
                    SELECT token FROM sessions WHERE user_id = ?1 ORDER BY created_at ASC LIMIT ?2
                )",
                params![user_id, excess],
            )?;
        }

        tx.execute(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token, user_id, device_id, now_str, exp_str],
        )?;
        tx.commit()?;
        user_id
    };

    tracing::info!(
        user_id = %user_id,
        device_id = %device_id,
        "auth.login.succeeded"
    );

    Ok(Json(AuthTokenResp {
        ok: true,
        user_id,
        deeplink_url: build_deeplink_url(&email, &token),
        email,
        access_token: token,
    }))
}

pub async fn me(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;

    let stats = if let Some(pg) = &state.pg_store {
        pg.get_me_quota_data(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let is_paid = is_user_active_paid_member(&conn, &authed.user_id)?;
        let membership_expires_at: Option<String> = conn
            .query_row(
                "SELECT expires_at FROM memberships WHERE user_id = ?1",
                params![authed.user_id],
                |r| r.get(0),
            )
            .optional()?;

        let (included_bytes, topup_bytes, used_bytes): (i64, i64, i64) = conn
            .query_row(
                "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes FROM relay_quotas WHERE user_id = ?1",
                params![authed.user_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .unwrap_or((0, 0, 0));

        let tpl_count = count_user_published_templates(&conn, &authed.user_id)?;
        let shr_count = count_user_shared_projects(&conn, &authed.user_id)?;
        MeQuotaData {
            is_paid_member: is_paid,
            membership_expires_at,
            included_bytes,
            topup_bytes,
            used_bytes,
            published_templates_count: tpl_count,
            shared_projects_count: shr_count,
        }
    };

    let remaining_bytes = stats.included_bytes.saturating_add(stats.topup_bytes);
    let bytes_per_gb = 1_073_741_824.0_f64;

    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": authed.user_id,
        "email": authed.email,
        "email_verified": authed.email_verified,
        "status": authed.status,
        "role": authed.role,
        "is_paid_member": stats.is_paid_member,
        "membership_expires_at": stats.membership_expires_at,
        "published_templates_count": stats.published_templates_count,
        "published_templates_limit": MAX_PUBLISHED_TEMPLATES,
        "shared_projects_count": stats.shared_projects_count,
        "shared_projects_limit": MAX_SHARED_PROJECTS_PER_USER,
        "max_members_per_project": MAX_MEMBERS_PER_SHARED_PROJECT,
        "relay_included_bytes": stats.included_bytes,
        "relay_topup_bytes": stats.topup_bytes,
        "relay_remaining_bytes": remaining_bytes,
        "relay_total_used_bytes": stats.used_bytes,
        "relay_included_gb": stats.included_bytes as f64 / bytes_per_gb,
        "relay_topup_gb": stats.topup_bytes as f64 / bytes_per_gb,
        "relay_remaining_gb": remaining_bytes as f64 / bytes_per_gb,
        "relay_max_mbps": (MAX_RELAY_BPS / 1_000_000) as u32
    })))
}

pub async fn request_email_verify(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;
    if !state.should_expose_dev_tokens() && !state.has_mail_delivery() {
        tracing::warn!(
            user_id = %authed.user_id,
            "auth.email_verify.rejected_no_mail_delivery"
        );
        return Err(CloudError::ServiceUnavailable(
            "邮件投递服务尚未配置，当前无法发送验证或重置邮件".to_string(),
        ));
    }
    let verify_token = format!("emv_{}", Uuid::new_v4().simple());
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::hours(24)).to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.create_email_verification(
            &verify_token,
            &authed.user_id,
            &authed.email,
            &now_str,
            &exp_str,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO email_verifications (token, user_id, email, expires_at, verified_at, created_at)
             VALUES (?1, ?2, ?3, ?4, NULL, ?5)",
            params![verify_token, authed.user_id, authed.email, exp_str, now_str],
        )?;
    }

    let html = format!(
        "<p>Verify your wpmmcc-dev account email.</p><p>Verification token: <code>{verify_token}</code></p><p>Expires at: {exp_str}</p>"
    );
    dispatch_transactional_email(
        &state,
        &authed.email,
        "Verify your wpmmcc-dev email",
        &html,
        "email_verify",
    )
    .await?;

    let exposed_token = if state.should_expose_dev_tokens() {
        Some(verify_token)
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "email": authed.email,
        "verify_token": exposed_token,
        "expires_at": exp_str
    })))
}

pub async fn verify_email(
    State(state): State<CloudState>,
    Json(req): Json<VerifyEmailReq>,
) -> Result<impl IntoResponse, CloudError> {
    let token = req.token.trim();
    if token.is_empty() {
        return Err(CloudError::BadRequest("验证令牌不能为空".to_string()));
    }

    let email = if let Some(pg) = &state.pg_store {
        pg.verify_email_token(token).await?
    } else {
        let now_str = Utc::now().to_rfc3339();
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let row: Option<(String, String, String, Option<String>)> = tx
            .query_row(
                "SELECT user_id, email, expires_at, verified_at FROM email_verifications WHERE token = ?1",
                params![token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((user_id, email, expires_at, verified_at)) = row else {
            return Err(CloudError::NotFound("邮箱验证令牌无效".to_string()));
        };
        if verified_at.is_some() {
            return Err(CloudError::BadRequest("该邮箱验证令牌已使用".to_string()));
        }
        if expires_at <= now_str {
            return Err(CloudError::BadRequest("邮箱验证令牌已过期".to_string()));
        }
        tx.execute(
            "UPDATE email_verifications SET verified_at = ?2 WHERE token = ?1",
            params![token, now_str],
        )?;
        tx.execute(
            "UPDATE users SET email_verified = 1 WHERE id = ?1",
            params![user_id],
        )?;
        tx.commit()?;
        email
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "email_verified": true,
        "email": email
    })))
}

pub async fn password_reset_request(
    State(state): State<CloudState>,
    Json(req): Json<PasswordResetRequestReq>,
) -> Result<impl IntoResponse, CloudError> {
    let email = normalize_email(&req.email)?;
    if !state.should_expose_dev_tokens() && !state.has_mail_delivery() {
        tracing::warn!("auth.password_reset.rejected_no_mail_delivery");
        return Err(CloudError::ServiceUnavailable(
            "邮件投递服务尚未配置，当前无法发送验证或重置邮件".to_string(),
        ));
    }
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::hours(1)).to_rfc3339();
    let reset_token = format!("pwr_{}", Uuid::new_v4().simple());

    let found_uid: Option<(String, String)> = if let Some(pg) = &state.pg_store {
        pg.find_user_by_email(&email).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, status FROM users WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
    };

    let Some((user_id, status)) = found_uid else {
        return Ok(Json(serde_json::json!({
            "ok": true,
            "message": "如果该邮箱已注册，重置邮件已发送",
            "reset_token": serde_json::Value::Null
        })));
    };
    if status == "system" {
        return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
    }
    if status == "deleted" {
        return Err(CloudError::Unauthorized("账号已注销".to_string()));
    }
    if status == "banned" {
        return Err(CloudError::ForbiddenQuota(
            "账号已被管理员封禁".to_string(),
        ));
    }

    if let Some(pg) = &state.pg_store {
        pg.create_password_reset(&reset_token, &user_id, &now_str, &exp_str)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "INSERT INTO password_resets (token, user_id, expires_at, used_at, created_at)
             VALUES (?1, ?2, ?3, NULL, ?4)",
            params![reset_token, user_id, exp_str, now_str],
        )?;
    }

    let html = format!(
        "<p>A password reset was requested for your wpmmcc-dev account.</p><p>Reset token: <code>{reset_token}</code></p><p>Expires at: {exp_str}</p>"
    );
    dispatch_transactional_email(
        &state,
        &email,
        "Reset your wpmmcc-dev password",
        &html,
        "password_reset",
    )
    .await?;

    tracing::info!(
        user_id = %user_id,
        mail_configured = state.has_mail_delivery(),
        "auth.password_reset.requested"
    );

    let exposed_token = if state.should_expose_dev_tokens() {
        Some(reset_token)
    } else {
        None
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "message": "重置密码令牌已生成",
        "reset_token": exposed_token,
        "expires_at": exp_str
    })))
}

async fn dispatch_transactional_email(
    state: &CloudState,
    to_email: &str,
    subject: &str,
    html: &str,
    category: &str,
) -> Result<(), CloudError> {
    let Some(ref api_base) = state.mail_api_url else {
        return Ok(());
    };
    let trimmed_base = api_base.trim().trim_end_matches('/');
    if trimmed_base.is_empty() {
        return Ok(());
    }

    let endpoint = format!("{trimmed_base}/emails");
    let client = reqwest::Client::builder()
        .timeout(StdDuration::from_secs(10))
        .no_proxy()
        .build()
        .map_err(|e| CloudError::Internal(format!("构建事务邮件 HTTP 客户端失败: {e}")))?;

    let payload = serde_json::json!({
        "from": state.mail_from,
        "to": [to_email],
        "subject": subject,
        "html": html,
        "tags": [{ "name": "category", "value": category }]
    });

    let mut req = client.post(&endpoint).json(&payload);
    if let Some(ref key) = state.mail_api_key
        && !key.trim().is_empty()
    {
        req = req.bearer_auth(key.trim());
    }

    let resp = req
        .send()
        .await
        .map_err(|e| CloudError::Internal(format!("发送事务邮件请求失败: {e}")))?;
    if !resp.status().is_success() {
        let status = resp.status();
        let body = resp.text().await.unwrap_or_default();
        return Err(CloudError::Internal(format!(
            "事务邮件 API 返回 {status}: {body}"
        )));
    }
    Ok(())
}

pub async fn password_reset_confirm(
    State(state): State<CloudState>,
    Json(req): Json<PasswordResetConfirmReq>,
) -> Result<impl IntoResponse, CloudError> {
    let token = req.token.trim();
    if token.is_empty() {
        return Err(CloudError::BadRequest("重置令牌不能为空".to_string()));
    }
    if req.new_password.len() < 6 {
        return Err(CloudError::BadRequest(
            "新密码长度至少需要 6 个字符".to_string(),
        ));
    }
    let new_hash = hash_password(&req.new_password)?;

    if let Some(pg) = &state.pg_store {
        pg.confirm_password_reset(token, &new_hash).await?;
    } else {
        let now_str = Utc::now().to_rfc3339();
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let row: Option<(String, String, Option<String>)> = tx
            .query_row(
                "SELECT user_id, expires_at, used_at FROM password_resets WHERE token = ?1",
                params![token],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let Some((user_id, expires_at, used_at)) = row else {
            return Err(CloudError::NotFound("密码重置令牌无效".to_string()));
        };
        if used_at.is_some() {
            return Err(CloudError::BadRequest("该密码重置令牌已使用".to_string()));
        }
        if expires_at <= now_str {
            return Err(CloudError::BadRequest("密码重置令牌已过期".to_string()));
        }
        tx.execute(
            "UPDATE password_resets SET used_at = ?2 WHERE token = ?1",
            params![token, now_str],
        )?;
        tx.execute(
            "UPDATE users SET password_hash = ?2 WHERE id = ?1",
            params![user_id, new_hash],
        )?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![user_id])?;
        tx.commit()?;
    }

    tracing::info!("auth.password_reset.confirmed");

    Ok(Json(serde_json::json!({
        "ok": true,
        "message": "密码已重置，请使用新密码重新登录"
    })))
}

pub async fn list_sessions(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;
    let current_token = extract_bearer_token(&headers).unwrap_or_default();

    let sessions = if let Some(pg) = &state.pg_store {
        pg.list_user_sessions(&authed.user_id, current_token).await?
    } else {
        let now_str = Utc::now().to_rfc3339();
        let conn = state.db.conn.lock().expect("db lock");
        let mut stmt = conn.prepare(
            "SELECT token, device_id, created_at, expires_at
             FROM sessions
             WHERE user_id = ?1 AND expires_at > ?2
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map(params![authed.user_id, now_str], |r| {
            let tok: String = r.get(0)?;
            Ok(SessionInfo {
                device_id: r.get(1)?,
                created_at: r.get(2)?,
                expires_at: r.get(3)?,
                is_current: tok == current_token,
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
        "sessions": sessions
    })))
}

pub async fn revoke_session(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(device_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;
    let target_device = device_id.trim();
    if target_device.is_empty() {
        return Err(CloudError::BadRequest("device_id 不能为空".to_string()));
    }

    let deleted = if let Some(pg) = &state.pg_store {
        pg.revoke_user_session(&authed.user_id, target_device)
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        conn.execute(
            "DELETE FROM sessions WHERE user_id = ?1 AND device_id = ?2",
            params![authed.user_id, target_device],
        )? as u64
    };

    if deleted == 0 {
        return Err(CloudError::NotFound("设备会话不存在".to_string()));
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "device_id": target_device,
        "revoked_count": deleted
    })))
}

/// P0 #12 GDPR/PIPL: Export all personal account data belonging to the authenticated user.
pub async fn export_account(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;
    let exported_at = Utc::now().to_rfc3339();

    let payload = if let Some(pg) = &state.pg_store {
        pg.export_user_account(&authed.user_id, &exported_at).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");

        let profile: serde_json::Value = conn.query_row(
            "SELECT id, email, email_verified, status, role, created_at FROM users WHERE id = ?1",
            params![authed.user_id],
            |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, String>(0)?,
                    "email": r.get::<_, String>(1)?,
                    "email_verified": r.get::<_, i64>(2)? != 0,
                    "status": r.get::<_, String>(3)?,
                    "role": r.get::<_, String>(4)?,
                    "created_at": r.get::<_, String>(5)?,
                }))
            },
        )?;

        let mut sess_stmt = conn.prepare(
            "SELECT device_id, created_at, expires_at
             FROM sessions
             WHERE user_id = ?1
             ORDER BY created_at DESC",
        )?;
        let sessions: Vec<serde_json::Value> = sess_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "device_id": r.get::<_, String>(0)?,
                    "created_at": r.get::<_, String>(1)?,
                    "expires_at": r.get::<_, String>(2)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let membership: Option<serde_json::Value> = conn
            .query_row(
                "SELECT status, expires_at, updated_at FROM memberships WHERE user_id = ?1",
                params![authed.user_id],
                |r| {
                    Ok(serde_json::json!({
                        "status": r.get::<_, String>(0)?,
                        "expires_at": r.get::<_, String>(1)?,
                        "updated_at": r.get::<_, String>(2)?,
                    }))
                },
            )
            .optional()?;

        let mut grant_stmt = conn.prepare(
            "SELECT grant_id, order_id, days, included_bytes, included_remaining_bytes, status, granted_at, revoked_at
             FROM membership_grants
             WHERE user_id = ?1
             ORDER BY granted_at DESC",
        )?;
        let membership_grants: Vec<serde_json::Value> = grant_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "grant_id": r.get::<_, String>(0)?,
                    "order_id": r.get::<_, Option<String>>(1)?,
                    "days": r.get::<_, i64>(2)?,
                    "included_bytes": r.get::<_, i64>(3)?,
                    "included_remaining_bytes": r.get::<_, i64>(4)?,
                    "status": r.get::<_, String>(5)?,
                    "granted_at": r.get::<_, String>(6)?,
                    "revoked_at": r.get::<_, Option<String>>(7)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let relay_quota: Option<serde_json::Value> = conn
            .query_row(
                "SELECT included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at
                 FROM relay_quotas WHERE user_id = ?1",
                params![authed.user_id],
                |r| {
                    Ok(serde_json::json!({
                        "included_remaining_bytes": r.get::<_, i64>(0)?,
                        "topup_remaining_bytes": r.get::<_, i64>(1)?,
                        "total_used_bytes": r.get::<_, i64>(2)?,
                        "updated_at": r.get::<_, String>(3)?,
                    }))
                },
            )
            .optional()?;

        let mut batch_stmt = conn.prepare(
            "SELECT batch_id, order_id, initial_bytes, remaining_bytes, consumed_bytes, status, created_at, revoked_at
             FROM quota_topup_batches
             WHERE user_id = ?1
             ORDER BY created_at DESC",
        )?;
        let topup_batches: Vec<serde_json::Value> = batch_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "batch_id": r.get::<_, String>(0)?,
                    "order_id": r.get::<_, Option<String>>(1)?,
                    "initial_bytes": r.get::<_, i64>(2)?,
                    "remaining_bytes": r.get::<_, i64>(3)?,
                    "consumed_bytes": r.get::<_, i64>(4)?,
                    "status": r.get::<_, String>(5)?,
                    "created_at": r.get::<_, String>(6)?,
                    "revoked_at": r.get::<_, Option<String>>(7)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut ord_stmt = conn.prepare(
            "SELECT order_id, sku, amount_cents, currency, refunded_amount_cents, status, provider,
                    created_at, paid_at, refunded_at, provider_trade_no, refund_channel_status
             FROM billing_orders
             WHERE user_id = ?1
             ORDER BY created_at DESC",
        )?;
        let billing_orders: Vec<serde_json::Value> = ord_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "order_id": r.get::<_, String>(0)?,
                    "sku": r.get::<_, String>(1)?,
                    "amount_cents": r.get::<_, i64>(2)?,
                    "currency": r.get::<_, String>(3)?,
                    "refunded_amount_cents": r.get::<_, i64>(4)?,
                    "status": r.get::<_, String>(5)?,
                    "provider": r.get::<_, String>(6)?,
                    "created_at": r.get::<_, String>(7)?,
                    "paid_at": r.get::<_, Option<String>>(8)?,
                    "refunded_at": r.get::<_, Option<String>>(9)?,
                    "provider_trade_no": r.get::<_, Option<String>>(10)?,
                    "refund_channel_status": r.get::<_, Option<String>>(11)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut tpl_stmt = conn.prepare(
            "SELECT id, slug, name, profile, visibility, latest_version, status, created_at
             FROM templates
             WHERE owner_user_id = ?1
             ORDER BY created_at DESC",
        )?;
        let owned_templates: Vec<serde_json::Value> = tpl_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "id": r.get::<_, String>(0)?,
                    "slug": r.get::<_, String>(1)?,
                    "name": r.get::<_, String>(2)?,
                    "profile": r.get::<_, String>(3)?,
                    "visibility": r.get::<_, String>(4)?,
                    "latest_version": r.get::<_, String>(5)?,
                    "status": r.get::<_, String>(6)?,
                    "created_at": r.get::<_, String>(7)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        let mut proj_stmt = conn.prepare(
            "SELECT sp.id, sp.name, sp.owner_user_id, spm.role, spm.node_id, spm.last_seen_at
             FROM shared_project_members spm
             JOIN shared_projects sp ON sp.id = spm.shared_project_id
             WHERE spm.user_id = ?1
             ORDER BY sp.created_at DESC",
        )?;
        let shared_projects: Vec<serde_json::Value> = proj_stmt
            .query_map(params![authed.user_id], |r| {
                Ok(serde_json::json!({
                    "shared_project_id": r.get::<_, String>(0)?,
                    "name": r.get::<_, String>(1)?,
                    "owner_user_id": r.get::<_, String>(2)?,
                    "role": r.get::<_, String>(3)?,
                    "node_id": r.get::<_, String>(4)?,
                    "last_seen_at": r.get::<_, Option<String>>(5)?,
                }))
            })?
            .collect::<Result<Vec<_>, _>>()?;

        serde_json::json!({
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
        })
    };

    tracing::info!(user_id = %authed.user_id, "account.exported");
    Ok(Json(payload))
}

/// P0 #12 GDPR/PIPL: Verify password, revoke sessions, anonymize user record & revoke entitlements.
pub async fn delete_account(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<DeleteAccountReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = authenticate_required(&state, &headers).await?;
    let anon_email = format!("deleted_{}@deleted.invalid", authed.user_id);
    let now_str = Utc::now().to_rfc3339();
    let confirm_note = req.confirm.clone();

    if let Some(pg) = &state.pg_store {
        let stored_hash = pg
            .get_user_password_hash(&authed.user_id)
            .await?
            .ok_or_else(|| CloudError::NotFound("用户不存在".to_string()))?;
        if !verify_password(&req.password, &stored_hash) {
            tracing::warn!(user_id = %authed.user_id, "account.delete.rejected_bad_password");
            return Err(CloudError::Unauthorized("当前密码验证失败".to_string()));
        }
        pg.delete_user_account(&authed.user_id, &anon_email, confirm_note.as_deref())
            .await?;
    } else {
        let stored_hash: String = {
            let conn = state.db.conn.lock().expect("db lock");
            conn.query_row(
                "SELECT password_hash FROM users WHERE id = ?1",
                params![authed.user_id],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| CloudError::NotFound("用户不存在".to_string()))?
        };
        if !verify_password(&req.password, &stored_hash) {
            tracing::warn!(user_id = %authed.user_id, "account.delete.rejected_bad_password");
            return Err(CloudError::Unauthorized("当前密码验证失败".to_string()));
        }

        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        tx.execute("DELETE FROM sessions WHERE user_id = ?1", params![authed.user_id])?;
        tx.execute(
            "DELETE FROM email_verifications WHERE user_id = ?1",
            params![authed.user_id],
        )?;
        tx.execute(
            "DELETE FROM password_resets WHERE user_id = ?1",
            params![authed.user_id],
        )?;
        tx.execute(
            "UPDATE users
             SET email = ?2,
                 password_hash = '!ACCOUNT_DELETED!',
                 email_verified = 0,
                 status = 'deleted'
             WHERE id = ?1",
            params![authed.user_id, anon_email],
        )?;
        tx.execute(
            "UPDATE memberships
             SET status = 'expired', expires_at = ?2, updated_at = ?2
             WHERE user_id = ?1",
            params![authed.user_id, now_str],
        )?;
        tx.execute(
            "UPDATE membership_grants
             SET status = 'revoked', included_remaining_bytes = 0, revoked_at = ?2
             WHERE user_id = ?1 AND status = 'active'",
            params![authed.user_id, now_str],
        )?;
        tx.execute(
            "UPDATE quota_topup_batches
             SET status = 'revoked', remaining_bytes = 0, revoked_at = ?2
             WHERE user_id = ?1 AND status = 'active'",
            params![authed.user_id, now_str],
        )?;
        tx.execute(
            "UPDATE relay_quotas
             SET included_remaining_bytes = 0, topup_remaining_bytes = 0, updated_at = ?2
             WHERE user_id = ?1",
            params![authed.user_id, now_str],
        )?;
        tx.execute(
            "UPDATE shared_projects
             SET key_epoch = key_epoch + 1
             WHERE id IN (
                 SELECT shared_project_id FROM shared_project_members
                 WHERE user_id = ?1
             )",
            params![authed.user_id],
        )?;
        tx.execute(
            "UPDATE shared_project_members
             SET public_key_b64 = NULL,
                 node_id = '',
                 direct_addrs_json = '[]',
                 workspace_manifest_blake3 = NULL
             WHERE user_id = ?1 AND role = 'owner'",
            params![authed.user_id],
        )?;
        tx.execute(
            "DELETE FROM shared_project_members WHERE user_id = ?1 AND role != 'owner'",
            params![authed.user_id],
        )?;
        tx.execute(
            "UPDATE templates
             SET status = 'suspended', review_status = 'suspended'
             WHERE owner_user_id = ?1 AND status != 'deleted'",
            params![authed.user_id],
        )?;
        crate::admin::insert_sqlite_audit_log(
            &tx,
            &authed.user_id,
            "account.delete",
            &authed.user_id,
            &serde_json::json!({
                "anonymized_email": anon_email,
                "confirm": confirm_note
            }),
        )?;
        tx.commit()?;
    }

    tracing::info!(user_id = %authed.user_id, "account.deleted");
    Ok(Json(serde_json::json!({
        "ok": true,
        "deleted": true,
        "user_id": authed.user_id
    })))
}

pub async fn authenticate_optional(
    state: &CloudState,
    headers: &HeaderMap,
) -> Result<Option<AuthedUser>, CloudError> {
    let Some(token) = extract_bearer_token(headers) else {
        return Ok(None);
    };

    let found = if let Some(pg) = &state.pg_store {
        pg.authenticate_session(token).await?
    } else {
        let now = Utc::now().to_rfc3339();
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT u.id, u.email, u.status, u.role, u.email_verified
             FROM sessions s
             JOIN users u ON u.id = s.user_id
             WHERE s.token = ?1 AND s.expires_at > ?2",
            params![token, now],
            |r| {
                Ok(AuthedUser {
                    user_id: r.get(0)?,
                    email: r.get(1)?,
                    status: r.get(2)?,
                    role: r.get(3)?,
                    email_verified: r.get(4)?,
                })
            },
        )
        .optional()?
    };

    if let Some(ref user) = found {
        if user.status == "system" {
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if user.status == "deleted" {
            return Err(CloudError::Unauthorized("账号已注销".to_string()));
        }
        if user.status == "banned" {
            return Err(CloudError::ForbiddenQuota(
                "账号已被管理员封禁".to_string(),
            ));
        }
    }

    Ok(found)
}

pub async fn authenticate_required(
    state: &CloudState,
    headers: &HeaderMap,
) -> Result<AuthedUser, CloudError> {
    authenticate_optional(state, headers)
        .await?
        .ok_or_else(|| CloudError::Unauthorized("需要有效的登录 Bearer Token".to_string()))
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        None
    } else {
        Some(token)
    }
}

fn build_deeplink_url(email: &str, token: &str) -> String {
    let base = format!("wpmmcc-dev://auth/callback?email={email}&token={token}");
    if let Ok(api_url) = std::env::var("WPMMCC_PUBLIC_API_URL") {
        let trimmed = api_url.trim();
        if !trimmed.is_empty() {
            return format!("{base}&api_url={trimmed}");
        }
    }
    base
}

pub fn normalize_email(raw: &str) -> Result<String, CloudError> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() < 3 || !clean.contains('@') {
        return Err(CloudError::BadRequest(format!("邮箱格式无效: {raw}")));
    }
    Ok(clean)
}

pub fn hash_password(password: &str) -> Result<String, CloudError> {
    let rng = SystemRandom::new();
    let mut salt = [0u8; 16];
    rng.fill(&mut salt)
        .map_err(|_| CloudError::Internal("生成密码盐失败".to_string()))?;
    let mut out = [0u8; 32];
    pbkdf2::derive(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).expect("non-zero"),
        &salt,
        password.as_bytes(),
        &mut out,
    );
    Ok(format!("{}${}", B64.encode(salt), B64.encode(out)))
}

pub fn verify_password(password: &str, stored: &str) -> bool {
    let Some((salt_b64, hash_b64)) = stored.split_once('$') else {
        return false;
    };
    let Ok(salt) = B64.decode(salt_b64.as_bytes()) else {
        return false;
    };
    let Ok(hash) = B64.decode(hash_b64.as_bytes()) else {
        return false;
    };
    pbkdf2::verify(
        pbkdf2::PBKDF2_HMAC_SHA256,
        NonZeroU32::new(PBKDF2_ITERS).expect("non-zero"),
        &salt,
        password.as_bytes(),
        &hash,
    )
    .is_ok()
}
