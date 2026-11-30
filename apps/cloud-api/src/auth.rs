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
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        };
        if status == "system" {
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if !verify_password(&req.password, &stored_hash) {
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        }
        if status == "banned" {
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
            .ok_or_else(|| CloudError::Unauthorized("邮箱或密码错误".to_string()))?
        };

        if status == "system" {
            return Err(CloudError::Unauthorized("系统保留账号禁止登录".to_string()));
        }
        if !verify_password(&req.password, &stored_hash) {
            return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
        }
        if status == "banned" {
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
