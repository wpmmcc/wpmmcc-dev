//! PBKDF2-SHA256 user auth, 5-device session cap, `/v1/me` quotas & DeepLink token payload.

use std::num::NonZeroU32;

use axum::{Json, extract::State, http::HeaderMap, response::IntoResponse};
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
        return Err(CloudError::BadRequest("密码长度至少需要 6 个字符".to_string()));
    }
    let pw_hash = hash_password(&req.password)?;
    let user_id = format!("usr_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let token = format!("wpt_{}", Uuid::new_v4().simple());
    let exp_str = (now + Duration::days(30)).to_rfc3339();

    {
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
            "INSERT INTO users (id, email, password_hash, created_at) VALUES (?1, ?2, ?3, ?4)",
            params![user_id, email, pw_hash, now_str],
        )?;
        tx.execute(
            "INSERT INTO relay_quotas (user_id, included_remaining_bytes, topup_remaining_bytes, total_used_bytes, updated_at)
             VALUES (?1, 0, 0, 0, ?2)",
            params![user_id, now_str],
        )?;
        tx.execute(
            "INSERT INTO sessions (token, user_id, device_id, created_at, expires_at) VALUES (?1, ?2, ?3, ?4, ?5)",
            params![token, user_id, req.device_id.trim(), now_str, exp_str],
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

    let (user_id, stored_hash): (String, String) = {
        let conn = state.db.conn.lock().expect("db lock");
        conn.query_row(
            "SELECT id, password_hash FROM users WHERE email = ?1",
            params![email],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?
        .ok_or_else(|| CloudError::Unauthorized("邮箱或密码错误".to_string()))?
    };

    if !verify_password(&req.password, &stored_hash) {
        return Err(CloudError::Unauthorized("邮箱或密码错误".to_string()));
    }

    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp_str = (now + Duration::days(30)).to_rfc3339();
    let token = format!("wpt_{}", Uuid::new_v4().simple());

    {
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
    }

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
    let authed = authenticate_required(&state, &headers)?;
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
    let remaining_bytes = included_bytes.saturating_add(topup_bytes);
    let bytes_per_gb = 1_073_741_824.0_f64;

    Ok(Json(serde_json::json!({
        "ok": true,
        "user_id": authed.user_id,
        "email": authed.email,
        "is_paid_member": is_paid,
        "membership_expires_at": membership_expires_at,
        "published_templates_count": tpl_count,
        "published_templates_limit": MAX_PUBLISHED_TEMPLATES,
        "shared_projects_count": shr_count,
        "shared_projects_limit": MAX_SHARED_PROJECTS_PER_USER,
        "max_members_per_project": MAX_MEMBERS_PER_SHARED_PROJECT,
        "relay_included_bytes": included_bytes,
        "relay_topup_bytes": topup_bytes,
        "relay_remaining_bytes": remaining_bytes,
        "relay_total_used_bytes": used_bytes,
        "relay_included_gb": included_bytes as f64 / bytes_per_gb,
        "relay_topup_gb": topup_bytes as f64 / bytes_per_gb,
        "relay_remaining_gb": remaining_bytes as f64 / bytes_per_gb,
        "relay_max_mbps": (MAX_RELAY_BPS / 1_000_000) as u32
    })))
}

pub fn authenticate_optional(state: &CloudState, headers: &HeaderMap) -> Option<AuthedUser> {
    let raw = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())?;
    let token = raw.strip_prefix("Bearer ")?.trim();
    if token.is_empty() {
        return None;
    }
    let now = Utc::now().to_rfc3339();
    let conn = state.db.conn.lock().expect("db lock");
    conn.query_row(
        "SELECT u.id, u.email
         FROM sessions s
         JOIN users u ON u.id = s.user_id
         WHERE s.token = ?1 AND s.expires_at > ?2",
        params![token, now],
        |r| {
            Ok(AuthedUser {
                user_id: r.get(0)?,
                email: r.get(1)?,
            })
        },
    )
    .optional()
    .ok()
    .flatten()
}

pub fn authenticate_required(
    state: &CloudState,
    headers: &HeaderMap,
) -> Result<AuthedUser, CloudError> {
    authenticate_optional(state, headers)
        .ok_or_else(|| CloudError::Unauthorized("需要有效的登录 Bearer Token".to_string()))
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

fn normalize_email(raw: &str) -> Result<String, CloudError> {
    let clean = raw.trim().to_ascii_lowercase();
    if clean.len() < 3 || !clean.contains('@') {
        return Err(CloudError::BadRequest(format!("邮箱格式无效: {raw}")));
    }
    Ok(clean)
}

fn hash_password(password: &str) -> Result<String, CloudError> {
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

fn verify_password(password: &str, stored: &str) -> bool {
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
