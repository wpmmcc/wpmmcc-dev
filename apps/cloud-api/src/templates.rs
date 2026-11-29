//! Cloud template registry (max 100 per paid member), 10,000+ ACL grants, invite codes, webhooks & signed CDN download.

use std::fs;

use axum::{
    Json,
    body::Bytes,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState, auth,
    db::{MAX_PUBLISHED_TEMPLATES, count_user_published_templates, is_user_active_paid_member},
    sign_hmac_b64, verify_hmac_b64,
};

#[derive(Debug, Serialize)]
pub struct TemplateCatalogItem {
    pub id: String,
    pub owner_user_id: String,
    pub slug: String,
    pub name: String,
    pub profile: String,
    pub visibility: String,
    pub latest_version: String,
    pub status: String,
    pub description: String,
    pub created_at: String,
}

#[derive(Debug, Deserialize)]
pub struct PublishTemplateReq {
    pub slug: String,
    pub name: String,
    pub profile: String,
    pub visibility: String,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub tplpkg_b64: String,
}

#[derive(Debug, Deserialize)]
pub struct CsvGrantsReq {
    pub csv_text: String,
}

#[derive(Debug, Deserialize)]
pub struct CreateInviteCodeReq {
    #[serde(default = "default_max_uses")]
    pub max_uses: i64,
    pub code: Option<String>,
}

fn default_max_uses() -> i64 {
    10_000
}

#[derive(Debug, Deserialize)]
pub struct RedeemCodeReq {
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct WebhookGrantPayload {
    pub grantee_email_or_id: String,
}

#[derive(Debug, Deserialize)]
pub struct CdnQuery {
    pub exp: i64,
    pub sig: String,
}

pub async fn list_templates(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_optional(&state, &headers);
    let conn = state.db.conn.lock().expect("db lock");

    let mut out = Vec::new();
    if let Some(user) = authed {
        let mut stmt = conn.prepare(
            "SELECT DISTINCT t.id, t.owner_user_id, t.slug, t.name, t.profile, t.visibility, t.latest_version, t.status, t.description, t.created_at
             FROM templates t
             LEFT JOIN template_grants g ON g.template_id = t.id AND g.grantee_user_id = ?1 AND g.revoked_at IS NULL
             WHERE t.status = 'active'
               AND (t.visibility = 'free_public' OR t.owner_user_id = ?1 OR g.grantee_user_id IS NOT NULL)
             ORDER BY t.created_at DESC",
        )?;
        let rows = stmt.query_map(params![user.user_id], map_template_row)?;
        for r in rows {
            out.push(r?);
        }
    } else {
        let mut stmt = conn.prepare(
            "SELECT id, owner_user_id, slug, name, profile, visibility, latest_version, status, description, created_at
             FROM templates
             WHERE status = 'active' AND visibility = 'free_public'
             ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], map_template_row)?;
        for r in rows {
            out.push(r?);
        }
    }

    Ok(Json(serde_json::json!({ "ok": true, "templates": out })))
}

pub async fn publish_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<PublishTemplateReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    if !matches!(req.visibility.as_str(), "free_public" | "designated_paid") {
        return Err(CloudError::BadRequest(
            "visibility 仅支持 free_public 或 designated_paid".to_string(),
        ));
    }
    if req.slug.trim().is_empty() || req.name.trim().is_empty() || req.version.trim().is_empty() {
        return Err(CloudError::BadRequest("模板 slug/名称/版本不能为空".to_string()));
    }

    let pkg_bytes = B64
        .decode(req.tplpkg_b64.as_bytes())
        .map_err(|e| CloudError::BadRequest(format!("tplpkg_b64 Base64 解码失败: {e}")))?;
    if pkg_bytes.is_empty() || pkg_bytes.len() > 25 * 1024 * 1024 {
        return Err(CloudError::BadRequest("模板包体积须在 1B~25MB 之间".to_string()));
    }

    let tpl_id = format!("tpl_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let obj_key = format!("templates/{tpl_id}.tplpkg");
    let stored_ref = state.object_store.put_object(&obj_key, &pkg_bytes).await?;
    let pkg_sha = blake3::hash(&pkg_bytes).to_hex().to_string();
    let now = Utc::now().to_rfc3339();

    {
        let conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, &authed.user_id)? {
            let _ = fs::remove_file(state.storage_dir.join(&obj_key));
            return Err(CloudError::ForbiddenQuota(
                "仅限 $15/年 有效付费会员发布云端模板".to_string(),
            ));
        }
        let cur_count = count_user_published_templates(&conn, &authed.user_id)?;
        if cur_count >= MAX_PUBLISHED_TEMPLATES {
            let _ = fs::remove_file(state.storage_dir.join(&obj_key));
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
            )));
        }
        conn.execute(
            "INSERT INTO templates (id, owner_user_id, slug, name, profile, visibility, latest_version, status, file_path, package_sha256, description, created_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'active', ?8, ?9, ?10, ?11)",
            params![
                tpl_id,
                authed.user_id,
                req.slug.trim(),
                req.name.trim(),
                req.profile.trim(),
                req.visibility,
                req.version.trim(),
                stored_ref,
                pkg_sha,
                req.description.trim(),
                now
            ],
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "visibility": req.visibility,
        "latest_version": req.version.trim(),
        "package_sha256": pkg_sha
    })))
}

pub async fn grant_csv(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<CsvGrantsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let mut conn = state.db.conn.lock().expect("db lock");
    ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;

    let now = Utc::now().to_rfc3339();
    let tx = conn.transaction()?;

    let mut granted_count = 0u32;
    let mut skipped_unregistered = 0u32;
    let mut skipped_unpaid = 0u32;

    for raw_line in req.csv_text.lines() {
        let token = raw_line
            .split([',', ';'])
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches('"');
        if token.is_empty()
            || token.eq_ignore_ascii_case("email")
            || token.eq_ignore_ascii_case("user_id")
        {
            continue;
        }
        let target_uid: Option<String> = if token.contains('@') {
            tx.query_row(
                "SELECT id FROM users WHERE email = ?1",
                params![token.to_ascii_lowercase()],
                |r| r.get(0),
            )
            .optional()?
        } else {
            tx.query_row(
                "SELECT id FROM users WHERE id = ?1",
                params![token],
                |r| r.get(0),
            )
            .optional()?
        };

        let Some(uid) = target_uid else {
            skipped_unregistered = skipped_unregistered.saturating_add(1);
            continue;
        };
        if !is_user_active_paid_member(&tx, &uid)? {
            skipped_unpaid = skipped_unpaid.saturating_add(1);
            continue;
        }

        tx.execute(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES (?1, ?2, 'csv_batch', ?3, NULL)
             ON CONFLICT(template_id, grantee_user_id) DO UPDATE SET
               grant_source = 'csv_batch',
               granted_at = excluded.granted_at,
               revoked_at = NULL",
            params![tpl_id, uid, now],
        )?;
        granted_count = granted_count.saturating_add(1);
    }

    tx.commit()?;
    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "granted_count": granted_count,
        "skipped_unregistered": skipped_unregistered,
        "skipped_unpaid": skipped_unpaid
    })))
}

pub async fn create_invite_code(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<CreateInviteCodeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let conn = state.db.conn.lock().expect("db lock");
    ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;

    let raw_code = req
        .code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| format!("INV-{}", Uuid::new_v4().simple().to_string()[..10].to_uppercase()));
    let code_hash = blake3::hash(raw_code.trim().as_bytes()).to_hex().to_string();
    let max_uses = req.max_uses.max(1);
    let now = Utc::now();
    let exp = (now + Duration::days(180)).to_rfc3339();

    conn.execute(
        "INSERT INTO template_invite_codes (code_hash, template_id, max_uses, used_count, expires_at, created_at)
         VALUES (?1, ?2, ?3, 0, ?4, ?5)",
        params![code_hash, tpl_id, max_uses, exp, now.to_rfc3339()],
    )?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "invite_code": raw_code.trim(),
        "max_uses": max_uses
    })))
}

pub async fn redeem_invite_code(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<RedeemCodeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers)?;
    let code_hash = blake3::hash(req.code.trim().as_bytes()).to_hex().to_string();
    let now = Utc::now().to_rfc3339();

    let mut conn = state.db.conn.lock().expect("db lock");
    if !is_user_active_paid_member(&conn, &authed.user_id)? {
        return Err(CloudError::ForbiddenQuota(
            "使用受邀兑换码领取指定模板权限前，请先开通 $15/年 付费会员".to_string(),
        ));
    }

    let tx = conn.transaction()?;
    let row: Option<(String, i64, i64, Option<String>)> = tx
        .query_row(
            "SELECT template_id, max_uses, used_count, expires_at FROM template_invite_codes WHERE code_hash = ?1",
            params![code_hash],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
        )
        .optional()?;
    let Some((tpl_id, max_uses, used_count, exp)) = row else {
        return Err(CloudError::NotFound("兑换码无效".to_string()));
    };
    if exp.as_ref().is_some_and(|e| e < &now) {
        return Err(CloudError::BadRequest("兑换码已过期".to_string()));
    }
    if used_count >= max_uses {
        return Err(CloudError::ForbiddenQuota("兑换码领取人数已满".to_string()));
    }

    tx.execute(
        "UPDATE template_invite_codes SET used_count = used_count + 1 WHERE code_hash = ?1",
        params![code_hash],
    )?;
    tx.execute(
        "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
         VALUES (?1, ?2, 'invite_code', ?3, NULL)
         ON CONFLICT(template_id, grantee_user_id) DO UPDATE SET
           grant_source = 'invite_code',
           granted_at = excluded.granted_at,
           revoked_at = NULL",
        params![tpl_id, authed.user_id, now],
    )?;
    tx.commit()?;

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id
    })))
}

pub async fn grant_webhook(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let sig = headers
        .get("X-Grant-Signature")
        .and_then(|v| v.to_str().ok())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Grant-Signature 签名".to_string()))?;
    if !verify_hmac_b64(&state.billing_hmac_secret, &body, sig) {
        return Err(CloudError::Unauthorized("Webhook 授权验签失败".to_string()));
    }

    let payload: WebhookGrantPayload = serde_json::from_slice(&body)?;
    let target = payload.grantee_email_or_id.trim();
    let now = Utc::now().to_rfc3339();

    let conn = state.db.conn.lock().expect("db lock");
    let uid: String = conn
        .query_row(
            "SELECT id FROM users WHERE email = ?1 OR id = ?2",
            params![target.to_ascii_lowercase(), target],
            |r| r.get(0),
        )
        .optional()?
        .ok_or_else(|| CloudError::NotFound("目标用户未注册".to_string()))?;

    if !is_user_active_paid_member(&conn, &uid)? {
        return Err(CloudError::ForbiddenQuota("被授权用户须为有效付费会员".to_string()));
    }
    conn.execute(
        "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
         VALUES (?1, ?2, 'webhook', ?3, NULL)
         ON CONFLICT(template_id, grantee_user_id) DO UPDATE SET
           grant_source = 'webhook',
           granted_at = excluded.granted_at,
           revoked_at = NULL",
        params![tpl_id, uid, now],
    )?;

    Ok(Json(serde_json::json!({ "ok": true, "grantee_user_id": uid })))
}

pub async fn acquire_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_optional(&state, &headers);
    let conn = state.db.conn.lock().expect("db lock");

    let row: Option<(String, String, String, String, String)> = conn
        .query_row(
            "SELECT owner_user_id, visibility, latest_version, status, package_sha256
             FROM templates WHERE id = ?1",
            params![tpl_id],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?)),
        )
        .optional()?;
    let Some((owner_id, visibility, version, status, pkg_sha)) = row else {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    };
    if status != "active" {
        return Err(CloudError::ForbiddenQuota("该模板已被平台下架或暂停分发".to_string()));
    }

    if visibility != "free_public" {
        let user = authed.ok_or_else(|| {
            CloudError::Unauthorized("付费/指定用户模板需登录后验证会员及授权资格".to_string())
        })?;
        if !is_user_active_paid_member(&conn, &user.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅限有效付费会员获取该指定模板".to_string(),
            ));
        }
        if owner_id != user.user_id {
            let granted: Option<i64> = conn
                .query_row(
                    "SELECT 1 FROM template_grants WHERE template_id = ?1 AND grantee_user_id = ?2 AND revoked_at IS NULL",
                    params![tpl_id, user.user_id],
                    |r| r.get(0),
                )
                .optional()?;
            if granted.is_none() {
                return Err(CloudError::ForbiddenQuota("当前账号未获得该指定模板授权".to_string()));
            }
        }
    }

    let exp = (Utc::now() + Duration::minutes(5)).timestamp();
    let msg = format!("{tpl_id}|{version}|{exp}");
    let sig_b64 = sign_hmac_b64(&state.cdn_hmac_secret, msg.as_bytes());
    let sig_url = base64_url_encode(sig_b64.as_bytes());
    let local_url = format!("/v1/cdn/templates/{tpl_id}/{version}?exp={exp}&sig={sig_url}");
    let download_url = state
        .object_store
        .presign_get_url(&format!("templates/{tpl_id}.tplpkg"), 300, local_url);

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "version": version,
        "package_sha256": pkg_sha,
        "expires_at": exp,
        "download_url": download_url
    })))
}

pub async fn cdn_download(
    State(state): State<CloudState>,
    AxumPath((tpl_id, version)): AxumPath<(String, String)>,
    Query(q): Query<CdnQuery>,
) -> Result<Response, CloudError> {
    if Utc::now().timestamp() > q.exp {
        return Err(CloudError::Unauthorized("签名下载链接已过期".to_string()));
    }
    let sig_std = base64_url_decode(&q.sig)
        .ok_or_else(|| CloudError::Unauthorized("下载签名编码无效".to_string()))?;
    let sig_str = std::str::from_utf8(&sig_std)
        .map_err(|_| CloudError::Unauthorized("下载签名无效".to_string()))?;
    let msg = format!("{tpl_id}|{version}|{}", q.exp);
    if !verify_hmac_b64(&state.cdn_hmac_secret, msg.as_bytes(), sig_str) {
        return Err(CloudError::Unauthorized("CDN 签名校验失败".to_string()));
    }

    let file_path: String = {
        let conn = state.db.conn.lock().expect("db lock");
        let row: Option<(String, String)> = conn
            .query_row(
                "SELECT status, file_path FROM templates WHERE id = ?1 AND latest_version = ?2",
                params![tpl_id, version],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((status, path)) = row else {
            return Err(CloudError::NotFound("模板版本不存在".to_string()));
        };
        if status != "active" {
            return Err(CloudError::ForbiddenQuota("模板已暂停分发".to_string()));
        }
        path
    };

    let bytes = fs::read(&file_path)?;
    Ok((
        StatusCode::OK,
        [(axum::http::header::CONTENT_TYPE, "application/zstd")],
        bytes,
    )
        .into_response())
}

pub async fn admin_suspend_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let secret = headers
        .get("X-Admin-Secret")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    if secret != state.admin_secret {
        return Err(CloudError::Unauthorized("管理员密钥无效".to_string()));
    }
    let conn = state.db.conn.lock().expect("db lock");
    let changed = conn.execute(
        "UPDATE templates SET status = 'suspended' WHERE id = ?1",
        params![tpl_id],
    )?;
    if changed == 0 {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    }
    Ok(Json(serde_json::json!({ "ok": true, "template_id": tpl_id, "status": "suspended" })))
}

fn ensure_template_owner(
    conn: &rusqlite::Connection,
    tpl_id: &str,
    user_id: &str,
) -> Result<(), CloudError> {
    let owner: Option<String> = conn
        .query_row(
            "SELECT owner_user_id FROM templates WHERE id = ?1 AND status != 'deleted'",
            params![tpl_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(o) = owner else {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    };
    if o != user_id {
        return Err(CloudError::Unauthorized("仅模板发布者可执行授权操作".to_string()));
    }
    Ok(())
}

fn map_template_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<TemplateCatalogItem> {
    Ok(TemplateCatalogItem {
        id: row.get(0)?,
        owner_user_id: row.get(1)?,
        slug: row.get(2)?,
        name: row.get(3)?,
        profile: row.get(4)?,
        visibility: row.get(5)?,
        latest_version: row.get(6)?,
        status: row.get(7)?,
        description: row.get(8)?,
        created_at: row.get(9)?,
    })
}

fn base64_url_encode(input: &[u8]) -> String {
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(input)
}

fn base64_url_decode(input: &str) -> Option<Vec<u8>> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input.as_bytes())
        .ok()
}
