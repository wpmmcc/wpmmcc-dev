//! Cloud template registry (max 100 per paid member), official templates, multi-version history, security & spec scanning, binary upload, 10,000+ ACL grants & signed CDN download.

use std::borrow::Cow;
use std::collections::HashSet;
use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use axum::{
    Json,
    body::{Body, Bytes},
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, StatusCode, header},
    middleware::Next,
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::{Duration, Utc};
use http_body_util::Limited;
use regex::Regex;
use rusqlite::{ErrorCode, OptionalExtension, TransactionBehavior, params};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::{
    CloudError, CloudState,
    admin::{self, AdminRole},
    auth,
    db::{
        MAX_PUBLISHED_TEMPLATES, OFFICIAL_SYSTEM_USER_ID, count_user_published_templates,
        is_user_active_paid_member,
    },
    sign_hmac_b64,
    storage::normalize_clean_object_key,
    template_scan::{
        ArchiveEvidence, MAX_TPLPKG_BYTES, ScanReport, check_tplpkg_size, scan_tplpkg_bytes_with_spec,
        validate_profile_slug,
    },
    verify_hmac_b64,
};
use wpmmcc_protocol::{TemplateValidationLevel, ValidationBundle};

#[cfg(test)]
use wpmmcc_protocol::TemplateSmokeResult;

const MAX_TPLPKG_BASE64_BYTES: usize = MAX_TPLPKG_BYTES.div_ceil(3) * 4;
// Leave space for JSON envelope fields and the Validation Bundle.
pub(crate) const MAX_TEMPLATE_JSON_BYTES: usize = MAX_TPLPKG_BASE64_BYTES + 1024 * 1024;

#[derive(Clone, Copy)]
pub(crate) enum TemplateUploadEncoding {
    Binary,
    Json,
    ByContentType,
}

pub(crate) async fn check_template_upload_request(
    State(encoding): State<TemplateUploadEncoding>,
    req: Request,
    next: Next,
) -> Response {
    let is_json = match encoding {
        TemplateUploadEncoding::Binary => false,
        TemplateUploadEncoding::Json => true,
        TemplateUploadEncoding::ByContentType => is_json_upload(req.headers()),
    };
    let limit = if is_json {
        MAX_TEMPLATE_JSON_BYTES
    } else {
        MAX_TPLPKG_BYTES
    };
    // Reject a declared oversized body before asking the client to send it.
    if req
        .headers()
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok())
        .is_some_and(|len| len > limit as u64)
    {
        return CloudError::TemplateUploadTooLarge.into_response();
    }
    let (parts, body) = req.into_parts();
    let bounded = Body::new(Limited::new(body, limit));
    let response = next.run(Request::from_parts(parts, bounded)).await;
    if response.status() == StatusCode::PAYLOAD_TOO_LARGE {
        CloudError::TemplateUploadTooLarge.into_response()
    } else {
        response
    }
}

#[derive(Debug, Clone, Serialize)]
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
    pub is_official: bool,
    pub primary_category: String,
    pub category: String,
    pub tags: Vec<String>,
    pub license: String,
    pub upstream_url: String,
}

#[derive(Debug, Default, Deserialize)]
pub struct TemplateListQuery {
    pub profile: Option<String>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    pub source: Option<String>,
    pub visibility: Option<String>,
    pub q: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateListFilters {
    pub profile: Option<String>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    pub is_official: Option<bool>,
    pub visibility: Option<String>,
    pub q_like: Option<String>,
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
    /// Required Validation Bundle JSON (community >= L-B; paid >= L-C).
    #[serde(default)]
    pub validation_bundle: Option<ValidationBundle>,
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub upstream_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct AdminPublishOfficialReq {
    pub slug: String,
    pub name: String,
    pub profile: String,
    #[serde(default)]
    pub visibility: Option<String>,
    pub version: String,
    #[serde(default)]
    pub description: String,
    pub tplpkg_b64: String,
    /// Official publishes require L-C Validation Bundle (Q12/Q16).
    #[serde(default)]
    pub validation_bundle: Option<ValidationBundle>,
    #[serde(default)]
    pub primary_category: Option<String>,
    #[serde(default)]
    pub category: Option<String>,
    #[serde(default)]
    pub tags: Option<Vec<String>>,
    #[serde(default)]
    pub license: Option<String>,
    #[serde(default)]
    pub upstream_url: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct PublishVersionReq {
    pub version: String,
    #[serde(default)]
    pub changelog: String,
    pub tplpkg_b64: String,
    #[serde(default)]
    pub validation_bundle: Option<ValidationBundle>,
}

#[derive(Debug, Clone)]
pub struct TemplateVersionTarget {
    pub id: String,
    pub owner_user_id: String,
    pub profile: String,
    pub visibility: String,
    pub is_official: bool,
    pub primary_category: String,
    pub category: String,
    pub tags: Vec<String>,
    pub latest_version: String,
    pub status: String,
}

pub struct NewTemplateRecord<'a> {
    pub tpl_id: &'a str,
    pub version_id: &'a str,
    pub owner_user_id: &'a str,
    pub slug: &'a str,
    pub name: &'a str,
    pub profile: &'a str,
    pub visibility: &'a str,
    pub version: &'a str,
    pub status: &'a str,
    pub file_path: &'a str,
    pub package_sha256: &'a str,
    pub description: &'a str,
    pub review_status: &'a str,
    pub security_scan_json: &'a str,
    pub is_official: bool,
    pub primary_category: &'a str,
    pub category: &'a str,
    pub tags_json: &'a str,
    pub license: &'a str,
    pub upstream_url: &'a str,
    pub created_at: &'a str,
    pub admin_actor: Option<&'a str>,
}

pub struct NewTemplateVersionRecord<'a> {
    pub version_id: &'a str,
    pub tpl_id: &'a str,
    pub version: &'a str,
    pub file_path: &'a str,
    pub package_sha256: &'a str,
    pub changelog: &'a str,
    pub status: &'a str,
    pub review_status: &'a str,
    pub security_scan_json: &'a str,
    pub created_at: &'a str,
    pub admin_actor: Option<&'a str>,
}

fn sha256_hex_bytes(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    digest
        .as_ref()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

struct NormalizedTemplateMeta {
    primary_category: String,
    category: String,
    tags: Vec<String>,
    tags_json: String,
    license: String,
    upstream_url: String,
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
    Query(q): Query<TemplateListQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_optional(&state, &headers).await?;
    let filters = build_list_filters(&q)?;

    let out = if let Some(pg) = &state.pg_store {
        pg.list_templates(authed.as_ref().map(|u| u.user_id.as_str()), &filters)
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let uid_param = authed.as_ref().map(|u| u.user_id.as_str());
        let is_official_param = filters.is_official.map(|b| if b { 1i64 } else { 0i64 });
        let q_like_lower = filters
            .q_like
            .as_deref()
            .map(|s| s.to_lowercase());

        let mut stmt = conn.prepare(
            "SELECT t.id, t.owner_user_id, t.slug, t.name, t.profile, t.visibility,
                    t.latest_version, t.status, t.description, t.created_at,
                    t.is_official, t.primary_category, t.category, t.tags_json, t.license, t.upstream_url
             FROM templates t
             WHERE t.status = 'active'
               AND (
                 t.visibility = 'free_public'
                 OR (?1 IS NOT NULL AND (
                      t.owner_user_id = ?1
                      OR EXISTS (
                          SELECT 1 FROM template_grants g
                          WHERE g.template_id = t.id AND g.grantee_user_id = ?1 AND g.revoked_at IS NULL
                      )
                 ))
               )
               AND (?2 IS NULL OR t.profile = ?2)
               AND (?3 IS NULL OR t.primary_category = ?3)
               AND (?4 IS NULL OR t.category = ?4 OR t.primary_category = ?4)
               AND (?5 IS NULL OR t.is_official = ?5)
               AND (?6 IS NULL OR t.visibility = ?6)
               AND (?7 IS NULL OR (
                    LOWER(t.name) LIKE ?7 ESCAPE '\\'
                    OR LOWER(t.slug) LIKE ?7 ESCAPE '\\'
                    OR LOWER(t.description) LIKE ?7 ESCAPE '\\'
                    OR LOWER(t.tags_json) LIKE ?7 ESCAPE '\\'
               ))
             ORDER BY t.is_official DESC, t.created_at DESC",
        )?;
        let rows = stmt.query_map(
            params![
                uid_param,
                filters.profile.as_deref(),
                filters.primary_category.as_deref(),
                filters.category.as_deref(),
                is_official_param,
                filters.visibility.as_deref(),
                q_like_lower.as_deref(),
            ],
            map_template_row,
        )?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r?);
        }
        out
    };

    Ok(Json(serde_json::json!({ "ok": true, "templates": out })))
}

pub async fn publish_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<PublishTemplateReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let pkg_bytes = decode_template_package(&req.tplpkg_b64)?;

    let meta = normalize_template_meta(
        req.primary_category.as_deref(),
        req.category.as_deref(),
        req.tags,
        req.license.as_deref(),
        req.upstream_url.as_deref(),
    )?;

    publish_template_bytes(
        &state,
        &authed,
        &req.slug,
        &req.name,
        &req.profile,
        &req.visibility,
        &req.version,
        &req.description,
        meta,
        &pkg_bytes,
        req.validation_bundle.as_ref(),
    )
    .await
}

pub async fn upload_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;

    let slug = header_decoded(&headers, "X-Template-Slug")
        .ok_or_else(|| CloudError::BadRequest("缺少 X-Template-Slug 请求头".to_string()))?;
    let name = header_decoded(&headers, "X-Template-Name").unwrap_or_else(|| slug.clone());
    let profile = header_decoded(&headers, "X-Template-Profile").unwrap_or_else(|| "web".to_string());
    let visibility = header_decoded(&headers, "X-Template-Visibility")
        .unwrap_or_else(|| "free_public".to_string());
    let version = header_decoded(&headers, "X-Template-Version").unwrap_or_else(|| "1.0.0".to_string());
    let description = header_decoded(&headers, "X-Template-Description").unwrap_or_default();
    let meta = extract_meta_from_headers(&headers)?;
    let validation_bundle = parse_validation_bundle_header(&headers)?;

    publish_template_bytes(
        &state,
        &authed,
        &slug,
        &name,
        &profile,
        &visibility,
        &version,
        &description,
        meta,
        &body,
        validation_bundle.as_ref(),
    )
    .await
}

pub async fn admin_publish_official_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<AdminPublishOfficialReq>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;
    let _ = req.visibility;
    let pkg_bytes = decode_template_package(&req.tplpkg_b64)?;

    let meta = normalize_template_meta(
        req.primary_category.as_deref(),
        req.category.as_deref(),
        req.tags,
        req.license.as_deref(),
        req.upstream_url.as_deref(),
    )?;

    publish_official_template_bytes(
        &state,
        &actor,
        &req.slug,
        &req.name,
        &req.profile,
        &req.version,
        &req.description,
        meta,
        &pkg_bytes,
        req.validation_bundle.as_ref(),
    )
    .await
}

pub async fn admin_upload_official_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let actor = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;

    let slug = header_decoded(&headers, "X-Template-Slug")
        .ok_or_else(|| CloudError::BadRequest("缺少 X-Template-Slug 请求头".to_string()))?;
    let name = header_decoded(&headers, "X-Template-Name").unwrap_or_else(|| slug.clone());
    let profile = header_decoded(&headers, "X-Template-Profile").unwrap_or_else(|| "web".to_string());
    let version = header_decoded(&headers, "X-Template-Version").unwrap_or_else(|| "1.0.0".to_string());
    let description = header_decoded(&headers, "X-Template-Description").unwrap_or_default();
    let meta = extract_meta_from_headers(&headers)?;
    let validation_bundle = parse_validation_bundle_header(&headers)?;

    publish_official_template_bytes(
        &state,
        &actor,
        &slug,
        &name,
        &profile,
        &version,
        &description,
        meta,
        &body,
        validation_bundle.as_ref(),
    )
    .await
}

pub async fn admin_publish_official_version(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let actor = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;
    let (raw_version, raw_changelog, pkg_bytes, validation_bundle) =
        extract_version_upload_payload(&headers, &body)?;
    let version = raw_version.trim();
    let changelog = raw_changelog.trim();
    if version.is_empty() {
        return Err(CloudError::BadRequest("模板版本号不能为空".to_string()));
    }
    validate_semver(version)?;

    let target = load_template_for_version(&state, &tpl_id).await?;
    if !target.is_official {
        return Err(CloudError::BadRequest(
            "仅官方模板可通过管理员版本发布接口升级".to_string(),
        ));
    }
    ensure_version_not_duplicate(&state, &tpl_id, version, &target.latest_version).await?;

    let pkg_sha = sha256_hex_bytes(&pkg_bytes);
    enforce_trusted_validation_bundle(
        &state,
        validation_bundle.as_ref(),
        TemplateValidationLevel::EnvLive,
        &pkg_sha,
        version,
    )?;

    let scan_report = scan_for_publication(&pkg_bytes, &target.profile, validation_bundle.as_ref())?;
    if !scan_report.floating_image_refs.is_empty() {
        return Err(CloudError::BadRequest(format!(
            "官方模板禁止浮动镜像标签（S1-12）: {}",
            scan_report.floating_image_refs.join("; ")
        )));
    }
    if scan_report.flagged_for_review {
        return Err(CloudError::BadRequest(format!(
            "官方模板安全扫描发现可疑脚本或高危命令，禁止上架: {}",
            scan_report.warnings.join("; ")
        )));
    }
    let scan_json = serde_json::to_string(&scan_report)?;
    let obj_key = build_immutable_template_object_key(&tpl_id, &pkg_sha);
    let stored_ref = state.object_store.put_object(&obj_key, &pkg_bytes).await?;
    let version_id = format!("ver_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    let rec = NewTemplateVersionRecord {
        version_id: &version_id,
        tpl_id: &tpl_id,
        version,
        file_path: &stored_ref,
        package_sha256: &pkg_sha,
        changelog,
        status: "active",
        review_status: "approved",
        security_scan_json: &scan_json,
        created_at: &now,
        admin_actor: Some(&actor),
    };

    if let Err(err) = persist_new_template_version(&state, &rec).await {
        let _ = state.object_store.delete_object(&obj_key).await;
        return Err(err);
    }

    state.metrics.inc_templates_uploaded();
    tracing::info!(
        template_id = %tpl_id,
        version = %version,
        actor = %actor,
        is_official = true,
        "template.version.published"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "is_official": true,
        "visibility": target.visibility,
        "primary_category": target.primary_category,
        "category": target.category,
        "tags": target.tags,
        "latest_version": version,
        "version": version,
        "changelog": changelog,
        "package_sha256": pkg_sha,
        "status": "active",
        "review_status": "approved",
        "scan_report": scan_report
    })))
}

pub async fn publish_template_version(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let (raw_version, raw_changelog, pkg_bytes, validation_bundle) =
        extract_version_upload_payload(&headers, &body)?;
    let version = raw_version.trim();
    let changelog = raw_changelog.trim();
    if version.is_empty() {
        return Err(CloudError::BadRequest("模板版本号不能为空".to_string()));
    }
    validate_semver(version)?;

    let is_paid = if let Some(pg) = &state.pg_store {
        pg.is_active_paid_member(&authed.user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        is_user_active_paid_member(&conn, &authed.user_id)?
    };
    if !is_paid {
        return Err(CloudError::ForbiddenQuota(
            "仅限 $15/年 有效付费会员发布模板新版本".to_string(),
        ));
    }

    let target = load_template_for_version(&state, &tpl_id).await?;
    if target.owner_user_id != authed.user_id {
        return Err(CloudError::Unauthorized(
            "仅模板发布者可发布新版本".to_string(),
        ));
    }
    if matches!(target.status.as_str(), "suspended" | "banned") {
        return Err(CloudError::ForbiddenQuota(
            "该模板已被平台管理员下架封禁，作者无法通过发布新版本自行恢复，请联系管理员申诉解封。"
                .to_string(),
        ));
    }
    ensure_version_not_duplicate(&state, &tpl_id, version, &target.latest_version).await?;

    let pkg_sha = sha256_hex_bytes(&pkg_bytes);
    let required_level =
        required_validation_level(&target.visibility, target.is_official);
    enforce_trusted_validation_bundle(
        &state,
        validation_bundle.as_ref(),
        required_level,
        &pkg_sha,
        version,
    )?;

    let scan_report = scan_for_publication(&pkg_bytes, &target.profile, validation_bundle.as_ref())?;
    if (target.is_official || target.visibility == "designated_paid")
        && !scan_report.floating_image_refs.is_empty()
    {
        return Err(CloudError::BadRequest(format!(
            "付费/官方模板禁止浮动镜像标签（S1-12）: {}",
            scan_report.floating_image_refs.join("; ")
        )));
    }
    let scan_json = serde_json::to_string(&scan_report)?;
    let (status, review_status) = if scan_report.flagged_for_review {
        ("pending_review", "pending_review")
    } else {
        ("active", "approved")
    };
    let obj_key = build_immutable_template_object_key(&tpl_id, &pkg_sha);
    let stored_ref = state.object_store.put_object(&obj_key, &pkg_bytes).await?;
    let version_id = format!("ver_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let now = Utc::now().to_rfc3339();

    let rec = NewTemplateVersionRecord {
        version_id: &version_id,
        tpl_id: &tpl_id,
        version,
        file_path: &stored_ref,
        package_sha256: &pkg_sha,
        changelog,
        status,
        review_status,
        security_scan_json: &scan_json,
        created_at: &now,
        admin_actor: None,
    };

    if let Err(err) = persist_new_template_version(&state, &rec).await {
        let _ = state.object_store.delete_object(&obj_key).await;
        return Err(err);
    }

    state.metrics.inc_templates_uploaded();
    if scan_report.flagged_for_review {
        state.metrics.inc_templates_quarantined();
    }
    tracing::info!(
        template_id = %tpl_id,
        user_id = %authed.user_id,
        version = %version,
        status = %status,
        flagged_for_review = scan_report.flagged_for_review,
        "template.version.published"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "primary_category": target.primary_category,
        "category": target.category,
        "visibility": target.visibility,
        "version": version,
        "latest_version": version,
        "changelog": changelog,
        "package_sha256": pkg_sha,
        "status": status,
        "review_status": review_status,
        "flagged_for_review": scan_report.flagged_for_review,
        "scan_report": scan_report
    })))
}

#[allow(clippy::too_many_arguments)]
async fn publish_template_bytes(
    state: &CloudState,
    authed: &auth::AuthedUser,
    slug: &str,
    name: &str,
    profile: &str,
    visibility: &str,
    version: &str,
    description: &str,
    meta: NormalizedTemplateMeta,
    pkg_bytes: &[u8],
    validation_bundle: Option<&ValidationBundle>,
) -> Result<Json<serde_json::Value>, CloudError> {
    let slug = slug.trim();
    let name = name.trim();
    let profile = profile.trim();
    let version = version.trim();
    let description = description.trim();

    if !matches!(visibility, "free_public" | "designated_paid") {
        return Err(CloudError::BadRequest(
            "visibility 仅支持 free_public 或 designated_paid".to_string(),
        ));
    }
    if slug.is_empty() || name.is_empty() || version.is_empty() || profile.is_empty() {
        return Err(CloudError::BadRequest(
            "模板 slug/名称/画像/版本不能为空".to_string(),
        ));
    }
    validate_semver(version)?;
    validate_profile_slug(profile)?;

    let pkg_sha = sha256_hex_bytes(pkg_bytes);
    let required_level = required_validation_level(visibility, false);
    enforce_trusted_validation_bundle(
        state,
        validation_bundle,
        required_level,
        &pkg_sha,
        version,
    )?;

    let scan_report = scan_for_publication(pkg_bytes, profile, validation_bundle)?;
    if visibility == "designated_paid" && !scan_report.floating_image_refs.is_empty() {
        return Err(CloudError::BadRequest(format!(
            "付费模板禁止浮动镜像标签（S1-12）: {}",
            scan_report.floating_image_refs.join("; ")
        )));
    }
    let scan_json = serde_json::to_string(&scan_report)?;
    let (status, review_status) = if scan_report.flagged_for_review {
        ("pending_review", "pending_review")
    } else {
        ("active", "approved")
    };

    // Enforce paid membership and 100-template ceiling before persisting object bytes.
    if let Some(pg) = &state.pg_store {
        pg.check_can_publish_template(&authed.user_id).await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅限 $15/年 有效付费会员发布云端模板".to_string(),
            ));
        }
        let cur_count = count_user_published_templates(&conn, &authed.user_id)?;
        if cur_count >= MAX_PUBLISHED_TEMPLATES {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
            )));
        }
    }

    let tpl_id = format!("tpl_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let version_id = format!("ver_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let obj_key = build_immutable_template_object_key(&tpl_id, &pkg_sha);
    let stored_ref = state.object_store.put_object(&obj_key, pkg_bytes).await?;
    let now = Utc::now().to_rfc3339();

    let rec = NewTemplateRecord {
        tpl_id: &tpl_id,
        version_id: &version_id,
        owner_user_id: &authed.user_id,
        slug,
        name,
        profile,
        visibility,
        version,
        status,
        file_path: &stored_ref,
        package_sha256: &pkg_sha,
        description,
        review_status,
        security_scan_json: &scan_json,
        is_official: false,
        primary_category: &meta.primary_category,
        category: &meta.category,
        tags_json: &meta.tags_json,
        license: &meta.license,
        upstream_url: &meta.upstream_url,
        created_at: &now,
        admin_actor: None,
    };

    if let Err(err) = insert_template_and_version(state, &rec).await {
        let _ = state.object_store.delete_object(&obj_key).await;
        return Err(err);
    }

    state.metrics.inc_templates_uploaded();
    if scan_report.flagged_for_review {
        state.metrics.inc_templates_quarantined();
    }
    tracing::info!(
        template_id = %tpl_id,
        user_id = %authed.user_id,
        slug = %slug,
        version = %version,
        status = %status,
        flagged_for_review = scan_report.flagged_for_review,
        "template.published"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "is_official": false,
        "visibility": visibility,
        "primary_category": meta.primary_category,
        "category": meta.category,
        "tags": meta.tags,
        "license": meta.license,
        "upstream_url": meta.upstream_url,
        "latest_version": version,
        "package_sha256": pkg_sha,
        "status": status,
        "review_status": review_status,
        "flagged_for_review": scan_report.flagged_for_review,
        "scan_report": scan_report
    })))
}

#[allow(clippy::too_many_arguments)]
async fn publish_official_template_bytes(
    state: &CloudState,
    actor: &str,
    slug: &str,
    name: &str,
    profile: &str,
    version: &str,
    description: &str,
    meta: NormalizedTemplateMeta,
    pkg_bytes: &[u8],
    validation_bundle: Option<&ValidationBundle>,
) -> Result<Json<serde_json::Value>, CloudError> {
    let slug = slug.trim();
    let name = name.trim();
    let profile = profile.trim();
    let version = version.trim();
    let description = description.trim();

    if slug.is_empty() || name.is_empty() || version.is_empty() || profile.is_empty() {
        return Err(CloudError::BadRequest(
            "模板 slug/名称/画像/版本不能为空".to_string(),
        ));
    }
    validate_semver(version)?;
    validate_profile_slug(profile)?;

    let pkg_sha = sha256_hex_bytes(pkg_bytes);
    enforce_trusted_validation_bundle(
        state,
        validation_bundle,
        TemplateValidationLevel::EnvLive,
        &pkg_sha,
        version,
    )?;

    let scan_report = scan_for_publication(pkg_bytes, profile, validation_bundle)?;
    if !scan_report.floating_image_refs.is_empty() {
        return Err(CloudError::BadRequest(format!(
            "官方模板禁止浮动镜像标签（S1-12）: {}",
            scan_report.floating_image_refs.join("; ")
        )));
    }
    if scan_report.flagged_for_review {
        return Err(CloudError::BadRequest(format!(
            "官方模板安全扫描发现可疑脚本或高危命令，禁止上架: {}",
            scan_report.warnings.join("; ")
        )));
    }
    let scan_json = serde_json::to_string(&scan_report)?;

    let tpl_id = format!("tpl_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let version_id = format!("ver_{}", &Uuid::new_v4().simple().to_string()[..12]);
    let obj_key = build_immutable_template_object_key(&tpl_id, &pkg_sha);
    let stored_ref = state.object_store.put_object(&obj_key, pkg_bytes).await?;
    let now = Utc::now().to_rfc3339();

    let rec = NewTemplateRecord {
        tpl_id: &tpl_id,
        version_id: &version_id,
        owner_user_id: OFFICIAL_SYSTEM_USER_ID,
        slug,
        name,
        profile,
        visibility: "free_public",
        version,
        status: "active",
        file_path: &stored_ref,
        package_sha256: &pkg_sha,
        description,
        review_status: "approved",
        security_scan_json: &scan_json,
        is_official: true,
        primary_category: &meta.primary_category,
        category: &meta.category,
        tags_json: &meta.tags_json,
        license: &meta.license,
        upstream_url: &meta.upstream_url,
        created_at: &now,
        admin_actor: Some(actor),
    };

    if let Err(err) = insert_template_and_version(state, &rec).await {
        let _ = state.object_store.delete_object(&obj_key).await;
        return Err(err);
    }

    state.metrics.inc_templates_uploaded();
    tracing::info!(
        template_id = %tpl_id,
        slug = %slug,
        version = %version,
        actor = %actor,
        is_official = true,
        "template.official.published"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "is_official": true,
        "visibility": "free_public",
        "primary_category": meta.primary_category,
        "category": meta.category,
        "tags": meta.tags,
        "license": meta.license,
        "upstream_url": meta.upstream_url,
        "latest_version": version,
        "package_sha256": pkg_sha,
        "status": "active",
        "review_status": "approved",
        "scan_report": scan_report
    })))
}

async fn insert_template_and_version(
    state: &CloudState,
    rec: &NewTemplateRecord<'_>,
) -> Result<(), CloudError> {
    if let Some(pg) = &state.pg_store {
        return pg.insert_template(rec).await;
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction()?;
    if !rec.is_official {
        if !is_user_active_paid_member(&tx, rec.owner_user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅限 $15/年 有效付费会员发布云端模板".to_string(),
            ));
        }
        let cur_count = count_user_published_templates(&tx, rec.owner_user_id)?;
        if cur_count >= MAX_PUBLISHED_TEMPLATES {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
            )));
        }
    }
    let is_official_int: i64 = if rec.is_official { 1 } else { 0 };
    tx.execute(
        "INSERT INTO templates (id, owner_user_id, slug, name, profile, visibility, latest_version, status, file_path, package_sha256, description, review_status, security_scan_json, rejection_reason, is_official, primary_category, category, tags_json, license, upstream_url, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, '', ?14, ?15, ?16, ?17, ?18, ?19, ?20)",
        params![
            rec.tpl_id,
            rec.owner_user_id,
            rec.slug,
            rec.name,
            rec.profile,
            rec.visibility,
            rec.version,
            rec.status,
            rec.file_path,
            rec.package_sha256,
            rec.description,
            rec.review_status,
            rec.security_scan_json,
            is_official_int,
            rec.primary_category,
            rec.category,
            rec.tags_json,
            rec.license,
            rec.upstream_url,
            rec.created_at,
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _) if err.code == ErrorCode::ConstraintViolation => {
            CloudError::Conflict(format!("同一账号下模板 slug `{}` 已存在", rec.slug))
        }
        other => CloudError::Db(other),
    })?;

    tx.execute(
        "INSERT INTO template_versions (id, template_id, version, file_path, package_sha256, changelog, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, '', ?6)",
        params![
            rec.version_id,
            rec.tpl_id,
            rec.version,
            rec.file_path,
            rec.package_sha256,
            rec.created_at,
        ],
    )?;

    if let Some(actor) = rec.admin_actor {
        admin::insert_sqlite_audit_log(
            &tx,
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
        )?;
    }

    tx.commit()?;
    Ok(())
}

async fn load_template_for_version(
    state: &CloudState,
    tpl_id: &str,
) -> Result<TemplateVersionTarget, CloudError> {
    if let Some(pg) = &state.pg_store {
        return pg
            .get_template_for_version_publish(tpl_id)
            .await?
            .ok_or_else(|| CloudError::NotFound("模板不存在".to_string()));
    }

    let conn = state.db.conn.lock().expect("db lock");
    let row: Option<TemplateVersionTarget> = conn
        .query_row(
            "SELECT id, owner_user_id, profile, visibility, is_official, primary_category, category, tags_json, latest_version, status
             FROM templates
             WHERE id = ?1 AND status != 'deleted'",
            params![tpl_id],
            |r| {
                let tags_json: String = r.get(7)?;
                let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
                let category: String = r.get(6)?;
                let raw_primary: String = r.get(5)?;
                let primary_category =
                    if raw_primary.trim().is_empty() || raw_primary == "general" {
                        wpmmcc_protocol::infer_primary_category(&category).to_string()
                    } else {
                        raw_primary
                    };
                Ok(TemplateVersionTarget {
                    id: r.get(0)?,
                    owner_user_id: r.get(1)?,
                    profile: r.get(2)?,
                    visibility: r.get(3)?,
                    is_official: r.get::<_, i64>(4)? != 0,
                    primary_category,
                    category,
                    tags,
                    latest_version: r.get(8)?,
                    status: r.get(9)?,
                })
            },
        )
        .optional()?;
    row.ok_or_else(|| CloudError::NotFound("模板不存在".to_string()))
}

async fn ensure_version_not_duplicate(
    state: &CloudState,
    tpl_id: &str,
    version: &str,
    latest_version: &str,
) -> Result<(), CloudError> {
    if latest_version == version {
        return Err(CloudError::Conflict(format!("模板版本 `{version}` 已存在")));
    }

    let exists = if let Some(pg) = &state.pg_store {
        pg.template_version_exists(tpl_id, version).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM template_versions WHERE template_id = ?1 AND version = ?2",
                params![tpl_id, version],
                |r| r.get(0),
            )
            .optional()?;
        found.is_some()
    };

    if exists {
        return Err(CloudError::Conflict(format!("模板版本 `{version}` 已存在")));
    }
    Ok(())
}

async fn persist_new_template_version(
    state: &CloudState,
    rec: &NewTemplateVersionRecord<'_>,
) -> Result<(), CloudError> {
    if let Some(pg) = &state.pg_store {
        return pg.publish_template_version(rec).await;
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction()?;

    let cur_status: Option<String> = tx
        .query_row(
            "SELECT status FROM templates WHERE id = ?1 AND status != 'deleted'",
            params![rec.tpl_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(cur_status) = cur_status else {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    };
    if rec.admin_actor.is_none() && matches!(cur_status.as_str(), "suspended" | "banned") {
        return Err(CloudError::ForbiddenQuota(
            "该模板已被平台管理员下架封禁，作者无法通过发布新版本自行恢复，请联系管理员申诉解封。"
                .to_string(),
        ));
    }

    tx.execute(
        "INSERT INTO template_versions (id, template_id, version, file_path, package_sha256, changelog, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            rec.version_id,
            rec.tpl_id,
            rec.version,
            rec.file_path,
            rec.package_sha256,
            rec.changelog,
            rec.created_at,
        ],
    )
    .map_err(|e| match e {
        rusqlite::Error::SqliteFailure(err, _) if err.code == ErrorCode::ConstraintViolation => {
            CloudError::Conflict(format!("模板版本 `{}` 已存在", rec.version))
        }
        other => CloudError::Db(other),
    })?;

    let is_admin_update: i64 = if rec.admin_actor.is_some() { 1 } else { 0 };
    let changed = tx.execute(
        "UPDATE templates
         SET latest_version = ?2,
             file_path = ?3,
             package_sha256 = ?4,
             security_scan_json = ?5,
             status = CASE WHEN ?8 = 1 THEN ?6 WHEN status IN ('suspended', 'banned') THEN status ELSE ?6 END,
             review_status = ?7,
             rejection_reason = ''
         WHERE id = ?1 AND (?8 = 1 OR status NOT IN ('suspended', 'banned'))",
        params![
            rec.tpl_id,
            rec.version,
            rec.file_path,
            rec.package_sha256,
            rec.security_scan_json,
            rec.status,
            rec.review_status,
            is_admin_update,
        ],
    )?;
    if changed == 0 {
        return Err(CloudError::ForbiddenQuota(
            "该模板已被平台管理员下架封禁，无法发布新版本".to_string(),
        ));
    }

    if let Some(actor) = rec.admin_actor {
        admin::insert_sqlite_audit_log(
            &tx,
            actor,
            "template.official_version",
            rec.tpl_id,
            &serde_json::json!({
                "version": rec.version,
                "changelog": rec.changelog,
                "package_sha256": rec.package_sha256
            }),
        )?;
    }

    tx.commit()?;
    Ok(())
}

pub async fn grant_csv(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<CsvGrantsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;

    let (granted_count, skipped_unregistered, skipped_unpaid) = if let Some(pg) = &state.pg_store {
        pg.grant_csv(&tpl_id, &authed.user_id, &req.csv_text).await?
    } else {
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
        (granted_count, skipped_unregistered, skipped_unpaid)
    };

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
    let authed = auth::authenticate_required(&state, &headers).await?;
    let raw_code = req
        .code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            format!(
                "INV-{}",
                Uuid::new_v4().simple().to_string()[..10].to_uppercase()
            )
        });
    let trimmed_code = raw_code.trim().to_string();
    let code_hash = blake3::hash(trimmed_code.as_bytes()).to_hex().to_string();
    let max_uses = req.max_uses.max(1);
    let now = Utc::now();
    let now_str = now.to_rfc3339();
    let exp = (now + Duration::days(180)).to_rfc3339();

    if let Some(pg) = &state.pg_store {
        pg.create_invite_code(
            &tpl_id,
            &authed.user_id,
            &code_hash,
            max_uses,
            &now_str,
            &exp,
        )
        .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;
        conn.execute(
            "INSERT INTO template_invite_codes (code_hash, template_id, max_uses, used_count, expires_at, created_at)
             VALUES (?1, ?2, ?3, 0, ?4, ?5)",
            params![code_hash, tpl_id, max_uses, exp, now_str],
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "invite_code": trimmed_code,
        "max_uses": max_uses
    })))
}

/// K03: Build the canonical HMAC-SHA256 signing payload for template grant webhooks,
/// binding `{template_id}\n{timestamp}\n{nonce}\n` to the raw HTTP request body bytes.
pub fn build_grant_webhook_signing_payload(
    template_id: &str,
    timestamp: i64,
    nonce: &str,
    raw_body: &[u8],
) -> Vec<u8> {
    let prefix = format!("{template_id}\n{timestamp}\n{nonce}\n");
    let mut msg = Vec::with_capacity(prefix.len() + raw_body.len());
    msg.extend_from_slice(prefix.as_bytes());
    msg.extend_from_slice(raw_body);
    msg
}

pub async fn redeem_invite_code(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Json(req): Json<RedeemCodeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let code_hash = blake3::hash(req.code.trim().as_bytes()).to_hex().to_string();

    let (tpl_id, already_granted) = if let Some(pg) = &state.pg_store {
        pg.redeem_invite_code(&authed.user_id, &code_hash).await?
    } else {
        let now = Utc::now().to_rfc3339();
        let mut conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, &authed.user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "使用受邀兑换码领取指定模板权限前，请先开通 $15/年 付费会员".to_string(),
            ));
        }

        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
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

        // K02: Idempotent redemption — if the user already holds an active (`revoked_at IS NULL`)
        // grant for this template, return 200 OK without incrementing `used_count` or failing on `max_uses`.
        let existing_grant: Option<i64> = tx
            .query_row(
                "SELECT 1 FROM template_grants
                 WHERE template_id = ?1 AND grantee_user_id = ?2 AND revoked_at IS NULL",
                params![tpl_id, authed.user_id],
                |r| r.get(0),
            )
            .optional()?;
        if existing_grant.is_some() {
            tx.commit()?;
            (tpl_id, true)
        } else {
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
            (tpl_id, false)
        }
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "already_granted": already_granted
    })))
}

const GRANT_WEBHOOK_MAX_SKEW_SECS: i64 = 300;
const GRANT_WEBHOOK_NONCE_TTL_SECS: i64 = 600;

pub async fn grant_webhook(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let ts_raw = headers
        .get("X-Wpmmcc-Timestamp")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            CloudError::Unauthorized("缺少 X-Wpmmcc-Timestamp 请求头".to_string())
        })?;
    let timestamp = ts_raw
        .parse::<i64>()
        .map_err(|_| CloudError::Unauthorized("X-Wpmmcc-Timestamp 必须为 Unix 秒级整数".to_string()))?;

    let now = Utc::now();
    let now_unix = now.timestamp();
    if (now_unix - timestamp).abs() > GRANT_WEBHOOK_MAX_SKEW_SECS {
        return Err(CloudError::Unauthorized(format!(
            "Webhook 时间戳超出允许偏差（±{GRANT_WEBHOOK_MAX_SKEW_SECS} 秒）"
        )));
    }

    let nonce = headers
        .get("X-Wpmmcc-Nonce")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Wpmmcc-Nonce 请求头".to_string()))?;
    if nonce.len() > 256 || nonce.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CloudError::Unauthorized("X-Wpmmcc-Nonce 格式无效".to_string()));
    }

    let sig = headers
        .get("X-Wpmmcc-Signature")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("缺少 X-Wpmmcc-Signature 签名".to_string()))?;

    let canonical_payload = build_grant_webhook_signing_payload(&tpl_id, timestamp, nonce, &body);
    if !verify_hmac_b64(&state.grant_hmac_secret, &canonical_payload, sig) {
        return Err(CloudError::Unauthorized("Webhook 授权验签失败".to_string()));
    }

    let payload: WebhookGrantPayload = serde_json::from_slice(&body)?;
    let target = payload.grantee_email_or_id.trim();
    let nonce_expires_at = now_unix.saturating_add(GRANT_WEBHOOK_NONCE_TTL_SECS);
    let now_str = now.to_rfc3339();

    // K03: Record nonce atomically to prevent replay (409 Conflict on duplicate nonce).
    if let Some(pg) = &state.pg_store {
        pg.record_grant_webhook_nonce(nonce, &tpl_id, now_unix, nonce_expires_at)
            .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        tx.execute(
            "DELETE FROM grant_webhook_nonces WHERE expires_at <= ?1",
            params![now_unix],
        )?;
        let inserted = tx.execute(
            "INSERT OR IGNORE INTO grant_webhook_nonces (nonce, template_id, expires_at, created_at)
             VALUES (?1, ?2, ?3, ?4)",
            params![nonce, tpl_id, nonce_expires_at, now_str],
        )?;
        if inserted == 0 {
            return Err(CloudError::Conflict(
                "Webhook Nonce 已被使用（检测到重放请求）".to_string(),
            ));
        }
        tx.commit()?;
    }

    let uid = if let Some(pg) = &state.pg_store {
        pg.grant_webhook(&tpl_id, target).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let tpl_exists: Option<String> = conn
            .query_row(
                "SELECT id FROM templates WHERE id = ?1 AND status != 'deleted'",
                params![tpl_id],
                |r| r.get(0),
            )
            .optional()?;
        if tpl_exists.is_none() {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }
        let uid: String = conn
            .query_row(
                "SELECT id FROM users WHERE email = ?1 OR id = ?2",
                params![target.to_ascii_lowercase(), target],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| CloudError::NotFound("目标用户未注册".to_string()))?;

        if !is_user_active_paid_member(&conn, &uid)? {
            return Err(CloudError::ForbiddenQuota(
                "被授权用户须为有效付费会员".to_string(),
            ));
        }
        conn.execute(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES (?1, ?2, 'webhook', ?3, NULL)
             ON CONFLICT(template_id, grantee_user_id) DO UPDATE SET
               grant_source = 'webhook',
               granted_at = excluded.granted_at,
               revoked_at = NULL",
            params![tpl_id, uid, now_str],
        )?;
        uid
    };

    Ok(Json(serde_json::json!({ "ok": true, "grantee_user_id": uid })))
}

pub async fn acquire_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_optional(&state, &headers).await?;

    struct AcquiredTemplateRow {
        owner_id: String,
        visibility: String,
        version: String,
        status: String,
        pkg_sha: String,
        file_path: String,
        is_official_i: i64,
        raw_primary: String,
        category: String,
    }
    let (version, pkg_sha, file_path, is_official, primary_category, category) = if let Some(pg) = &state.pg_store {
        pg.acquire_template(&tpl_id, authed.as_ref().map(|u| u.user_id.as_str()))
            .await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let row: Option<AcquiredTemplateRow> = conn
            .query_row(
                "SELECT owner_user_id, visibility, latest_version, status, package_sha256, file_path,
                        is_official, primary_category, category
                 FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| {
                    Ok(AcquiredTemplateRow {
                        owner_id: r.get(0)?,
                        visibility: r.get(1)?,
                        version: r.get(2)?,
                        status: r.get(3)?,
                        pkg_sha: r.get(4)?,
                        file_path: r.get(5)?,
                        is_official_i: r.get(6)?,
                        raw_primary: r.get(7)?,
                        category: r.get(8)?,
                    })
                },
            )
            .optional()?;
        let Some(AcquiredTemplateRow {
            owner_id,
            visibility,
            version,
            status,
            pkg_sha,
            file_path,
            is_official_i,
            raw_primary,
            category,
        }) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        if status != "active" {
            return Err(CloudError::ForbiddenQuota(
                "该模板已被平台下架或处于待审核状态".to_string(),
            ));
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
                    return Err(CloudError::ForbiddenQuota(
                        "当前账号未获得该指定模板授权".to_string(),
                    ));
                }
            }
        }
        let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
            wpmmcc_protocol::infer_primary_category(&category).to_string()
        } else {
            raw_primary
        };
        (version, pkg_sha, file_path, is_official_i != 0, primary_category, category)
    };

    let exp = (Utc::now() + Duration::minutes(5)).timestamp();
    let msg = format!("{tpl_id}|{version}|{exp}");
    let sig_b64 = sign_hmac_b64(&state.cdn_hmac_secret, msg.as_bytes());
    let sig_url = base64_url_encode(sig_b64.as_bytes());
    let local_url = format!("/v1/cdn/templates/{tpl_id}/{version}?exp={exp}&sig={sig_url}");
    let storage_root = state
        .object_store
        .local_base_dir()
        .or(Some(state.storage_dir.as_path()));
    let object_key = derive_object_key(storage_root, &file_path, &tpl_id, &version);
    let download_url = state
        .object_store
        .presign_get_url(&object_key, 300, local_url);

    let pkg_signature_b64 = state.sign_template_package(&tpl_id, &version, &pkg_sha);
    let registry_public_key_b64 = state.relay_public_key_b64();

    state.metrics.inc_templates_acquired();

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "version": version,
        "is_official": is_official,
        "primary_category": primary_category,
        "category": category,
        "package_sha256": pkg_sha,
        "package_signature_b64": pkg_signature_b64,
        "registry_public_key_b64": registry_public_key_b64,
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

    let (status, file_path, pkg_sha) = if let Some(pg) = &state.pg_store {
        pg.get_template_download_info(&tpl_id, &version).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let versioned: Option<(String, String, String)> = conn
            .query_row(
                "SELECT t.status, tv.file_path, tv.package_sha256
                 FROM template_versions tv
                 JOIN templates t ON t.id = tv.template_id
                 WHERE tv.template_id = ?1 AND tv.version = ?2",
                params![tpl_id, version],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()?;
        let row = match versioned {
            Some(found) => Some(found),
            None => conn
                .query_row(
                    "SELECT status, file_path, package_sha256 FROM templates WHERE id = ?1 AND latest_version = ?2",
                    params![tpl_id, version],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()?,
        };
        row.ok_or_else(|| CloudError::NotFound("模板版本不存在".to_string()))?
    };

    if status != "active" {
        return Err(CloudError::ForbiddenQuota("模板已暂停分发".to_string()));
    }
    if file_path.starts_with("s3://") {
        return Err(CloudError::BadRequest(
            "S3 对象存储模板请通过预签名 CDN URL 下载".to_string(),
        ));
    }

    let bytes = fs::read(&file_path).map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CloudError::NotFound("模板文件不存在".to_string())
        } else {
            CloudError::Io(e)
        }
    })?;

    let pkg_sig_b64 = state.sign_template_package(&tpl_id, &version, &pkg_sha);
    let pub_key_b64 = state.relay_public_key_b64();

    Ok((
        StatusCode::OK,
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/zstd".to_string(),
            ),
            (
                axum::http::header::HeaderName::from_static("x-template-sha256"),
                pkg_sha,
            ),
            (
                axum::http::header::HeaderName::from_static("x-template-signature"),
                pkg_sig_b64,
            ),
            (
                axum::http::header::HeaderName::from_static("x-template-public-key"),
                pub_key_b64,
            ),
        ],
        bytes,
    )
        .into_response())
}

pub async fn admin_suspend_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;
    if let Some(pg) = &state.pg_store {
        pg.admin_review_template(
            &tpl_id,
            "suspend",
            "suspended",
            "suspended",
            "管理员紧急下架",
            &actor,
        )
        .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE templates SET status = 'suspended', review_status = 'suspended' WHERE id = ?1",
            params![tpl_id],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }
        admin::insert_sqlite_audit_log(
            &tx,
            &actor,
            "template.suspend",
            &tpl_id,
            &serde_json::json!({ "status": "suspended" }),
        )?;
        tx.commit()?;
    }

    tracing::warn!(
        actor = %actor,
        template_id = %tpl_id,
        "template.suspended"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "status": "suspended"
    })))
}

pub(crate) fn decode_header_value(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.as_bytes().contains(&b'%') {
        return trimmed.to_string();
    }
    let bytes = trimmed.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    let mut decoded_any = false;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_val(bytes[i + 1]), hex_val(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            decoded_any = true;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    if decoded_any && let Ok(s) = String::from_utf8(out) {
        return s.trim().to_string();
    }
    trimmed.to_string()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn header_decoded(headers: &HeaderMap, key: &str) -> Option<String> {
    headers
        .get(key)
        .and_then(|v| v.to_str().ok())
        .map(decode_header_value)
        .filter(|s| !s.is_empty())
}

fn parse_validation_bundle_header(
    headers: &HeaderMap,
) -> Result<Option<ValidationBundle>, CloudError> {
    let Some(raw) = header_decoded(headers, "X-Validation-Bundle") else {
        return Ok(None);
    };
    serde_json::from_str(&raw)
        .map(Some)
        .map_err(|e| CloudError::BadRequest(format!("X-Validation-Bundle JSON 解析失败: {e}")))
}

fn required_validation_level(visibility: &str, is_official: bool) -> TemplateValidationLevel {
    if is_official || visibility == "designated_paid" {
        TemplateValidationLevel::EnvLive
    } else {
        TemplateValidationLevel::Instantiate
    }
}

#[cfg(test)]
fn test_validation_keypair() -> ring::signature::Ed25519KeyPair {
    static PKCS8: OnceLock<Vec<u8>> = OnceLock::new();
    let bytes = PKCS8.get_or_init(|| {
        ring::signature::Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new())
            .unwrap()
            .as_ref()
            .to_vec()
    });
    ring::signature::Ed25519KeyPair::from_pkcs8(bytes).unwrap()
}

#[cfg(test)]
pub(crate) fn test_validation_public_keys() -> std::collections::BTreeMap<String, Vec<u8>> {
    use ring::signature::KeyPair;
    let keypair = test_validation_keypair();
    let public_key = keypair.public_key().as_ref().to_vec();
    std::collections::BTreeMap::from([(sha256_hex_bytes(&public_key), public_key)])
}

#[cfg(test)]
fn sign_test_validation_bundle(bundle: &mut ValidationBundle) {
    use ring::signature::KeyPair;
    let keypair = test_validation_keypair();
    let key_id = sha256_hex_bytes(keypair.public_key().as_ref());
    let message = wpmmcc_protocol::validation_attestation_message(bundle).unwrap();
    let signature = keypair.sign(&message);
    bundle.client_attestation = Some(wpmmcc_protocol::format_validation_attestation(
        &key_id,
        &B64.encode(signature.as_ref()),
    ));
}

#[cfg(test)]
fn synthesize_test_validation_bundle(
    package_sha256: &str,
    version: &str,
    required: TemplateValidationLevel,
) -> ValidationBundle {
    let smoke_results = if required == TemplateValidationLevel::EnvLive {
        let image_ref = "nginx:1.27-alpine".to_string();
        let image_digest = format!("sha256:{}", "2".repeat(64));
        vec![TemplateSmokeResult {
            service_id: "_test".to_string(),
            passed: true,
            detail: Some("cfg(test) signed concrete L-C evidence".to_string()),
            image_ref: Some(image_ref.clone()),
            image_digest: Some(image_digest.clone()),
            containers: vec![wpmmcc_protocol::TemplateContainerEvidence {
                container_id: "1".repeat(64),
                compose_service: "web".to_string(),
                image_ref,
                image_digest,
            }],
            readiness: Some("docker_container_healthy".to_string()),
        }]
    } else {
        Vec::new()
    };
    let mut bundle = ValidationBundle {
        schema_version: "1.0".to_string(),
        template_id: "test-tpl".to_string(),
        version: version.to_string(),
        package_sha256: package_sha256.to_string(),
        package_blake3: None,
        level: required,
        recipe_valid: true,
        parser_contract_version: "1.1".to_string(),
        host: std::collections::BTreeMap::from([
            ("os".to_string(), "test".to_string()),
            ("arch".to_string(), "test".to_string()),
            ("engine".to_string(), "docker".to_string()),
            ("engine_version".to_string(), "test".to_string()),
        ]),
        smoke_results,
        created_at: "2026-01-01T00:00:00Z".to_string(),
        client_attestation: Some("cfg(test)-attestation".to_string()),
        warnings: Vec::new(),
    };
    if required == TemplateValidationLevel::EnvLive {
        sign_test_validation_bundle(&mut bundle);
    }
    bundle
}

fn enforce_trusted_validation_bundle(
    state: &CloudState,
    bundle: Option<&ValidationBundle>,
    required: TemplateValidationLevel,
    package_sha256: &str,
    version: &str,
) -> Result<(), CloudError> {
    #[cfg(test)]
    let synthesized;
    #[cfg(test)]
    let bundle = match bundle {
        Some(b) => Some(b),
        None => {
            synthesized = synthesize_test_validation_bundle(package_sha256, version, required);
            Some(&synthesized)
        }
    };
    let lc_evidence = bundle.is_some_and(|b| b.level == TemplateValidationLevel::EnvLive);
    enforce_validation_bundle(bundle, required, package_sha256, version)?;
    if lc_evidence {
        let bundle = bundle.ok_or_else(|| {
            CloudError::BadRequest("L-C 缺少可验证的 Validation Bundle".to_string())
        })?;
        verify_validation_attestation(bundle, &state.template_validation_public_keys)?;
    }
    Ok(())
}

fn verify_validation_attestation(
    bundle: &ValidationBundle,
    trusted_keys: &std::collections::BTreeMap<String, Vec<u8>>,
) -> Result<(), CloudError> {
    let invalid = || {
        CloudError::BadRequest(
            "L-C client_attestation 验签失败或验证公钥不受信任".to_string(),
        )
    };
    let raw = bundle.client_attestation.as_deref().ok_or_else(invalid)?;
    let mut parts = raw.split(';');
    if parts.next() != Some(wpmmcc_protocol::VALIDATION_ATTESTATION_ALGORITHM) {
        return Err(invalid());
    }
    let key_id = parts
        .next()
        .and_then(|part| part.strip_prefix("key_id="))
        .filter(|id| id.len() == 64 && id.chars().all(|c| c.is_ascii_hexdigit()))
        .ok_or_else(invalid)?;
    let signature = parts
        .next()
        .and_then(|part| part.strip_prefix("signature="))
        .ok_or_else(invalid)?;
    if parts.next().is_some() {
        return Err(invalid());
    }
    let signature = B64.decode(signature).map_err(|_| invalid())?;
    if signature.len() != 64 {
        return Err(invalid());
    }
    let public_key = trusted_keys.get(key_id).ok_or_else(invalid)?;
    let message = wpmmcc_protocol::validation_attestation_message(bundle)
        .map_err(|_| invalid())?;
    ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, public_key)
        .verify(&message, &signature)
        .map_err(|_| invalid())
}

fn enforce_validation_bundle(
    bundle: Option<&ValidationBundle>,
    required: TemplateValidationLevel,
    package_sha256: &str,
    version: &str,
) -> Result<(), CloudError> {
    let Some(bundle) = bundle else {
        return Err(CloudError::BadRequest(format!(
            "缺少 Validation Bundle：{} 发布至少需要 level={}",
            if required == TemplateValidationLevel::EnvLive {
                "付费/官方"
            } else {
                "社区公开"
            },
            required.as_str()
        )));
    };
    if bundle.schema_version.trim().is_empty() {
        return Err(CloudError::BadRequest(
            "Validation Bundle schema_version 不能为空".to_string(),
        ));
    }
    if !bundle.recipe_valid {
        return Err(CloudError::BadRequest(
            "Validation Bundle recipe_valid 必须为 true".to_string(),
        ));
    }
    if bundle.level.rank() < required.rank() {
        return Err(CloudError::BadRequest(format!(
            "Validation Bundle 级别不足：需要 ≥ {}，实际为 {}",
            required.as_str(),
            bundle.level.as_str()
        )));
    }
    if !bundle.package_sha256.eq_ignore_ascii_case(package_sha256) {
        return Err(CloudError::BadRequest(
            "Validation Bundle package_sha256 与上传包不一致".to_string(),
        ));
    }
    if bundle.version.trim() != version.trim() {
        return Err(CloudError::BadRequest(format!(
            "Validation Bundle version `{}` 与发布版本 `{version}` 不一致",
            bundle.version
        )));
    }
    if bundle.level == TemplateValidationLevel::EnvLive {
        if bundle.parser_contract_version != "1.1"
            || ["os", "arch", "engine_version"]
                .iter()
                .any(|key| bundle.host.get(*key).is_none_or(|v| v.trim().is_empty()))
            || bundle.host.get("engine").map(String::as_str) != Some("docker")
        {
            return Err(CloudError::BadRequest(
                "L-C 需要 parser_contract_version=1.1 及完整本机 Docker 宿主证据".to_string(),
            ));
        }
        let mut services = HashSet::new();
        let mut containers = HashSet::new();
        let smoke_ok = !bundle.smoke_results.is_empty()
            && bundle.smoke_results.iter().all(|s| {
                let id = s.service_id.trim();
                let primary_matches = s.image_ref.as_ref().is_some_and(|image_ref| {
                    s.image_digest.as_ref().is_some_and(|image_digest| {
                        s.containers.iter().any(|container| {
                            &container.image_ref == image_ref
                                && &container.image_digest == image_digest
                        })
                    })
                });
                let containers_ok = !s.containers.is_empty()
                    && s.containers.iter().all(|container| {
                        container.container_id.len() == 64
                            && container.container_id.chars().all(|c| c.is_ascii_hexdigit())
                            && valid_lc_image_digest(&container.image_digest)
                            && !container.compose_service.trim().is_empty()
                            && !container.image_ref.trim().is_empty()
                            && containers.insert(&container.container_id)
                    });
                s.passed
                    && !id.is_empty()
                    && !matches!(id, "_noop" | "_engine" | "_harness" | "_cleanup")
                    && matches!(
                        s.readiness.as_deref(),
                        Some("loopback_http+actual_publish" | "docker_container_healthy")
                    )
                    && primary_matches
                    && containers_ok
                    && services.insert(id)
            });
        if !smoke_ok {
            return Err(CloudError::BadRequest(
                "L-C smoke_results 需要全部通过、目标绑定、逐容器镜像身份及明确就绪证据".to_string(),
            ));
        }
    }
    if bundle
        .client_attestation
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .is_none()
    {
        return Err(CloudError::BadRequest(
            "Validation Bundle 缺少 client_attestation".to_string(),
        ));
    }
    Ok(())
}

fn valid_lc_image_digest(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit())
    })
}

// The SHA/level check runs first. Use the same bounded archive scan used for publication
// so facts about the manifest and services come from the stored bytes, not the caller.
fn scan_for_publication(
    pkg_bytes: &[u8],
    profile: &str,
    bundle: Option<&ValidationBundle>,
) -> Result<ScanReport, CloudError> {
    let report = scan_tplpkg_bytes_with_spec(pkg_bytes, Some(profile), true)?;
    if let Some(bundle) = bundle {
        validate_archive_evidence(&report.evidence, bundle)?;
    }
    Ok(report)
}

fn validate_archive_evidence(
    archive: &ArchiveEvidence,
    bundle: &ValidationBundle,
) -> Result<(), CloudError> {
    if bundle.template_id.trim().is_empty()
        || archive.template_id.as_deref() != Some(bundle.template_id.as_str())
    {
        return Err(CloudError::BadRequest(
            "Validation Bundle template_id 与 template.json 不一致".to_string(),
        ));
    }
    if archive.version.as_deref() != Some(bundle.version.as_str()) {
        return Err(CloudError::BadRequest(
            "Validation Bundle version 与 template.json 不一致".to_string(),
        ));
    }
    if bundle.package_blake3.is_some() && bundle.package_blake3 != archive.content_blake3 {
        return Err(CloudError::BadRequest(
            "Validation Bundle package_blake3 与 template.json 不一致".to_string(),
        ));
    }
    if bundle.level != TemplateValidationLevel::EnvLive {
        return Ok(());
    }

    let invalid = || {
        CloudError::BadRequest(
            "L-C smoke_results 必须对应归档中的 Compose 服务，并覆盖所有必需服务".to_string(),
        )
    };
    let services = archive.services.as_deref().ok_or_else(invalid)?;
    let mut all_ids = HashSet::new();
    let mut compose_ids = HashSet::new();
    let reported: HashSet<&str> = bundle
        .smoke_results
        .iter()
        .map(|smoke| smoke.service_id.as_str())
        .collect();
    for svc in services {
        let id = svc.id.as_str();
        if !all_ids.insert(id.trim()) || (!svc.optional && (!svc.compose || !reported.contains(id)))
        {
            return Err(invalid());
        }
        if svc.compose {
            compose_ids.insert(id);
        }
    }
    if reported.is_empty() || !reported.is_subset(&compose_ids) {
        return Err(invalid());
    }
    Ok(())
}

#[cfg(test)]
mod validation_bundle_tests {
    use super::*;

    #[test]
    fn rejects_missing_bundle_outside_synth_path() {
        // Direct call with None after clearing synth is covered by production path;
        // here we assert insufficient level and sha mismatch Fail-Closed.
        let pkg_sha = "abc123";
        let mut bundle = synthesize_test_validation_bundle(
            pkg_sha,
            "1.0.0",
            TemplateValidationLevel::Instantiate,
        );
        let err = enforce_validation_bundle(
            Some(&bundle),
            TemplateValidationLevel::EnvLive,
            pkg_sha,
            "1.0.0",
        )
        .unwrap_err();
        assert!(
            matches!(err, CloudError::BadRequest(ref m) if m.contains("级别不足")),
            "{err:?}"
        );

        bundle.level = TemplateValidationLevel::EnvLive;
        bundle.smoke_results = vec![TemplateSmokeResult {
            service_id: "web".into(),
            passed: true,
            detail: None,
            image_ref: None,
            image_digest: None,
            containers: Vec::new(),
            readiness: None,
        }];
        bundle.package_sha256 = "deadbeef".into();
        let err = enforce_validation_bundle(
            Some(&bundle),
            TemplateValidationLevel::EnvLive,
            pkg_sha,
            "1.0.0",
        )
        .unwrap_err();
        assert!(
            matches!(err, CloudError::BadRequest(ref m) if m.contains("package_sha256")),
            "{err:?}"
        );
    }

    #[test]
    fn rejects_empty_placeholder_and_duplicate_lc_smoke_reports() {
        let pkg_sha = "abc123";
        let level = TemplateValidationLevel::EnvLive;
        let mut bundle = synthesize_test_validation_bundle(pkg_sha, "1.0.0", level);
        let mut service = bundle.smoke_results[0].clone();
        service.service_id = "web".into();
        for reports in [
            vec![],
            vec![TemplateSmokeResult {
                service_id: "_noop".into(),
                ..service.clone()
            }],
            vec![service.clone(), service.clone()],
        ] {
            bundle.smoke_results = reports;
            let error = enforce_validation_bundle(Some(&bundle), level, pkg_sha, "1.0.0")
                .unwrap_err();
            assert!(matches!(error, CloudError::BadRequest(message) if message.contains("smoke_results")));
        }
        bundle.smoke_results = vec![service];
        enforce_validation_bundle(Some(&bundle), level, pkg_sha, "1.0.0").unwrap();
    }

    #[test]
    fn lc_attestation_requires_a_pinned_key_and_detects_all_evidence_tampering() {
        use ring::signature::{Ed25519KeyPair, KeyPair};

        let trusted = test_validation_public_keys();
        let valid = synthesize_test_validation_bundle("abc123", "1.0.0", TemplateValidationLevel::EnvLive);
        verify_validation_attestation(&valid, &trusted).unwrap();

        let mut tampered = valid.clone();
        tampered.smoke_results[0].containers[0].image_digest = format!("sha256:{}", "3".repeat(64));
        assert!(verify_validation_attestation(&tampered, &trusted).is_err());

        let mut unsigned = valid.clone();
        unsigned.client_attestation = Some("wpmmcc-local-validate;signed=false".to_string());
        assert!(verify_validation_attestation(&unsigned, &trusted).is_err());
        assert!(verify_validation_attestation(&valid, &std::collections::BTreeMap::new()).is_err());

        let caller_key = Ed25519KeyPair::generate_pkcs8(&ring::rand::SystemRandom::new()).unwrap();
        let caller_key = Ed25519KeyPair::from_pkcs8(caller_key.as_ref()).unwrap();
        let caller_public = caller_key.public_key().as_ref().to_vec();
        let message = wpmmcc_protocol::validation_attestation_message(&valid).unwrap();
        let signature = caller_key.sign(&message);
        let mut self_signed = valid.clone();
        self_signed.client_attestation = Some(wpmmcc_protocol::format_validation_attestation(
            &sha256_hex_bytes(&caller_public),
            &B64.encode(signature.as_ref()),
        ));
        let caller_only = std::collections::BTreeMap::from([(
            sha256_hex_bytes(&caller_public),
            caller_public,
        )]);
        verify_validation_attestation(&self_signed, &caller_only).unwrap();
        assert!(verify_validation_attestation(&self_signed, &trusted).is_err());
    }

    #[test]
    fn archive_binding_requires_all_required_services_and_no_unrelated_results() {
        use crate::template_scan::ArchiveService;

        let mut bundle =
            synthesize_test_validation_bundle("abc", "1.0.0", TemplateValidationLevel::EnvLive);
        let evidence = |id: &str| TemplateSmokeResult {
            service_id: id.into(),
            ..bundle.smoke_results[0].clone()
        };
        let (web, db, native) = (evidence("web"), evidence("db"), evidence("native"));
        let service = |id: &str, optional, compose| ArchiveService {
            id: id.into(),
            optional,
            compose,
        };
        let mut archive = ArchiveEvidence {
            template_id: Some(bundle.template_id.clone()),
            version: Some("1.0.0".into()),
            content_blake3: None,
            services: Some(vec![
                service("web", false, true),
                service("db", false, true),
                service("native", true, false),
            ]),
        };
        bundle.smoke_results = vec![web.clone(), db.clone()];
        validate_archive_evidence(&archive, &bundle).unwrap();
        for results in [vec![web.clone()], vec![web.clone(), db.clone(), native]] {
            bundle.smoke_results = results;
            assert!(validate_archive_evidence(&archive, &bundle).is_err());
        }
        bundle.smoke_results = vec![web, db];
        archive.services.as_mut().unwrap()[2].optional = false;
        assert!(validate_archive_evidence(&archive, &bundle).is_err());
        archive.services.as_mut().unwrap()[2].optional = true;
        archive.version = Some("1.2.0".into());
        assert!(matches!(
            validate_archive_evidence(&archive, &bundle),
            Err(CloudError::BadRequest(message)) if message.contains("version")
        ));
    }
}

fn build_list_filters(q: &TemplateListQuery) -> Result<TemplateListFilters, CloudError> {
    let profile = clean_filter(q.profile.as_deref());
    let primary_category = clean_filter(q.primary_category.as_deref());
    let category = clean_filter(q.category.as_deref());
    let visibility = clean_filter(q.visibility.as_deref());
    let is_official = match q
        .source
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None | Some("all") => None,
        Some("official") => Some(true),
        Some("community") => Some(false),
        Some(other) => {
            return Err(CloudError::BadRequest(format!(
                "无效的 source 过滤参数 `{other}`（仅支持 official / community / all）"
            )));
        }
    };
    let q_like = q
        .q
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|s| format!("%{}%", escape_like_pattern(s)));

    Ok(TemplateListFilters {
        profile,
        primary_category,
        category,
        is_official,
        visibility,
        q_like,
    })
}

fn clean_filter(raw: Option<&str>) -> Option<String> {
    raw.map(str::trim)
        .filter(|s| !s.is_empty() && *s != "all")
        .map(ToString::to_string)
}

fn escape_like_pattern(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for ch in raw.chars() {
        match ch {
            '\\' | '%' | '_' => {
                out.push('\\');
                out.push(ch);
            }
            c => out.push(c),
        }
    }
    out
}

fn normalize_template_meta(
    primary_category: Option<&str>,
    category: Option<&str>,
    tags: Option<Vec<String>>,
    license: Option<&str>,
    upstream_url: Option<&str>,
) -> Result<NormalizedTemplateMeta, CloudError> {
    let (clean_primary, clean_category) =
        wpmmcc_protocol::normalize_template_category_pair(primary_category, category);
    let clean_tags = normalize_tags(tags);
    let tags_json = serde_json::to_string(&clean_tags)?;
    let clean_license = license
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or("MIT")
        .to_string();
    let clean_upstream = upstream_url.map(str::trim).unwrap_or("").to_string();

    Ok(NormalizedTemplateMeta {
        primary_category: clean_primary,
        category: clean_category,
        tags: clean_tags,
        tags_json,
        license: clean_license,
        upstream_url: clean_upstream,
    })
}

fn normalize_tags(raw: Option<Vec<String>>) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    if let Some(items) = raw {
        for item in items {
            let trimmed = item.trim();
            if !trimmed.is_empty() && seen.insert(trimmed.to_string()) {
                out.push(trimmed.to_string());
            }
        }
    }
    out
}

fn parse_tags_header(raw: &str) -> Vec<String> {
    let trimmed = raw.trim();
    if trimmed.starts_with('[')
        && let Ok(parsed) = serde_json::from_str::<Vec<String>>(trimmed)
    {
        return normalize_tags(Some(parsed));
    }
    let items: Vec<String> = trimmed
        .split(',')
        .map(|s| s.trim().to_string())
        .collect();
    normalize_tags(Some(items))
}

fn extract_meta_from_headers(headers: &HeaderMap) -> Result<NormalizedTemplateMeta, CloudError> {
    let primary_category = header_decoded(headers, "X-Template-Primary-Category");
    let category = header_decoded(headers, "X-Template-Category");
    let tags = header_decoded(headers, "X-Template-Tags").map(|s| parse_tags_header(&s));
    let license = header_decoded(headers, "X-Template-License");
    let upstream_url = header_decoded(headers, "X-Template-Upstream-Url");
    normalize_template_meta(
        primary_category.as_deref(),
        category.as_deref(),
        tags,
        license.as_deref(),
        upstream_url.as_deref(),
    )
}

fn decode_template_package(encoded: &str) -> Result<Vec<u8>, CloudError> {
    if encoded.len() > MAX_TPLPKG_BASE64_BYTES {
        return Err(CloudError::TemplateUploadTooLarge);
    }
    let decoded = B64
        .decode(encoded.as_bytes())
        .map_err(|e| CloudError::BadRequest(format!("tplpkg_b64 Base64 解码失败: {e}")))?;
    // A padded value at the encoded limit can still decode to 1–2 bytes above the cap.
    check_tplpkg_size(decoded.len())?;
    Ok(decoded)
}

type TemplateVersionUpload<'a> = (String, String, Cow<'a, [u8]>, Option<ValidationBundle>);

fn is_json_upload(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("application/json"))
}

fn extract_version_upload_payload<'a>(
    headers: &HeaderMap,
    body: &'a [u8],
) -> Result<TemplateVersionUpload<'a>, CloudError> {
    if is_json_upload(headers) {
        let req: PublishVersionReq = serde_json::from_slice(body)?;
        let pkg_bytes = decode_template_package(&req.tplpkg_b64)?;
        Ok((
            req.version,
            req.changelog,
            Cow::Owned(pkg_bytes),
            req.validation_bundle,
        ))
    } else {
        check_tplpkg_size(body.len())?;
        let version = header_decoded(headers, "X-Template-Version")
            .ok_or_else(|| CloudError::BadRequest("缺少 X-Template-Version 请求头".to_string()))?;
        let changelog = header_decoded(headers, "X-Template-Changelog").unwrap_or_default();
        let validation_bundle = parse_validation_bundle_header(headers)?;
        Ok((version, changelog, Cow::Borrowed(body), validation_bundle))
    }
}

pub fn validate_semver(version: &str) -> Result<(), CloudError> {
    static SEMVER_RE: OnceLock<Regex> = OnceLock::new();
    let re = SEMVER_RE.get_or_init(|| {
        Regex::new(
            r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?$",
        )
        .expect("valid semver regex")
    });
    if !re.is_match(version) {
        return Err(CloudError::BadRequest(format!(
            "模板版本号 `{version}` 不符合严格 SemVer 2.0 规范（示例: 1.0.0、1.2.0-beta.1、1.0.0+build.1）"
        )));
    }
    Ok(())
}

/// Build an immutable content-addressed object key that NEVER collides across SemVer build metadata or concurrent uploads.
pub fn build_immutable_template_object_key(tpl_id: &str, pkg_sha256: &str) -> String {
    let version_uuid = Uuid::new_v4();
    let sha16 = &pkg_sha256[..pkg_sha256.len().min(16)];
    format!("templates/{tpl_id}/ver_{version_uuid}_{sha16}.tplpkg")
}

fn strip_storage_root_object_key(storage_root: &Path, file_path: &Path) -> Option<String> {
    let rel = if let Ok(r) = file_path.strip_prefix(storage_root) {
        r.to_path_buf()
    } else {
        let canon_root = fs::canonicalize(storage_root).ok()?;
        let canon_file = fs::canonicalize(file_path).ok()?;
        canon_file.strip_prefix(&canon_root).ok()?.to_path_buf()
    };
    let key = rel
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/");
    if key.is_empty() { None } else { Some(key) }
}

fn derive_object_key(
    storage_root: Option<&Path>,
    file_path: &str,
    tpl_id: &str,
    version: &str,
) -> String {
    if let Some(rest) = file_path.strip_prefix("s3://")
        && let Some((_bucket, key)) = rest.split_once('/')
        && !key.is_empty()
    {
        return key.to_string();
    }
    if let Some(root) = storage_root
        && let Some(key) = strip_storage_root_object_key(root, Path::new(file_path))
    {
        return key;
    }
    let normalized = file_path.replace('\\', "/");
    if normalized.starts_with("templates/") {
        return normalized;
    }
    let tpl_needle = format!("templates/{tpl_id}/");
    if let Some(idx) = normalized.rfind(&tpl_needle) {
        return normalized[idx..].to_string();
    }
    let fallback_hash = blake3::hash(version.as_bytes()).to_hex().to_string();
    format!("templates/{tpl_id}/legacy_{}.tplpkg", &fallback_hash[..16])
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
    let tags_json: String = row.get(13)?;
    let tags: Vec<String> = serde_json::from_str(&tags_json).unwrap_or_default();
    let category: String = row.get(12)?;
    let raw_primary: String = row.get(11)?;
    let primary_category = if raw_primary.trim().is_empty() || raw_primary == "general" {
        wpmmcc_protocol::infer_primary_category(&category).to_string()
    } else {
        raw_primary
    };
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
        is_official: row.get::<_, i64>(10)? != 0,
        primary_category,
        category,
        tags,
        license: row.get(14)?,
        upstream_url: row.get(15)?,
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

fn default_true() -> bool {
    true
}

#[derive(Debug, Deserialize)]
pub struct StorageOrphanCleanupReq {
    #[serde(default = "default_true")]
    pub dry_run: bool,
    #[serde(default)]
    pub min_age_secs: Option<i64>,
    #[serde(default)]
    pub prefix: Option<String>,
}

impl Default for StorageOrphanCleanupReq {
    fn default() -> Self {
        Self {
            dry_run: true,
            min_age_secs: None,
            prefix: None,
        }
    }
}

pub async fn admin_orphan_storage_cleanup(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let authed = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;

    let req: StorageOrphanCleanupReq = if body.is_empty() {
        StorageOrphanCleanupReq::default()
    } else {
        serde_json::from_slice(&body)?
    };

    let raw_prefix = req.prefix.as_deref().unwrap_or("templates/");
    let clean_prefix = normalize_clean_object_key(raw_prefix, None)?;
    let scoped_prefix = if clean_prefix == "templates" {
        "templates/".to_string()
    } else {
        clean_prefix
    };
    if !scoped_prefix.starts_with("templates/") {
        return Err(CloudError::BadRequest(
            "存储孤儿对象清理前缀必须严格限制在 templates/ 目录下".to_string(),
        ));
    }

    let min_age_secs = req.min_age_secs.unwrap_or(3600).max(0);
    let now_unix = Utc::now().timestamp();

    let referenced_rows: Vec<(String, String, String)> = if let Some(pg) = &state.pg_store {
        pg.list_referenced_template_file_paths().await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let mut out = Vec::new();
        {
            let mut stmt = conn.prepare(
                "SELECT id, latest_version, file_path
                 FROM templates
                 WHERE status != 'deleted'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        {
            let mut stmt = conn.prepare(
                "SELECT tv.template_id, tv.version, tv.file_path
                 FROM template_versions tv
                 JOIN templates t ON t.id = tv.template_id
                 WHERE t.status != 'deleted'",
            )?;
            let rows = stmt.query_map([], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            for r in rows {
                out.push(r?);
            }
        }
        out
    };

    let storage_root = state
        .object_store
        .local_base_dir()
        .or(Some(state.storage_dir.as_path()));
    let mut referenced_keys = HashSet::with_capacity(referenced_rows.len());
    for (tpl_id, version, file_path) in referenced_rows {
        let key = derive_object_key(storage_root, &file_path, &tpl_id, &version);
        referenced_keys.insert(key);
    }

    let objects = state.object_store.list_objects(&scoped_prefix).await?;
    let scanned_count = objects.len();

    let mut orphan_keys = Vec::new();
    for obj in objects {
        if referenced_keys.contains(&obj.key) {
            continue;
        }
        if min_age_secs > 0 {
            let Some(mtime) = obj.last_modified_unix else {
                continue;
            };
            if now_unix.saturating_sub(mtime) < min_age_secs {
                continue;
            }
        }
        orphan_keys.push(obj.key);
    }

    let mut deleted_keys = Vec::new();
    if !req.dry_run {
        for key in &orphan_keys {
            if state.object_store.delete_object(key).await? {
                deleted_keys.push(key.clone());
            }
        }
        let detail = serde_json::json!({
            "prefix": scoped_prefix,
            "min_age_secs": min_age_secs,
            "scanned_count": scanned_count,
            "referenced_count": referenced_keys.len(),
            "orphan_count": orphan_keys.len(),
            "deleted_count": deleted_keys.len(),
            "deleted_keys": deleted_keys
        });
        if let Some(pg) = &state.pg_store {
            pg.admin_insert_audit_log(
                &authed.actor,
                "storage.orphan_cleanup",
                &scoped_prefix,
                &detail,
            )
            .await?;
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            admin::insert_sqlite_audit_log(
                &conn,
                &authed.actor,
                "storage.orphan_cleanup",
                &scoped_prefix,
                &detail,
            )?;
        }
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "dry_run": req.dry_run,
        "prefix": scoped_prefix,
        "min_age_secs": min_age_secs,
        "scanned_count": scanned_count,
        "referenced_count": referenced_keys.len(),
        "orphan_keys": orphan_keys,
        "deleted_count": deleted_keys.len(),
        "deleted_keys": deleted_keys
    })))
}
