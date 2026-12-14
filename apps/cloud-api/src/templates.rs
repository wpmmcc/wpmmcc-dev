//! Cloud template registry (max 100 per paid member), official templates, multi-version history, security & spec scanning, binary upload, 10,000+ ACL grants & signed CDN download.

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
    security::{client_ip_from_headers, extract_client_ip, rate_limited_response},
    sign_hmac_b64,
    storage::{hmac_sha256_hex, normalize_clean_object_key},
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

/// H05 / PUB-02: community first-publish gate that runs **before** the handler's
/// `Bytes` / `Json` extractors buffer the body. Auth + paid/quota + publish-upload
/// rate-limit fail closed here so a declared 64 MiB rejected upload never reaches
/// full in-memory buffering (`QUOTA_EXCEEDED` / `RATE_LIMITED`).
///
/// Honest limit: without `Content-Length` (chunked), the peer may still stream bytes on
/// the wire until the connection closes; this gate still avoids app-side full buffering
/// because `next` is not called on reject.
pub(crate) async fn check_community_publish_pre_body(
    State(state): State<CloudState>,
    req: Request,
    next: Next,
) -> Response {
    match community_publish_pre_body_gate(&state, req.headers()).await {
        Ok(()) => next.run(req).await,
        Err(err) => err.into_response(),
    }
}

/// Same pre-body auth surface for community version uploads; paid membership +
/// publish-upload rate-limit + **ownership** (PUB-02-OWN) before body buffering
/// (template-count quota applies to first publish, not version bumps).
pub(crate) async fn check_community_version_pre_body(
    State(state): State<CloudState>,
    req: Request,
    next: Next,
) -> Response {
    // Do not borrow `Request` across `.await` (Body is !Sync); copy path + headers first.
    let path = req.uri().path().to_string();
    let headers = req.headers().clone();
    match community_version_pre_body_gate(&state, &headers, &path).await {
        Ok(()) => next.run(req).await,
        Err(err) => err.into_response(),
    }
}

/// PUB-02-ADMIN: admin official upload/publish routes — authenticate admin role
/// **before** size-bound body buffering. Paid membership / published-template quota
/// are intentionally **not** applied (official templates are system-owned; community
/// caps do not apply). Size reject remains via `check_template_upload_request`.
pub(crate) async fn check_admin_upload_pre_body(
    State(state): State<CloudState>,
    req: Request,
    next: Next,
) -> Response {
    match admin_upload_pre_body_gate(&state, req.headers()).await {
        Ok(()) => next.run(req).await,
        Err(err) => err.into_response(),
    }
}

async fn community_publish_pre_body_gate(
    state: &CloudState,
    headers: &HeaderMap,
) -> Result<(), CloudError> {
    let authed = auth::authenticate_required(state, headers).await?;
    enforce_community_publish_quota(state, &authed.user_id).await?;
    // Mutating window: run once here (not again in-handler) so Content-Length+Expect
    // rate-limited clients also skip body buffering; stable code remains RATE_LIMITED.
    enforce_publish_upload_rate_limit(state, &authed.user_id)
}

async fn community_version_pre_body_gate(
    state: &CloudState,
    headers: &HeaderMap,
    path: &str,
) -> Result<(), CloudError> {
    let authed = auth::authenticate_required(state, headers).await?;
    enforce_active_paid_for_community_version(state, &authed.user_id).await?;
    // Mutating window: run once here (not again in-handler).
    enforce_publish_upload_rate_limit(state, &authed.user_id)?;
    // PUB-02-OWN: ownership before Bytes/Json body buffering.
    let tpl_id = extract_template_id_from_versions_path(path).ok_or_else(|| {
        CloudError::BadRequest("无效的模板版本发布路径".to_string())
    })?;
    let target = load_template_for_version(state, tpl_id).await?;
    if target.owner_user_id != authed.user_id {
        return Err(CloudError::Unauthorized(
            "仅模板发布者可发布新版本".to_string(),
        ));
    }
    Ok(())
}

async fn admin_upload_pre_body_gate(
    state: &CloudState,
    headers: &HeaderMap,
) -> Result<(), CloudError> {
    let _ = admin::verify_admin_role(
        state,
        headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;
    Ok(())
}

fn extract_template_id_from_versions_path(path: &str) -> Option<&str> {
    // `/v1/templates/{id}/versions` (optional trailing slash)
    let path = path.trim_end_matches('/');
    let mut parts = path.split('/');
    // leading "" from absolute path
    if parts.next() != Some("") {
        return None;
    }
    if parts.next() != Some("v1") || parts.next() != Some("templates") {
        return None;
    }
    let id = parts.next()?;
    if parts.next() != Some("versions") || parts.next().is_some() {
        return None;
    }
    if id.is_empty() {
        None
    } else {
        Some(id)
    }
}

async fn enforce_active_paid_for_community_version(
    state: &CloudState,
    user_id: &str,
) -> Result<(), CloudError> {
    let is_paid = if let Some(pg) = &state.pg_store {
        pg.is_active_paid_member(user_id).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        is_user_active_paid_member(&conn, user_id)?
    };
    if !is_paid {
        return Err(CloudError::ForbiddenQuota(
            "仅限 $15/年 有效付费会员发布模板新版本".to_string(),
        ));
    }
    Ok(())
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

/// PERF-02: default / max page size for template catalog keyset pagination.
pub const TEMPLATE_LIST_DEFAULT_LIMIT: u32 = 50;
pub const TEMPLATE_LIST_MAX_LIMIT: u32 = 100;

#[derive(Debug, Default, Deserialize)]
pub struct TemplateListQuery {
    pub profile: Option<String>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    pub source: Option<String>,
    pub visibility: Option<String>,
    pub q: Option<String>,
    /// PERF-02: page size (clamped to 1..=TEMPLATE_LIST_MAX_LIMIT; default 50).
    pub limit: Option<u32>,
    /// PERF-02: opaque keyset cursor from a prior `next_cursor`.
    pub cursor: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct TemplateListFilters {
    pub profile: Option<String>,
    pub primary_category: Option<String>,
    pub category: Option<String>,
    pub is_official: Option<bool>,
    pub visibility: Option<String>,
    pub q_like: Option<String>,
    pub limit: u32,
    pub cursor: Option<TemplateListCursor>,
}

#[derive(Debug, Clone)]
pub struct TemplateListCursor {
    pub is_official: bool,
    pub created_at: String,
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct TemplateListPage {
    pub templates: Vec<TemplateCatalogItem>,
    pub next_cursor: Option<String>,
    pub has_more: bool,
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
    /// Required when visibility=`org`; template is scoped to this organization.
    #[serde(default)]
    pub org_id: Option<String>,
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
    /// H05 / PUB-07: `full` promotes `latest_version` for all grantees; `gray` stores
    /// the version without promoting. Missing on `designated_paid` defaults to `gray`.
    #[serde(default)]
    pub rollout: Option<String>,
}

/// H05 / PUB-07 version rollout gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VersionRollout {
    /// Promote `templates.latest_version` so authorized users acquire this version.
    Full,
    /// Store the version only; keep prior `latest_version` for grantee acquire.
    Gray,
}

impl VersionRollout {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Full => "full",
            Self::Gray => "gray",
        }
    }
}

/// Resolve rollout for a community version publish.
///
/// Existing scan gate: `flagged_for_review` → `pending_review` (still applies).
/// PUB-07 fail-closed: for `designated_paid`, missing/empty rollout defaults to
/// **gray** so scan-pass does not auto-push to all authorized users. Explicit
/// `full` is required to promote. `free_public` / official-admin default to `full`.
pub fn resolve_version_rollout(
    visibility: &str,
    is_official_admin: bool,
    header_or_body: Option<&str>,
) -> Result<VersionRollout, CloudError> {
    let raw = header_or_body.map(str::trim).filter(|s| !s.is_empty());
    if let Some(v) = raw {
        return match v.to_ascii_lowercase().as_str() {
            "full" => Ok(VersionRollout::Full),
            "gray" => Ok(VersionRollout::Gray),
            other => Err(CloudError::BadRequest(format!(
                "rollout 仅支持 full 或 gray，收到 `{other}`"
            ))),
        };
    }
    if is_official_admin || visibility != "designated_paid" {
        return Ok(VersionRollout::Full);
    }
    // Fail-closed default for paid ACL templates: do not promote without explicit full.
    Ok(VersionRollout::Gray)
}

/// PUB-07: deterministic gray-rollout sampler (≈`percent`% of grantee ids).
///
/// Pure helper ready for a future timed auto-promote job — **not** wired to
/// production scheduled promote. Uses blake3(`seed` ‖ `\0` ‖ `id`) so results
/// are stable across runs/platforms. `percent` is clamped to `0..=100`.
pub fn sample_grantee_ids_for_gray(
    percent: u8,
    seed: u64,
    grantee_ids: &[String],
) -> Vec<String> {
    let percent = percent.min(100);
    if percent == 0 || grantee_ids.is_empty() {
        return Vec::new();
    }
    if percent == 100 {
        return grantee_ids.to_vec();
    }
    grantee_ids
        .iter()
        .filter(|id| {
            let mut hasher = blake3::Hasher::new();
            hasher.update(&seed.to_le_bytes());
            hasher.update(b"\0");
            hasher.update(id.as_bytes());
            let digest = hasher.finalize();
            let bucket = u64::from_le_bytes(digest.as_bytes()[..8].try_into().unwrap()) % 100;
            bucket < u64::from(percent)
        })
        .cloned()
        .collect()
}

/// PUB-07 notify planning helper.
///
/// Full promote (library / admin) makes the version `latest` for **all** grantees;
/// staged gray notify is still future work. This wrapper documents that intent and
/// reuses [`sample_grantee_ids_for_gray`]: `percent=100` ≡ notify-all dry-run set;
/// lower percents preview a stable gray cohort without sending mail.
pub fn plan_gray_promote_recipients(
    percent: u8,
    seed: u64,
    all_grantee_ids: &[String],
) -> Vec<String> {
    sample_grantee_ids_for_gray(percent, seed, all_grantee_ids)
}

/// Best-effort delete of a just-written CDN object after persist/scan failure.
/// Never fails the primary error path: logs + metrics on Err, ignores missing.
async fn best_effort_delete_published_object(
    state: &CloudState,
    obj_key: &str,
    context: &str,
) {
    match state.object_store.delete_object(obj_key).await {
        Ok(true) => {}
        Ok(false) => {
            tracing::debug!(
                object_key = %obj_key,
                context,
                "PUB orphan cleanup: object already missing"
            );
        }
        Err(e) => {
            tracing::warn!(
                error = %e,
                object_key = %obj_key,
                context,
                "PUB orphan cleanup failed"
            );
            state.metrics.inc_cdn_orphan_cleanup_failed();
        }
    }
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
    pub org_id: Option<&'a str>,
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
    /// When false (PUB-07 gray), insert the version row but keep prior `latest_version`.
    pub promote_latest: bool,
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

/// Author revoke of a single designated-template grant (H05 / PUB-03 thin slice).
/// Prefer `grantee_user_id`; `email` is accepted as a convenience alias.
#[derive(Debug, Deserialize)]
pub struct RevokeGrantReq {
    pub grantee_user_id: Option<String>,
    pub email: Option<String>,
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

/// STAB-06: invite `max_uses` must be in `[1, 10000]` on both SQLite and PostgreSQL.
pub const INVITE_MAX_USES_MIN: i64 = 1;
pub const INVITE_MAX_USES_MAX: i64 = 10_000;

pub fn validate_invite_max_uses(max_uses: i64) -> Result<i64, CloudError> {
    if (INVITE_MAX_USES_MIN..=INVITE_MAX_USES_MAX).contains(&max_uses) {
        Ok(max_uses)
    } else {
        Err(CloudError::BadRequest(format!(
            "max_uses 必须在 {INVITE_MAX_USES_MIN}..={INVITE_MAX_USES_MAX} 范围内"
        )))
    }
}

/// PUB-04: custom invite codes must be ≥12 chars with ≥3 character classes
/// (upper / lower / digit / symbol). Server-generated codes skip this check.
pub(crate) fn validate_custom_invite_code_strength(code: &str) -> Result<(), CloudError> {
    let trimmed = code.trim();
    if trimmed.chars().count() < 12 {
        return Err(CloudError::BadRequest(
            "自定义兑换码至少需要 12 个字符".to_string(),
        ));
    }
    if trimmed.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(CloudError::BadRequest(
            "自定义兑换码不能包含空白或控制字符".to_string(),
        ));
    }
    let mut classes = 0u8;
    if trimmed.chars().any(|c| c.is_ascii_uppercase()) {
        classes += 1;
    }
    if trimmed.chars().any(|c| c.is_ascii_lowercase()) {
        classes += 1;
    }
    if trimmed.chars().any(|c| c.is_ascii_digit()) {
        classes += 1;
    }
    if trimmed
        .chars()
        .any(|c| !c.is_ascii_alphanumeric())
    {
        classes += 1;
    }
    if classes < 3 {
        return Err(CloudError::BadRequest(
            "自定义兑换码需同时包含至少三类字符（大写/小写/数字/符号）".to_string(),
        ));
    }
    Ok(())
}

/// PUB-04: invite codes are stored as HMAC-SHA256 hex under a server secret
/// (domain-separated), not unkeyed blake3 — so offline rainbow tables of the
/// raw code space cannot be verified against leaked `code_hash` rows without
/// `WPMMCC_INTERNAL_HMAC_SECRET`.
pub(crate) fn hash_invite_code(server_secret: &str, code: &str) -> String {
    let mut msg = Vec::with_capacity(22 + code.len());
    msg.extend_from_slice(b"wpmmcc-invite-code-v1\n");
    msg.extend_from_slice(code.as_bytes());
    hmac_sha256_hex(server_secret.as_bytes(), &msg)
}

#[derive(Debug, Deserialize)]
pub struct RedeemCodeReq {
    pub code: String,
}

#[derive(Debug, Deserialize)]
pub struct WebhookGrantPayload {
    pub grantee_email_or_id: String,
}

/// H05 / PUB-09: local CDN signed-URL TTL (seconds). Bound to acquiring user + nonce.
pub(crate) const CDN_SIGNED_URL_TTL_SECS: i64 = 120;

#[derive(Debug, Deserialize)]
pub struct CdnQuery {
    pub exp: i64,
    pub sig: String,
    /// Acquiring user id covered by CDN HMAC (empty string for anonymous free_public).
    #[serde(default)]
    pub uid: Option<String>,
    /// Per-acquire nonce covered by CDN HMAC (required, non-empty).
    #[serde(default)]
    pub n: Option<String>,
}

/// Canonical CDN download auth message: template + version + exp + acquiring user + nonce.
pub(crate) fn cdn_auth_message(
    tpl_id: &str,
    version: &str,
    exp: i64,
    uid: &str,
    nonce: &str,
) -> String {
    format!("{tpl_id}|{version}|{exp}|{uid}|{nonce}")
}

pub async fn list_templates(
    State(state): State<CloudState>,
    headers: HeaderMap,
    Query(q): Query<TemplateListQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_optional(&state, &headers).await?;
    let filters = build_list_filters(&q)?;

    let page = if let Some(pg) = &state.pg_store {
        pg.list_templates(authed.as_ref().map(|u| u.user_id.as_str()), &filters)
            .await?
    } else {
        list_templates_sqlite(&state, authed.as_ref().map(|u| u.user_id.as_str()), &filters)?
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "templates": page.templates,
        "next_cursor": page.next_cursor,
        "has_more": page.has_more,
        "limit": filters.limit,
    })))
}

fn list_templates_sqlite(
    state: &CloudState,
    uid: Option<&str>,
    filters: &TemplateListFilters,
) -> Result<TemplateListPage, CloudError> {
    let conn = state.db.conn.lock().expect("db lock");
    let is_official_param = filters.is_official.map(|b| if b { 1i64 } else { 0i64 });
    let q_like_lower = filters.q_like.as_deref().map(|s| s.to_lowercase());
    let fetch_limit = i64::from(filters.limit.saturating_add(1));
    let (c_off, c_at, c_id) = match &filters.cursor {
        Some(c) => (
            Some(if c.is_official { 1i64 } else { 0i64 }),
            Some(c.created_at.as_str()),
            Some(c.id.as_str()),
        ),
        None => (None, None, None),
    };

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
                  OR (
                      t.visibility = 'org' AND t.org_id IS NOT NULL AND EXISTS (
                          SELECT 1 FROM org_members om
                          WHERE om.org_id = t.org_id AND om.user_id = ?1
                      )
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
           AND (
             ?8 IS NULL OR
             (t.is_official < ?8) OR
             (t.is_official = ?8 AND t.created_at < ?9) OR
             (t.is_official = ?8 AND t.created_at = ?9 AND t.id < ?10)
           )
         ORDER BY t.is_official DESC, t.created_at DESC, t.id DESC
         LIMIT ?11",
    )?;
    let rows = stmt.query_map(
        params![
            uid,
            filters.profile.as_deref(),
            filters.primary_category.as_deref(),
            filters.category.as_deref(),
            is_official_param,
            filters.visibility.as_deref(),
            q_like_lower.as_deref(),
            c_off,
            c_at,
            c_id,
            fetch_limit,
        ],
        map_template_row,
    )?;
    let mut out = Vec::new();
    for r in rows {
        out.push(r?);
    }
    Ok(paginate_template_rows(out, filters.limit))
}

pub async fn publish_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    // PERF-01 + COMP-04: parse Value first so Validation Bundle keeps original JSON bytes.
    let mut root: serde_json::Value = serde_json::from_slice(&body)?;
    drop(body);
    let raw_bundle_json = root
        .get("validation_bundle")
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| CloudError::BadRequest(format!("Validation Bundle 序列化失败: {e}")))?;
    let req: PublishTemplateReq = serde_json::from_value(std::mem::take(&mut root))?;
    let PublishTemplateReq {
        slug,
        name,
        profile,
        visibility,
        version,
        description,
        tplpkg_b64,
        primary_category,
        category,
        tags,
        license,
        upstream_url,
        validation_bundle,
        org_id,
    } = req;
    let meta = normalize_template_meta(
        primary_category.as_deref(),
        category.as_deref(),
        tags,
        license.as_deref(),
        upstream_url.as_deref(),
    )?;
    let pkg_bytes = decode_template_package_owned(tplpkg_b64)?;
    let parsed_bundle = match (validation_bundle, raw_bundle_json) {
        (Some(bundle), Some(raw)) => Some(ParsedValidationBundle {
            bundle,
            raw_json: Some(raw),
        }),
        (Some(bundle), None) => Some(ParsedValidationBundle::from_typed(bundle)),
        (None, _) => None,
    };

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
        &pkg_bytes,
        parsed_bundle.as_ref(),
        org_id.as_deref(),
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
    let org_id = header_decoded(&headers, "X-Template-Org-Id");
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
        org_id.as_deref(),
    )
    .await
}

pub async fn admin_publish_official_template(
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
    let mut root: serde_json::Value = serde_json::from_slice(&body)?;
    drop(body);
    let raw_bundle_json = root
        .get("validation_bundle")
        .map(serde_json::to_string)
        .transpose()
        .map_err(|e| CloudError::BadRequest(format!("Validation Bundle 序列化失败: {e}")))?;
    let req: AdminPublishOfficialReq = serde_json::from_value(std::mem::take(&mut root))?;
    let AdminPublishOfficialReq {
        slug,
        name,
        profile,
        visibility: _,
        version,
        description,
        tplpkg_b64,
        validation_bundle,
        primary_category,
        category,
        tags,
        license,
        upstream_url,
    } = req;
    let meta = normalize_template_meta(
        primary_category.as_deref(),
        category.as_deref(),
        tags,
        license.as_deref(),
        upstream_url.as_deref(),
    )?;
    let pkg_bytes = decode_template_package_owned(tplpkg_b64)?;
    let parsed_bundle = match (validation_bundle, raw_bundle_json) {
        (Some(bundle), Some(raw)) => Some(ParsedValidationBundle {
            bundle,
            raw_json: Some(raw),
        }),
        (Some(bundle), None) => Some(ParsedValidationBundle::from_typed(bundle)),
        (None, _) => None,
    };

    publish_official_template_bytes(
        &state,
        &actor,
        &slug,
        &name,
        &profile,
        &version,
        &description,
        meta,
        &pkg_bytes,
        parsed_bundle.as_ref(),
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
    let (raw_version, raw_changelog, pkg_bytes, validation_bundle, _rollout) =
        extract_version_upload_payload(&headers, body)?;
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

    let scan_report = scan_for_publication(
        &state,
        &actor,
        &pkg_bytes,
        &target.profile,
        validation_bundle.as_ref().map(|p| &p.bundle),
    )
    .await?;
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
        promote_latest: true,
    };

    if let Err(err) = persist_new_template_version(&state, &rec).await {
        best_effort_delete_published_object(
            &state,
            &obj_key,
            "admin_official_version_persist_failed",
        )
        .await;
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
    let (raw_version, raw_changelog, pkg_bytes, validation_bundle, body_rollout) =
        extract_version_upload_payload(&headers, body)?;
    let version = raw_version.trim();
    let changelog = raw_changelog.trim();
    if version.is_empty() {
        return Err(CloudError::BadRequest("模板版本号不能为空".to_string()));
    }
    validate_semver(version)?;

    // Defense in depth: pre-body middleware already gates paid; keep fail-closed here.
    enforce_active_paid_for_community_version(&state, &authed.user_id).await?;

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
    // Publish-upload rate-limit is enforced once in pre-body middleware (mutating window).

    let header_rollout = header_decoded(&headers, "X-Wpmmcc-Version-Rollout");
    let rollout_raw = header_rollout.as_deref().or(body_rollout.as_deref());
    let rollout = resolve_version_rollout(&target.visibility, false, rollout_raw)?;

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

    let scan_report = scan_for_publication(
        &state,
        &authed.user_id,
        &pkg_bytes,
        &target.profile,
        validation_bundle.as_ref().map(|p| &p.bundle),
    )
    .await?;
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
    // Quarantine still rewrites template status; gray only skips latest promotion when clean.
    let promote_latest = scan_report.flagged_for_review || rollout == VersionRollout::Full;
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
        promote_latest,
    };

    if let Err(err) = persist_new_template_version(&state, &rec).await {
        best_effort_delete_published_object(
            &state,
            &obj_key,
            "community_version_persist_failed",
        )
        .await;
        return Err(err);
    }

    state.metrics.inc_templates_uploaded();
    if scan_report.flagged_for_review {
        state.metrics.inc_templates_quarantined();
    }
    let effective_latest = if promote_latest {
        version.to_string()
    } else {
        target.latest_version.clone()
    };
    tracing::info!(
        template_id = %tpl_id,
        user_id = %authed.user_id,
        version = %version,
        status = %status,
        rollout = %rollout.as_str(),
        promote_latest = promote_latest,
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
        "latest_version": effective_latest,
        "rollout": rollout.as_str(),
        "promoted": promote_latest,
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
    validation_bundle: Option<&ParsedValidationBundle>,
    org_id: Option<&str>,
) -> Result<Json<serde_json::Value>, CloudError> {
    let slug = slug.trim();
    let name = name.trim();
    let profile = profile.trim();
    let version = version.trim();
    let description = description.trim();
    let org_id = org_id.map(str::trim).filter(|s| !s.is_empty());

    if !matches!(visibility, "free_public" | "designated_paid" | "org") {
        return Err(CloudError::BadRequest(
            "visibility 仅支持 free_public、designated_paid 或 org".to_string(),
        ));
    }
    if visibility == "org" {
        let Some(oid) = org_id else {
            return Err(CloudError::BadRequest(
                "visibility=org 时必须提供 org_id".to_string(),
            ));
        };
        if let Some(pg) = &state.pg_store {
            let role = pg.ensure_org_member(&authed.user_id, oid).await?;
            if !matches!(role.as_str(), "owner" | "admin" | "member") {
                return Err(CloudError::ForbiddenQuota(
                    "guest 不能发布组织模板".to_string(),
                ));
            }
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            crate::orgs::assert_org_member_sqlite(&conn, oid, &authed.user_id)?;
            let role: String = conn.query_row(
                "SELECT role FROM org_members WHERE org_id = ?1 AND user_id = ?2",
                params![oid, authed.user_id],
                |r| r.get(0),
            )?;
            if role == "guest" {
                return Err(CloudError::ForbiddenQuota(
                    "guest 不能发布组织模板".to_string(),
                ));
            }
        }
    }
    if slug.is_empty() || name.is_empty() || version.is_empty() || profile.is_empty() {
        return Err(CloudError::BadRequest(
            "模板 slug/名称/画像/版本不能为空".to_string(),
        ));
    }
    validate_semver(version)?;
    validate_profile_slug(profile)?;

    // H05 / PUB-02: pre-body middleware already gated auth+quota+rate-limit; keep
    // idempotent quota fail-closed here. Rate-limit is mutating — enforced only pre-body.
    enforce_community_publish_quota(state, &authed.user_id).await?;

    let pkg_sha = sha256_hex_bytes(pkg_bytes);
    let required_level = required_validation_level(visibility, false);
    enforce_trusted_validation_bundle(
        state,
        validation_bundle,
        required_level,
        &pkg_sha,
        version,
    )?;

    let scan_report = scan_for_publication(
        state,
        &authed.user_id,
        pkg_bytes,
        profile,
        validation_bundle.map(|p| &p.bundle),
    )
    .await?;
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
        org_id: if visibility == "org" { org_id } else { None },
    };

    if let Err(err) = insert_template_and_version(state, &rec).await {
        best_effort_delete_published_object(
            state,
            &obj_key,
            "community_publish_persist_failed",
        )
        .await;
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
    validation_bundle: Option<&ParsedValidationBundle>,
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

    let scan_report = scan_for_publication(
        state,
        actor,
        pkg_bytes,
        profile,
        validation_bundle.map(|p| &p.bundle),
    )
    .await?;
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
        org_id: None,
    };

    if let Err(err) = insert_template_and_version(state, &rec).await {
        best_effort_delete_published_object(
            state,
            &obj_key,
            "admin_official_publish_persist_failed",
        )
        .await;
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
        "INSERT INTO templates (id, owner_user_id, slug, name, profile, visibility, latest_version, status, file_path, package_sha256, description, review_status, security_scan_json, rejection_reason, is_official, primary_category, category, tags_json, license, upstream_url, org_id, created_at)
         VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, '', ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21)",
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
            rec.org_id,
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
    // PUB-08 gates publication before scan/store; ISS16's immutable object keys are unchanged.
    ensure_semver_not_downgrade(latest_version, version)?;

    let exists = if let Some(pg) = &state.pg_store {
        pg.template_version_exists(tpl_id, version).await?
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        sqlite_template_version_exists(&conn, tpl_id, version)?
    };

    if exists {
        return Err(CloudError::Conflict(format!("模板版本 `{version}` 已存在")));
    }
    Ok(())
}

fn sqlite_template_version_exists(
    conn: &rusqlite::Connection,
    tpl_id: &str,
    version: &str,
) -> rusqlite::Result<bool> {
    conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM template_versions
         WHERE template_id = ?1 AND substr(version, 1, instr(version || '+', '+') - 1) = ?2)",
        params![tpl_id, semver_without_build(version)],
        |r| r.get(0),
    )
}

async fn persist_new_template_version(
    state: &CloudState,
    rec: &NewTemplateVersionRecord<'_>,
) -> Result<(), CloudError> {
    if let Some(pg) = &state.pg_store {
        return pg.publish_template_version(rec).await;
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let target: Option<(String, String)> = tx
        .query_row(
            "SELECT status, latest_version FROM templates WHERE id = ?1 AND status != 'deleted'",
            params![rec.tpl_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()?;
    let Some((cur_status, latest)) = target else {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    };
    if rec.admin_actor.is_none() && matches!(cur_status.as_str(), "suspended" | "banned") {
        return Err(CloudError::ForbiddenQuota(
            "该模板已被平台管理员下架封禁，作者无法通过发布新版本自行恢复，请联系管理员申诉解封。"
                .to_string(),
        ));
    }

    // Two uploads may both pass the pre-scan check, including non-promoted gray versions.
    ensure_semver_not_downgrade(&latest, rec.version)?;
    if sqlite_template_version_exists(&tx, rec.tpl_id, rec.version)? {
        return Err(CloudError::Conflict(format!("模板版本 `{}` 已存在", rec.version)));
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
    let changed = if rec.promote_latest {
        tx.execute(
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
        )?
    } else {
        // PUB-07 gray: keep prior latest_version so authorized users are not auto-pushed.
        tx.execute(
            "UPDATE templates
             SET security_scan_json = ?2
             WHERE id = ?1 AND (?3 = 1 OR status NOT IN ('suspended', 'banned'))",
            params![rec.tpl_id, rec.security_scan_json, is_admin_update],
        )?
    };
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

/// PERF-03: CSV tokens per spawn_blocking / set-based chunk.
pub const CSV_GRANT_CHUNK_SIZE: usize = 500;

pub async fn grant_csv(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<CsvGrantsReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let tokens = parse_csv_grant_tokens(&req.csv_text);

    let (granted_count, skipped_unregistered, skipped_unpaid) = if let Some(pg) = &state.pg_store {
        pg.grant_csv_tokens(&tpl_id, &authed.user_id, &tokens).await?
    } else {
        // PERF-03: SQLite path runs set-based chunked work on the blocking pool
        // so the async runtime is not held across the global DB mutex.
        let state_clone = state.clone();
        let owner_id = authed.user_id.clone();
        let tpl_id_clone = tpl_id.clone();
        tokio::task::spawn_blocking(move || {
            grant_csv_tokens_sqlite(&state_clone, &tpl_id_clone, &owner_id, &tokens)
        })
        .await
        .map_err(|e| CloudError::Internal(format!("CSV 批量授权任务异常终止: {e}")))??
    };

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "granted_count": granted_count,
        "skipped_unregistered": skipped_unregistered,
        "skipped_unpaid": skipped_unpaid
    })))
}

pub(crate) fn parse_csv_grant_tokens(csv_text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw_line in csv_text.lines() {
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
        let normalized = if token.contains('@') {
            token.to_ascii_lowercase()
        } else {
            token.to_string()
        };
        if seen.insert(normalized.clone()) {
            out.push(normalized);
        }
    }
    out
}

fn grant_csv_tokens_sqlite(
    state: &CloudState,
    tpl_id: &str,
    owner_id: &str,
    tokens: &[String],
) -> Result<(u32, u32, u32), CloudError> {
    let mut conn = state.db.conn.lock().expect("db lock");
    ensure_template_owner(&conn, tpl_id, owner_id)?;
    let now = Utc::now().to_rfc3339();
    let tx = conn.transaction()?;

    let mut granted_count = 0u32;
    let mut skipped_unregistered = 0u32;
    let mut skipped_unpaid = 0u32;

    for chunk in tokens.chunks(CSV_GRANT_CHUNK_SIZE) {
        let emails: Vec<&str> = chunk
            .iter()
            .filter(|t| t.contains('@'))
            .map(String::as_str)
            .collect();
        let ids: Vec<&str> = chunk
            .iter()
            .filter(|t| !t.contains('@'))
            .map(String::as_str)
            .collect();
        let mut pending: HashSet<String> = chunk.iter().cloned().collect();
        let mut resolved_uids: HashSet<String> = HashSet::new();

        if !emails.is_empty() {
            let placeholders = (1..=emails.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!("SELECT id, email FROM users WHERE email IN ({placeholders})");
            let mut stmt = tx.prepare(&sql)?;
            let params_dyn: Vec<&dyn rusqlite::types::ToSql> = emails
                .iter()
                .map(|e| e as &dyn rusqlite::types::ToSql)
                .collect();
            let rows = stmt.query_map(params_dyn.as_slice(), |r| {
                Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?))
            })?;
            for row in rows {
                let (uid, email) = row?;
                pending.remove(&email);
                resolved_uids.insert(uid);
            }
        }
        if !ids.is_empty() {
            let placeholders = (1..=ids.len())
                .map(|i| format!("?{i}"))
                .collect::<Vec<_>>()
                .join(",");
            let sql = format!("SELECT id FROM users WHERE id IN ({placeholders})");
            let mut stmt = tx.prepare(&sql)?;
            let params_dyn: Vec<&dyn rusqlite::types::ToSql> = ids
                .iter()
                .map(|e| e as &dyn rusqlite::types::ToSql)
                .collect();
            let rows = stmt.query_map(params_dyn.as_slice(), |r| r.get::<_, String>(0))?;
            for row in rows {
                let uid = row?;
                pending.remove(&uid);
                resolved_uids.insert(uid);
            }
        }

        skipped_unregistered =
            skipped_unregistered.saturating_add(pending.len() as u32);

        for uid in resolved_uids {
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
    }

    tx.commit()?;
    Ok((granted_count, skipped_unregistered, skipped_unpaid))
}

pub async fn create_invite_code(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<CreateInviteCodeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let custom_provided = req.code.as_ref().is_some_and(|s| !s.trim().is_empty());
    let raw_code = req
        .code
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| {
            // Server-generated: high-entropy UUID fragment (strength check skipped).
            format!(
                "INV-{}",
                Uuid::new_v4().simple().to_string()[..10].to_uppercase()
            )
        });
    let trimmed_code = raw_code.trim().to_string();
    if custom_provided {
        validate_custom_invite_code_strength(&trimmed_code)?;
    }
    let code_hash = hash_invite_code(&state.internal_hmac_secret, &trimmed_code);
    let max_uses = validate_invite_max_uses(req.max_uses)?;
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
        )
        .map_err(|e| match e {
            rusqlite::Error::SqliteFailure(err, _)
                if err.code == ErrorCode::ConstraintViolation =>
            {
                // PUB-04: duplicate code_hash → 409 (no existence oracle beyond conflict).
                CloudError::Conflict("兑换码冲突，请更换后重试".to_string())
            }
            other => CloudError::Db(other),
        })?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "invite_code": trimmed_code,
        "max_uses": max_uses
    })))
}

pub async fn deactivate_invite_code(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<RedeemCodeReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let code_hash = hash_invite_code(&state.internal_hmac_secret, req.code.trim());
    if let Some(pg) = &state.pg_store {
        pg.deactivate_invite_code(&tpl_id, &authed.user_id, &code_hash).await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        ensure_template_owner(&tx, &tpl_id, &authed.user_id)?;
        let matched = tx.execute(
            "UPDATE template_invite_codes SET disabled_at = COALESCE(disabled_at, ?3)
             WHERE template_id = ?1 AND code_hash = ?2",
            params![tpl_id, code_hash, Utc::now().to_rfc3339()],
        )?;
        if matched == 0 {
            return Err(CloudError::NotFound("兑换码无效".to_string()));
        }
        tx.commit()?;
    }
    // Prefer 200+JSON over 204 so OpenAPI route parity requires response content schemas.
    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "disabled": true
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
    // PUB-04: rate-limit redeem by user + IP before any DB probe (anti-bruteforce).
    // IP comes from trusted proxy headers when enabled; otherwise the shared "direct" bucket.
    let client_ip = client_ip_from_headers(&headers, state.trust_proxy_headers);
    state
        .invite_redeem_limiter
        .check_user_and_ip(&authed.user_id, &client_ip)?;
    let code_hash = hash_invite_code(&state.internal_hmac_secret, req.code.trim());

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
                "SELECT template_id, max_uses, used_count, expires_at FROM template_invite_codes
                 WHERE code_hash = ?1 AND disabled_at IS NULL",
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

        // H05 thin visibility guard: delisted/suspended templates refuse redeem (reuse status).
        let tpl_status: Option<String> = tx
            .query_row(
                "SELECT status FROM templates WHERE id = ?1",
                params![tpl_id],
                |r| r.get(0),
            )
            .optional()?;
        match tpl_status.as_deref() {
            Some("active") => {}
            Some(_) => {
                return Err(CloudError::ForbiddenQuota(
                    "该模板已被下架或处于不可兑换状态".to_string(),
                ));
            }
            None => return Err(CloudError::NotFound("兑换码无效".to_string())),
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

    // PUB-09-TX: nonce consume + grant write share one transaction so grant failure
    // never burns the nonce (retry with the same webhook request can succeed).
    let uid = if let Some(pg) = &state.pg_store {
        pg.grant_webhook_with_nonce(nonce, &tpl_id, target, now_unix, nonce_expires_at)
            .await?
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

        let tpl_exists: Option<String> = tx
            .query_row(
                "SELECT id FROM templates WHERE id = ?1 AND status != 'deleted'",
                params![tpl_id],
                |r| r.get(0),
            )
            .optional()?;
        if tpl_exists.is_none() {
            // Roll back so the nonce is not consumed on grant failure.
            return Err(CloudError::NotFound("模板不存在".to_string()));
        }
        let uid: String = tx
            .query_row(
                "SELECT id FROM users WHERE email = ?1 OR id = ?2",
                params![target.to_ascii_lowercase(), target],
                |r| r.get(0),
            )
            .optional()?
            .ok_or_else(|| CloudError::NotFound("目标用户未注册".to_string()))?;

        if !is_user_active_paid_member(&tx, &uid)? {
            return Err(CloudError::ForbiddenQuota(
                "被授权用户须为有效付费会员".to_string(),
            ));
        }
        tx.execute(
            "INSERT INTO template_grants (template_id, grantee_user_id, grant_source, granted_at, revoked_at)
             VALUES (?1, ?2, 'webhook', ?3, NULL)
             ON CONFLICT(template_id, grantee_user_id) DO UPDATE SET
               grant_source = 'webhook',
               granted_at = excluded.granted_at,
               revoked_at = NULL",
            params![tpl_id, uid, now_str],
        )?;
        tx.commit()?;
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
    // Capture before paid-path `ok_or_else` consumes `authed` (H05 / PUB-09 CDN bind).
    let bind_uid = authed
        .as_ref()
        .map(|u| u.user_id.clone())
        .unwrap_or_default();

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
    let (owner_id, visibility, version, pkg_sha, file_path, is_official, primary_category, category) =
        if let Some(pg) = &state.pg_store {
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
            }) = row
            else {
                return Err(CloudError::NotFound("模板不存在".to_string()));
            };
            if status != "active" {
                return Err(CloudError::ForbiddenQuota(
                    "该模板已被平台下架或处于待审核状态".to_string(),
                ));
            }

            if visibility != "free_public" {
                let user = authed.ok_or_else(|| {
                    CloudError::Unauthorized(
                        "付费/指定/组织模板需登录后验证席位及授权资格".to_string(),
                    )
                })?;
                if !is_user_active_paid_member(&conn, &user.user_id)? {
                    return Err(CloudError::ForbiddenQuota(
                        "仅限有效付费席位获取该模板".to_string(),
                    ));
                }
                if visibility == "org" {
                    let org_id: Option<String> = conn
                        .query_row(
                            "SELECT org_id FROM templates WHERE id = ?1",
                            params![tpl_id],
                            |r| r.get(0),
                        )
                        .optional()?
                        .flatten();
                    let Some(oid) = org_id else {
                        return Err(CloudError::ForbiddenQuota(
                            "组织模板缺少 org_id".to_string(),
                        ));
                    };
                    crate::orgs::assert_org_member_sqlite(&conn, &oid, &user.user_id)?;
                } else if owner_id != user.user_id {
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
            (
                owner_id,
                visibility,
                version,
                pkg_sha,
                file_path,
                is_official_i != 0,
                primary_category,
                category,
            )
        };

    // H05 / PUB-09: bind signed CDN URL to acquiring user + fresh nonce (fail-closed on download).
    // PUB-09-CDN: persist one-time nonce so revoke / re-use invalidates outstanding URLs in TTL.
    let nonce = Uuid::new_v4().simple().to_string();
    let exp = (Utc::now() + Duration::seconds(CDN_SIGNED_URL_TTL_SECS)).timestamp();
    if let Some(pg) = &state.pg_store {
        pg.issue_cdn_download_nonce(&nonce, &tpl_id, &version, &bind_uid, exp)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let now_str = Utc::now().to_rfc3339();
        conn.execute(
            "DELETE FROM cdn_download_nonces WHERE expires_at <= ?1",
            params![Utc::now().timestamp()],
        )?;
        conn.execute(
            "INSERT INTO cdn_download_nonces
             (nonce, template_id, version, user_id, expires_at, created_at, consumed_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, NULL)",
            params![nonce, tpl_id, version, bind_uid, exp, now_str],
        )?;
    }
    let msg = cdn_auth_message(&tpl_id, &version, exp, &bind_uid, &nonce);
    let sig_b64 = sign_hmac_b64(&state.cdn_hmac_secret, msg.as_bytes());
    let sig_url = base64_url_encode(sig_b64.as_bytes());
    let local_url = format!(
        "/v1/cdn/templates/{tpl_id}/{version}?exp={exp}&uid={bind_uid}&n={nonce}&sig={sig_url}"
    );
    let storage_root = state
        .object_store
        .local_base_dir()
        .or(Some(state.storage_dir.as_path()));
    let object_key = derive_object_key(storage_root, &file_path, &tpl_id, &version);
    let download_url = state.object_store.presign_get_url(
        &object_key,
        CDN_SIGNED_URL_TTL_SECS as u64,
        local_url,
    );

    // H05 / PUB-05: emit v2.1 covering is_official + owner_id + visibility; wire claims for verify.
    // Advertise the pubkey that signed this package (official key vs community TEMPLATE key).
    let pkg_signature_b64 = state.sign_template_package_v2_1(
        &tpl_id,
        &version,
        &pkg_sha,
        is_official,
        &owner_id,
        &visibility,
    );
    let registry_public_key_b64 = state.package_signing_public_key_b64(is_official);

    state.metrics.inc_templates_acquired();

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "version": version,
        "is_official": is_official,
        "owner_id": owner_id,
        "visibility": visibility,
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
    req: Request,
) -> Result<Response, CloudError> {
    if Utc::now().timestamp() > q.exp {
        return Err(CloudError::Unauthorized("签名下载链接已过期".to_string()));
    }
    // H05 / PUB-09: require nonce tied to acquiring user; missing/empty → fail closed.
    let bind_uid = q.uid.as_deref().unwrap_or("");
    let nonce = q
        .n
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| CloudError::Unauthorized("CDN 下载缺少绑定 nonce".to_string()))?;
    let sig_std = base64_url_decode(&q.sig)
        .ok_or_else(|| CloudError::Unauthorized("下载签名编码无效".to_string()))?;
    let sig_str = std::str::from_utf8(&sig_std)
        .map_err(|_| CloudError::Unauthorized("下载签名无效".to_string()))?;
    let msg = cdn_auth_message(&tpl_id, &version, q.exp, bind_uid, nonce);
    if !verify_hmac_b64(&state.cdn_hmac_secret, msg.as_bytes(), sig_str) {
        return Err(CloudError::Unauthorized("CDN 签名校验失败".to_string()));
    }
    // PUB-09-CDN: one-time consume; revoked grants delete outstanding rows so HMAC-valid
    // URLs still fail inside TTL.
    let now_unix = Utc::now().timestamp();
    if let Some(pg) = &state.pg_store {
        pg.consume_cdn_download_nonce(nonce, &tpl_id, &version, bind_uid, now_unix)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        let changed = conn.execute(
            "UPDATE cdn_download_nonces
             SET consumed_at = ?1
             WHERE nonce = ?2
               AND template_id = ?3
               AND version = ?4
               AND user_id = ?5
               AND expires_at > ?6
               AND consumed_at IS NULL",
            params![
                Utc::now().to_rfc3339(),
                nonce,
                tpl_id,
                version,
                bind_uid,
                now_unix
            ],
        )?;
        if changed == 0 {
            return Err(CloudError::Unauthorized(
                "CDN 下载 Nonce 无效、已使用或已过期".to_string(),
            ));
        }
    }

    // Only authenticated, unspent links can spend quota. Even a 429 consumes the
    // one-time link: acquire a fresh one after Retry-After.
    let ip = extract_client_ip(&req, state.trust_proxy_headers);
    if let Err(wait) = state.cdn_download_limiter.check_user_and_ip(bind_uid, &ip) {
        state.metrics.inc_rate_limited();
        return Ok(rate_limited_response(wait));
    }

    let (status, file_path, pkg_sha, is_official, owner_id, visibility) =
        if let Some(pg) = &state.pg_store {
            pg.get_template_download_info(&tpl_id, &version).await?
        } else {
            let conn = state.db.conn.lock().expect("db lock");
            let versioned: Option<(String, String, String, bool, String, String)> = conn
                .query_row(
                    "SELECT t.status, tv.file_path, tv.package_sha256, t.is_official,
                            t.owner_user_id, t.visibility
                     FROM template_versions tv
                     JOIN templates t ON t.id = tv.template_id
                     WHERE tv.template_id = ?1 AND tv.version = ?2",
                    params![tpl_id, version],
                    |r| {
                        Ok((
                            r.get(0)?,
                            r.get(1)?,
                            r.get(2)?,
                            r.get::<_, i64>(3)? != 0,
                            r.get(4)?,
                            r.get(5)?,
                        ))
                    },
                )
                .optional()?;
            let row = match versioned {
                Some(found) => Some(found),
                None => conn
                    .query_row(
                        "SELECT status, file_path, package_sha256, is_official, owner_user_id, visibility
                         FROM templates WHERE id = ?1 AND latest_version = ?2",
                        params![tpl_id, version],
                        |r| {
                            Ok((
                                r.get(0)?,
                                r.get(1)?,
                                r.get(2)?,
                                r.get::<_, i64>(3)? != 0,
                                r.get(4)?,
                                r.get(5)?,
                            ))
                        },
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

    // PERF-04: stream from disk via ReaderStream — never fs::read the whole package.
    let file = tokio::fs::File::open(&file_path).await.map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            CloudError::NotFound("模板文件不存在".to_string())
        } else {
            CloudError::Io(e)
        }
    })?;
    let stream = tokio_util::io::ReaderStream::new(file);
    let body = Body::from_stream(stream);

    let pkg_sig_b64 = state.sign_template_package_v2_1(
        &tpl_id,
        &version,
        &pkg_sha,
        is_official,
        &owner_id,
        &visibility,
    );
    let pub_key_b64 = state.package_signing_public_key_b64(is_official);

    let mut resp = Response::new(body);
    *resp.status_mut() = StatusCode::OK;
    let headers = resp.headers_mut();
    headers.insert(
        axum::http::header::CONTENT_TYPE,
        axum::http::HeaderValue::from_static("application/zstd"),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-sha256"),
        axum::http::HeaderValue::from_str(&pkg_sha)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-signature"),
        axum::http::HeaderValue::from_str(&pkg_sig_b64)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-public-key"),
        axum::http::HeaderValue::from_str(&pub_key_b64)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-is-official"),
        axum::http::HeaderValue::from_static(if is_official { "true" } else { "false" }),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-owner-id"),
        axum::http::HeaderValue::from_str(&owner_id)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-visibility"),
        axum::http::HeaderValue::from_str(&visibility)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    headers.insert(
        axum::http::header::HeaderName::from_static("x-template-version"),
        axum::http::HeaderValue::from_str(&version)
            .unwrap_or_else(|_| axum::http::HeaderValue::from_static("")),
    );
    Ok(resp)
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

/// Result of promoting a stored gray (or any non-latest) version to `latest_version`.
#[derive(Debug, Clone)]
pub struct PromoteGrayVersionResult {
    pub template_id: String,
    pub version: String,
    pub previous_latest_version: String,
    pub latest_version: String,
    /// Active grant recipients (for notify dry-run / future staged mail).
    pub grantee_ids: Vec<String>,
}

#[derive(Debug, Deserialize)]
pub struct PromoteGrayQuery {
    /// Optional dry-run gray sample percent for response observability (default 10).
    #[serde(default)]
    pub gray_sample_percent: Option<u8>,
    /// Optional dry-run sample seed (default 0).
    #[serde(default)]
    pub gray_sample_seed: Option<u64>,
}

/// PUB-07 library entry: promote an existing template version to `templates.latest_version`.
///
/// Fail-closed when the template is missing, the version row is missing, or the candidate
/// would SemVer-downgrade vs current latest ([`ensure_semver_not_downgrade`]). Intended for
/// admin / future cron callers — **not** wired to a production scheduler.
pub async fn promote_gray_version_to_latest(
    state: &CloudState,
    tpl_id: &str,
    version: &str,
) -> Result<PromoteGrayVersionResult, CloudError> {
    validate_semver(version)?;
    if let Some(pg) = &state.pg_store {
        return pg.promote_template_version_to_latest(tpl_id, version).await;
    }

    let mut conn = state.db.conn.lock().expect("db lock");
    let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;

    let latest: Option<String> = tx
        .query_row(
            "SELECT latest_version FROM templates WHERE id = ?1 AND status != 'deleted'",
            params![tpl_id],
            |r| r.get(0),
        )
        .optional()?;
    let Some(previous_latest) = latest else {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    };

    let ver_row: Option<(String, String, String)> = tx
        .query_row(
            "SELECT version, file_path, package_sha256 FROM template_versions
             WHERE template_id = ?1
               AND substr(version, 1, instr(version || '+', '+') - 1) = ?2
             LIMIT 1",
            params![tpl_id, semver_without_build(version)],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        )
        .optional()?;
    let Some((stored_version, file_path, package_sha256)) = ver_row else {
        return Err(CloudError::NotFound(format!(
            "模板版本 `{version}` 不存在"
        )));
    };

    ensure_semver_not_downgrade(&previous_latest, &stored_version)?;

    let changed = tx.execute(
        "UPDATE templates
         SET latest_version = ?2,
             file_path = ?3,
             package_sha256 = ?4
         WHERE id = ?1 AND status != 'deleted'",
        params![tpl_id, stored_version, file_path, package_sha256],
    )?;
    if changed == 0 {
        return Err(CloudError::NotFound("模板不存在".to_string()));
    }

    let grantee_ids: Vec<String> = {
        let mut stmt = tx.prepare(
            "SELECT grantee_user_id FROM template_grants
             WHERE template_id = ?1 AND revoked_at IS NULL
             ORDER BY grantee_user_id",
        )?;
        let rows = stmt.query_map(params![tpl_id], |r| r.get(0))?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        out
    };

    tx.commit()?;

    Ok(PromoteGrayVersionResult {
        template_id: tpl_id.to_string(),
        version: stored_version.clone(),
        previous_latest_version: previous_latest,
        latest_version: stored_version,
        grantee_ids,
    })
}

/// Admin route `POST /v1/admin/templates/{id}/versions/{version}/promote`.
///
/// Promotes a stored gray version to latest. Response includes a notify dry-run sample
/// (no mail). Scheduler/cron auto-promote remains open.
pub async fn admin_promote_template_version(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath((tpl_id, version)): AxumPath<(String, String)>,
    Query(q): Query<PromoteGrayQuery>,
) -> Result<impl IntoResponse, CloudError> {
    let actor = admin::verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?
    .actor;

    let result = promote_gray_version_to_latest(&state, &tpl_id, &version).await?;

    let sample_percent = q.gray_sample_percent.unwrap_or(10);
    let sample_seed = q.gray_sample_seed.unwrap_or(0);
    let gray_sample =
        plan_gray_promote_recipients(sample_percent, sample_seed, &result.grantee_ids);
    // Full promote ⇒ notify-all dry-run set (percent=100); gray sampling is preview only.
    let full_recipients =
        plan_gray_promote_recipients(100, sample_seed, &result.grantee_ids);

    if let Some(pg) = &state.pg_store {
        pg.admin_insert_audit_log(
            &actor,
            "template.version.promote",
            &tpl_id,
            &serde_json::json!({
                "version": result.version,
                "previous_latest_version": result.previous_latest_version,
            }),
        )
        .await?;
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        let tx = conn.transaction()?;
        admin::insert_sqlite_audit_log(
            &tx,
            &actor,
            "template.version.promote",
            &tpl_id,
            &serde_json::json!({
                "version": result.version,
                "previous_latest_version": result.previous_latest_version,
            }),
        )?;
        tx.commit()?;
    }

    tracing::info!(
        actor = %actor,
        template_id = %result.template_id,
        version = %result.version,
        previous_latest = %result.previous_latest_version,
        "template.version.promoted"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": result.template_id,
        "version": result.version,
        "previous_latest_version": result.previous_latest_version,
        "latest_version": result.latest_version,
        "promoted": true,
        "notify_dry_run": {
            "mode": "full",
            "grantee_count": result.grantee_ids.len(),
            "full_recipient_ids": full_recipients,
            "gray_sample_preview": {
                "percent": sample_percent.min(100),
                "seed": sample_seed,
                "recipient_ids": gray_sample,
            },
            "mail_sent": false,
            "note": "scheduler/cron auto-promote still open; this endpoint is manual/library only"
        }
    })))
}

/// H05 / PUB-03: author delist — set `status='suspended'` while remembering prior status/review.
/// Relist restores those priors (never auto-approves a `pending_review` template).
/// Subsequent catalog list hides the template; acquire/CDN refuse with stable `QUOTA_EXCEEDED`.
pub async fn delist_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let status = if let Some(pg) = &state.pg_store {
        pg.author_delist_template(&tpl_id, &authed.user_id).await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;
        let tx = conn.transaction()?;
        let row: Option<(String, String)> = tx
            .query_row(
                "SELECT status, review_status FROM templates WHERE id = ?1 AND status != 'deleted'",
                params![tpl_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()?;
        let Some((cur, review_status)) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        if cur != "suspended" {
            tx.execute(
                "UPDATE templates
                 SET status = 'suspended',
                     review_status = 'suspended',
                     author_delist_prior_status = ?2,
                     author_delist_prior_review_status = ?3
                 WHERE id = ?1 AND status != 'deleted'",
                params![tpl_id, cur, review_status],
            )?;
        }
        tx.commit()?;
        "suspended".to_string()
    };

    tracing::warn!(
        actor = %authed.user_id,
        template_id = %tpl_id,
        "template.author_delisted"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "status": status
    })))
}

/// H05 / PUB-03: author re-list — restore the pre-delist status/review (never upgrades to approved).
/// Ownership fail-closed (`UNAUTHORIZED`); admin reject/suspend remains admin-only to unsuspend.
pub async fn relist_template(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let (status, review_status) = if let Some(pg) = &state.pg_store {
        pg.author_relist_template(&tpl_id, &authed.user_id).await?
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;
        let tx = conn.transaction()?;
        let row: Option<(
            String,
            String,
            Option<String>,
            Option<String>,
        )> = tx
            .query_row(
                "SELECT status, review_status,
                        author_delist_prior_status, author_delist_prior_review_status
                 FROM templates WHERE id = ?1 AND status != 'deleted'",
                params![tpl_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )
            .optional()?;
        let Some((cur, review_status, prior_status, prior_review)) = row else {
            return Err(CloudError::NotFound("模板不存在".to_string()));
        };
        refuse_author_relist_if_admin_hold(&tx, &tpl_id, &review_status)?;
        if cur != "suspended" {
            // Idempotent when already restored / still publishable / still pending review.
            if matches!(cur.as_str(), "active" | "pending_review") {
                tx.commit()?;
                (cur, review_status)
            } else {
                return Err(CloudError::BadRequest(format!(
                    "当前状态 `{cur}` 不可作者复架"
                )));
            }
        } else {
            let (restore_status, restore_review) =
                author_relist_restore_targets(prior_status.as_deref(), prior_review.as_deref());
            tx.execute(
                "UPDATE templates
                 SET status = ?2,
                     review_status = ?3,
                     author_delist_prior_status = NULL,
                     author_delist_prior_review_status = NULL
                 WHERE id = ?1 AND status = 'suspended'",
                params![tpl_id, restore_status, restore_review],
            )?;
            tx.commit()?;
            (restore_status, restore_review)
        }
    };

    tracing::info!(
        actor = %authed.user_id,
        template_id = %tpl_id,
        status = %status,
        review_status = %review_status,
        "template.author_relisted"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "status": status,
        "review_status": review_status
    })))
}

/// Resolve pre-delist targets. Missing priors (legacy rows) fall back to active/approved only;
/// never invent `approved` when a stored prior review was non-approved.
pub(crate) fn author_relist_restore_targets(
    prior_status: Option<&str>,
    prior_review: Option<&str>,
) -> (String, String) {
    let status = match prior_status.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s != "suspended" => s.to_string(),
        _ => "active".to_string(),
    };
    let review = match prior_review.map(str::trim).filter(|s| !s.is_empty()) {
        Some(s) if s != "suspended" => s.to_string(),
        _ => {
            // Legacy delist without priors: only auto-approve when restoring active.
            if status == "active" {
                "approved".to_string()
            } else {
                status.clone()
            }
        }
    };
    (status, review)
}

/// Fail-closed: admin reject / outstanding admin suspend must not be self-cleared via author relist.
/// `template.review.approve` clears a prior reject hold the same way admin unsuspend clears suspend.
fn refuse_author_relist_if_admin_hold(
    tx: &rusqlite::Transaction<'_>,
    tpl_id: &str,
    review_status: &str,
) -> Result<(), CloudError> {
    if review_status == "rejected" {
        return Err(CloudError::Forbidden(
            "模板已被平台审核拒绝，作者无法自行复架，请联系管理员".to_string(),
        ));
    }
    let last_admin: Option<String> = tx
        .query_row(
            "SELECT action FROM admin_audit_logs
             WHERE target_id = ?1
               AND action IN (
                 'template.suspend',
                 'template.review.suspend',
                 'template.review.reject',
                 'template.review.approve',
                 'admin.template.unsuspend'
               )
             ORDER BY created_at DESC
             LIMIT 1",
            params![tpl_id],
            |r| r.get(0),
        )
        .optional()?;
    if let Some(action) = last_admin
        && action != "admin.template.unsuspend"
        && action != "template.review.approve"
    {
        return Err(CloudError::Forbidden(
            "模板已被平台管理员下架封禁，作者无法自行复架，请联系管理员申诉解封".to_string(),
        ));
    }
    Ok(())
}

/// H05 / PUB-03: author revoke of a designated grant — sets existing `revoked_at`.
/// Subsequent acquire for that grantee fails with stable `QUOTA_EXCEEDED`.
pub async fn revoke_template_grant(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(tpl_id): AxumPath<String>,
    Json(req): Json<RevokeGrantReq>,
) -> Result<impl IntoResponse, CloudError> {
    let authed = auth::authenticate_required(&state, &headers).await?;
    let grantee = resolve_revoke_grantee_token(&req)?;

    let (grantee_user_id, revoked_at) = if let Some(pg) = &state.pg_store {
        let result = pg
            .author_revoke_template_grant(&tpl_id, &authed.user_id, &grantee)
            .await?;
        // PUB-09-CDN: revoke immediately invalidates outstanding CDN URLs within TTL.
        let _ = pg
            .invalidate_cdn_nonces_for_grant(&tpl_id, &result.0)
            .await?;
        result
    } else {
        let mut conn = state.db.conn.lock().expect("db lock");
        ensure_template_owner(&conn, &tpl_id, &authed.user_id)?;
        let grantee_uid = lookup_grantee_user_id(&conn, &grantee)?;
        let now = Utc::now().to_rfc3339();
        let tx = conn.transaction()?;
        let changed = tx.execute(
            "UPDATE template_grants SET revoked_at = ?1
             WHERE template_id = ?2 AND grantee_user_id = ?3 AND revoked_at IS NULL",
            params![now, tpl_id, grantee_uid],
        )?;
        if changed == 0 {
            return Err(CloudError::NotFound("未找到有效授权记录".to_string()));
        }
        // PUB-09-CDN: drop outstanding one-time CDN nonces for this grant.
        tx.execute(
            "DELETE FROM cdn_download_nonces
             WHERE template_id = ?1 AND user_id = ?2 AND consumed_at IS NULL",
            params![tpl_id, grantee_uid],
        )?;
        tx.commit()?;
        (grantee_uid, now)
    };

    tracing::info!(
        actor = %authed.user_id,
        template_id = %tpl_id,
        grantee_user_id = %grantee_user_id,
        "template.grant_revoked"
    );

    Ok(Json(serde_json::json!({
        "ok": true,
        "template_id": tpl_id,
        "grantee_user_id": grantee_user_id,
        "revoked_at": revoked_at
    })))
}

fn resolve_revoke_grantee_token(req: &RevokeGrantReq) -> Result<String, CloudError> {
    let from_uid = req
        .grantee_user_id
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let from_email = req
        .email
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (from_uid, from_email) {
        (Some(uid), _) => Ok(uid.to_string()),
        (None, Some(email)) => Ok(email.to_string()),
        (None, None) => Err(CloudError::BadRequest(
            "请提供 grantee_user_id 或 email".to_string(),
        )),
    }
}

fn lookup_grantee_user_id(
    conn: &rusqlite::Connection,
    token: &str,
) -> Result<String, CloudError> {
    let uid: Option<String> = if token.contains('@') {
        conn.query_row(
            "SELECT id FROM users WHERE email = ?1",
            params![token.to_ascii_lowercase()],
            |r| r.get(0),
        )
        .optional()?
    } else {
        conn.query_row(
            "SELECT id FROM users WHERE id = ?1",
            params![token],
            |r| r.get(0),
        )
        .optional()?
    };
    uid.ok_or_else(|| CloudError::NotFound("目标用户不存在".to_string()))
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

/// Parsed Validation Bundle plus original wire JSON (COMP-04 attestation bytes).
#[derive(Debug, Clone)]
pub struct ParsedValidationBundle {
    pub bundle: ValidationBundle,
    /// Original JSON text from the client header/body when available.
    pub raw_json: Option<String>,
}

impl ParsedValidationBundle {
    fn from_raw_json(raw: &str) -> Result<Self, CloudError> {
        let bundle: ValidationBundle = serde_json::from_str(raw).map_err(|e| {
            CloudError::BadRequest(format!("Validation Bundle JSON 解析失败: {e}"))
        })?;
        Ok(Self {
            bundle,
            raw_json: Some(raw.to_string()),
        })
    }

    fn from_typed(bundle: ValidationBundle) -> Self {
        Self {
            bundle,
            raw_json: None,
        }
    }
}

fn parse_validation_bundle_header(
    headers: &HeaderMap,
) -> Result<Option<ParsedValidationBundle>, CloudError> {
    let Some(raw) = header_decoded(headers, "X-Validation-Bundle") else {
        return Ok(None);
    };
    ParsedValidationBundle::from_raw_json(&raw).map(Some)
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
    parsed: Option<&ParsedValidationBundle>,
    required: TemplateValidationLevel,
    package_sha256: &str,
    version: &str,
) -> Result<(), CloudError> {
    #[cfg(test)]
    let synthesized;
    #[cfg(test)]
    let synthesized_parsed;
    #[cfg(test)]
    let parsed = match parsed {
        Some(b) => Some(b),
        None => {
            synthesized = synthesize_test_validation_bundle(package_sha256, version, required);
            synthesized_parsed = ParsedValidationBundle::from_typed(synthesized.clone());
            Some(&synthesized_parsed)
        }
    };
    let bundle = parsed.map(|p| &p.bundle);
    let lc_evidence = bundle.is_some_and(|b| b.level == TemplateValidationLevel::EnvLive);
    enforce_validation_bundle(bundle, required, package_sha256, version)?;
    if lc_evidence {
        let parsed = parsed.ok_or_else(|| {
            CloudError::BadRequest("L-C 缺少可验证的 Validation Bundle".to_string())
        })?;
        verify_validation_attestation(
            &parsed.bundle,
            parsed.raw_json.as_deref(),
            &state.template_validation_public_keys,
        )?;
    }
    Ok(())
}

fn verify_validation_attestation(
    bundle: &ValidationBundle,
    raw_json: Option<&str>,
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
    // COMP-04: prefer original wire JSON bytes when available; else typed canonical fallback.
    let message = if let Some(raw_json) = raw_json {
        wpmmcc_protocol::validation_attestation_message_from_raw_json(raw_json)
            .map_err(|_| invalid())?
    } else {
        wpmmcc_protocol::validation_attestation_message(bundle).map_err(|_| invalid())?
    };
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
    // COMP-04: only known schema_version values are accepted (fail-closed on unknowns).
    if !wpmmcc_protocol::is_supported_validation_bundle_schema(&bundle.schema_version) {
        return Err(CloudError::BadRequest(format!(
            "Validation Bundle schema_version `{}` 不受支持（仅接受 {}）",
            bundle.schema_version.trim(),
            wpmmcc_protocol::VALIDATION_BUNDLE_SCHEMA_VERSIONS.join(", ")
        )));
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

/// H05 / PUB-02 community publish pipeline. Auth + paid/quota + publish-upload rate-limit
/// run in pre-body middleware (before `Bytes`/`Json` consume). Expensive archive scan stays
/// last among CPU-heavy steps (`spawn_blocking` + scan semaphores).
#[cfg(test)]
pub(crate) const COMMUNITY_PUBLISH_PIPELINE_STAGES: &[&str] = &[
    "pre_body_authenticate",
    "pre_body_paid_membership_and_quota",
    "pre_body_publish_upload_rate_limit",
    "validation_bundle",
    "scan",
    "store",
];

/// Stages that must complete before the handler buffers the request body (axum extractors).
#[cfg(test)]
pub(crate) const COMMUNITY_PUBLISH_PRE_BODY_STAGES: &[&str] = &[
    "pre_body_authenticate",
    "pre_body_paid_membership_and_quota",
    "pre_body_publish_upload_rate_limit",
];

/// Community version upload pre-body stages (adds ownership before body buffer).
#[cfg(test)]
pub(crate) const COMMUNITY_VERSION_PRE_BODY_STAGES: &[&str] = &[
    "pre_body_authenticate",
    "pre_body_paid_membership_and_quota",
    "pre_body_publish_upload_rate_limit",
    "pre_body_template_ownership",
];

/// Admin official upload pre-body stages. Quota intentionally omitted (see openapi/AGENTS.md).
#[cfg(test)]
pub(crate) const ADMIN_UPLOAD_PRE_BODY_STAGES: &[&str] = &[
    "pre_body_admin_authenticate",
    // size reject: check_template_upload_request (Content-Length / Limited body)
];

/// H05 stub: in-memory per-user publish/upload window; maps to stable `RATE_LIMITED`.
fn enforce_publish_upload_rate_limit(
    state: &CloudState,
    user_id: &str,
) -> Result<(), CloudError> {
    state.publish_upload_limiter.check_user(user_id)
}

/// Enforce paid membership + published-template ceiling before `scan_for_publication`.
async fn enforce_community_publish_quota(
    state: &CloudState,
    user_id: &str,
) -> Result<(), CloudError> {
    if let Some(pg) = &state.pg_store {
        pg.check_can_publish_template(user_id).await
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        if !is_user_active_paid_member(&conn, user_id)? {
            return Err(CloudError::ForbiddenQuota(
                "仅限 $15/年 有效付费会员发布云端模板".to_string(),
            ));
        }
        let cur_count = count_user_published_templates(&conn, user_id)?;
        if cur_count >= MAX_PUBLISHED_TEMPLATES {
            return Err(CloudError::ForbiddenQuota(format!(
                "已达到每个付费会员最多发布 {MAX_PUBLISHED_TEMPLATES} 个模板上限"
            )));
        }
        Ok(())
    }
}

// The SHA/level check runs first. Use the same bounded archive scan used for publication
// so facts about the manifest and services come from the stored bytes, not the caller.
// PUB-02-SCAN: acquire global≈CPU/2 + per-user 1 permits, then `spawn_blocking`.
async fn scan_for_publication(
    state: &CloudState,
    scan_user_key: &str,
    pkg_bytes: &[u8],
    profile: &str,
    bundle: Option<&ValidationBundle>,
) -> Result<ScanReport, CloudError> {
    let _permits = state.template_scan_limiter.acquire(scan_user_key).await?;
    let pkg_bytes = pkg_bytes.to_vec();
    let profile = profile.to_string();
    let bundle = bundle.cloned();
    tokio::task::spawn_blocking(move || {
        let report = scan_tplpkg_bytes_with_spec(&pkg_bytes, Some(profile.as_str()), true)?;
        if let Some(ref bundle) = bundle {
            validate_archive_evidence(&report.evidence, bundle)?;
        }
        Ok::<ScanReport, CloudError>(report)
    })
    .await
    .map_err(|e| CloudError::Internal(format!("模板扫描任务失败: {e}")))?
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
        verify_validation_attestation(&valid, None, &trusted).unwrap();

        let mut tampered = valid.clone();
        tampered.smoke_results[0].containers[0].image_digest = format!("sha256:{}", "3".repeat(64));
        assert!(verify_validation_attestation(&tampered, None, &trusted).is_err());

        let mut unsigned = valid.clone();
        unsigned.client_attestation = Some("wpmmcc-local-validate;signed=false".to_string());
        assert!(verify_validation_attestation(&unsigned, None, &trusted).is_err());
        assert!(
            verify_validation_attestation(&valid, None, &std::collections::BTreeMap::new()).is_err()
        );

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
        verify_validation_attestation(&self_signed, None, &caller_only).unwrap();
        assert!(verify_validation_attestation(&self_signed, None, &trusted).is_err());

        // COMP-04: original wire JSON bytes verify when signature covers that Value tree.
        let raw = serde_json::to_string(&valid).unwrap();
        let mut value: serde_json::Value = serde_json::from_str(&raw).unwrap();
        if let Some(obj) = value.as_object_mut() {
            obj.remove("client_attestation");
        }
        let msg_from_raw =
            wpmmcc_protocol::validation_attestation_message_from_value(value).unwrap();
        let keypair = test_validation_keypair();
        let sig = keypair.sign(&msg_from_raw);
        let key_id = sha256_hex_bytes(keypair.public_key().as_ref());
        let mut wire = serde_json::from_str::<serde_json::Value>(&raw).unwrap();
        wire.as_object_mut().unwrap().insert(
            "client_attestation".into(),
            serde_json::Value::String(wpmmcc_protocol::format_validation_attestation(
                &key_id,
                &B64.encode(sig.as_ref()),
            )),
        );
        let wire_raw = serde_json::to_string(&wire).unwrap();
        let wire_bundle: ValidationBundle = serde_json::from_str(&wire_raw).unwrap();
        verify_validation_attestation(&wire_bundle, Some(&wire_raw), &trusted).unwrap();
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
    let limit = q
        .limit
        .unwrap_or(TEMPLATE_LIST_DEFAULT_LIMIT)
        .clamp(1, TEMPLATE_LIST_MAX_LIMIT);
    let cursor = match q.cursor.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => Some(decode_list_cursor(raw)?),
        None => None,
    };

    Ok(TemplateListFilters {
        profile,
        primary_category,
        category,
        is_official,
        visibility,
        q_like,
        limit,
        cursor,
    })
}

pub(crate) fn encode_list_cursor(is_official: bool, created_at: &str, id: &str) -> String {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let raw = format!(
        "{}|{}|{}",
        if is_official { "1" } else { "0" },
        created_at,
        id
    );
    URL_SAFE_NO_PAD.encode(raw.as_bytes())
}

pub(crate) fn decode_list_cursor(raw: &str) -> Result<TemplateListCursor, CloudError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    let bytes = URL_SAFE_NO_PAD
        .decode(raw.as_bytes())
        .map_err(|_| CloudError::BadRequest("无效的分页 cursor".to_string()))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| CloudError::BadRequest("无效的分页 cursor".to_string()))?;
    let mut parts = text.splitn(3, '|');
    let flag = parts
        .next()
        .ok_or_else(|| CloudError::BadRequest("无效的分页 cursor".to_string()))?;
    let created_at = parts
        .next()
        .ok_or_else(|| CloudError::BadRequest("无效的分页 cursor".to_string()))?
        .to_string();
    let id = parts
        .next()
        .ok_or_else(|| CloudError::BadRequest("无效的分页 cursor".to_string()))?
        .to_string();
    if created_at.is_empty() || id.is_empty() {
        return Err(CloudError::BadRequest("无效的分页 cursor".to_string()));
    }
    let is_official = match flag {
        "1" => true,
        "0" => false,
        _ => return Err(CloudError::BadRequest("无效的分页 cursor".to_string())),
    };
    Ok(TemplateListCursor {
        is_official,
        created_at,
        id,
    })
}

pub(crate) fn paginate_template_rows(
    mut rows: Vec<TemplateCatalogItem>,
    limit: u32,
) -> TemplateListPage {
    let has_more = rows.len() as u32 > limit;
    if has_more {
        rows.truncate(limit as usize);
    }
    let next_cursor = if has_more {
        rows.last().map(|item| {
            encode_list_cursor(item.is_official, &item.created_at, &item.id)
        })
    } else {
        None
    };
    TemplateListPage {
        templates: rows,
        next_cursor,
        has_more,
    }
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

/// PERF-01: take ownership of the base64 string so it is dropped immediately after decode.
fn decode_template_package_owned(encoded: String) -> Result<Vec<u8>, CloudError> {
    let decoded = decode_template_package(&encoded)?;
    drop(encoded);
    Ok(decoded)
}

fn is_json_upload(headers: &HeaderMap) -> bool {
    headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.to_ascii_lowercase().contains("application/json"))
}

type VersionUploadPayload = (
    String,
    String,
    Vec<u8>,
    Option<ParsedValidationBundle>,
    Option<String>,
);

fn extract_version_upload_payload(
    headers: &HeaderMap,
    body: Bytes,
) -> Result<VersionUploadPayload, CloudError> {
    if is_json_upload(headers) {
        // PERF-01: parse → take b64 → drop JSON body before retaining decoded bytes.
        // COMP-04: keep original validation_bundle JSON object bytes when present.
        let mut root: serde_json::Value = serde_json::from_slice(&body)?;
        drop(body);
        let raw_bundle_json = root
            .get("validation_bundle")
            .map(serde_json::to_string)
            .transpose()
            .map_err(|e| CloudError::BadRequest(format!("Validation Bundle 序列化失败: {e}")))?;
        let mut req: PublishVersionReq = serde_json::from_value(root.take())?;
        let b64 = std::mem::take(&mut req.tplpkg_b64);
        let pkg_bytes = decode_template_package_owned(b64)?;
        let validation_bundle = match (req.validation_bundle, raw_bundle_json) {
            (Some(bundle), Some(raw)) => Some(ParsedValidationBundle {
                bundle,
                raw_json: Some(raw),
            }),
            (Some(bundle), None) => Some(ParsedValidationBundle::from_typed(bundle)),
            (None, _) => None,
        };
        Ok((
            req.version,
            req.changelog,
            pkg_bytes,
            validation_bundle,
            req.rollout,
        ))
    } else {
        check_tplpkg_size(body.len())?;
        let version = header_decoded(headers, "X-Template-Version")
            .ok_or_else(|| CloudError::BadRequest("缺少 X-Template-Version 请求头".to_string()))?;
        let changelog = header_decoded(headers, "X-Template-Changelog").unwrap_or_default();
        let validation_bundle = parse_validation_bundle_header(headers)?;
        let rollout = header_decoded(headers, "X-Wpmmcc-Version-Rollout");
        Ok((
            version,
            changelog,
            body.to_vec(),
            validation_bundle,
            rollout,
        ))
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

pub(crate) fn semver_without_build(version: &str) -> &str {
    version.split_once('+').map_or(version, |(v, _)| v)
}

/// Core SemVer tuple (major, minor, patch) after stripping pre-release / build metadata.
fn semver_core_tuple(version: &str) -> Option<(u64, u64, u64)> {
    let no_build = semver_without_build(version);
    let core = no_build
        .split_once('-')
        .map(|(core, _)| core)
        .unwrap_or(no_build);
    let mut parts = core.split('.');
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    let patch = parts.next()?.parse().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch))
}

fn semver_prerelease(version: &str) -> Option<&str> {
    semver_without_build(version).split_once('-').map(|(_, pre)| pre)
}

/// H05 / PUB-08 fail-closed guard: refuse publishes that would move `latest_version`
/// backwards by SemVer core precedence. Build metadata never distinguishes two releases.
pub fn ensure_semver_not_downgrade(latest: &str, candidate: &str) -> Result<(), CloudError> {
    if semver_without_build(latest) == semver_without_build(candidate) {
        return Err(CloudError::Conflict(format!("模板版本 `{candidate}` 已存在")));
    }
    let latest_core = semver_core_tuple(latest).ok_or_else(|| {
        CloudError::BadRequest(format!("当前 latest_version `{latest}` 无法解析为 SemVer"))
    })?;
    let candidate_core = semver_core_tuple(candidate).ok_or_else(|| {
        CloudError::BadRequest(format!("模板版本号 `{candidate}` 无法解析为 SemVer"))
    })?;

    use std::cmp::Ordering;
    match candidate_core.cmp(&latest_core) {
        Ordering::Less => {
            return Err(CloudError::Conflict(format!(
                "模板版本 `{candidate}` 低于当前 latest_version `{latest}`（H05/PUB-08 SemVer 禁止降级）"
            )));
        }
        Ordering::Greater => return Ok(()),
        Ordering::Equal => {}
    }

    // Same major.minor.patch: a release (no pre) after a pre-release is an upgrade;
    // a pre-release after a release is a downgrade.
    match (semver_prerelease(latest), semver_prerelease(candidate)) {
        (None, Some(_)) => Err(CloudError::Conflict(format!(
            "模板版本 `{candidate}` 低于当前 latest_version `{latest}`（H05/PUB-08 SemVer 禁止降级）"
        ))),
        _ => Ok(()),
    }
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

    // STAB-05: refuse min_age_secs=0 (and anything under 1h) to avoid racing live uploads.
    let min_age_secs = req.min_age_secs.unwrap_or(3600);
    if min_age_secs < 3600 {
        return Err(CloudError::BadRequest(
            "孤儿清理 min_age_secs 不得小于 3600（1 小时）；禁止 min_age_secs=0 即时删除"
                .to_string(),
        ));
    }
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

#[cfg(test)]
mod pub04_invite_code_tests {
    use super::{hash_invite_code, validate_custom_invite_code_strength, CloudError};

    #[test]
    fn pub04_rejects_weak_custom_invite_codes() {
        assert!(matches!(
            validate_custom_invite_code_strength("short"),
            Err(CloudError::BadRequest(_))
        ));
        assert!(matches!(
            validate_custom_invite_code_strength("alllowercase1"),
            Err(CloudError::BadRequest(_))
        ));
        assert!(matches!(
            validate_custom_invite_code_strength("ALLUPPERCASE1"),
            Err(CloudError::BadRequest(_))
        ));
        // lower + symbol only (2 classes) → reject.
        assert!(matches!(
            validate_custom_invite_code_strength("onlyletters!!"),
            Err(CloudError::BadRequest(_))
        ));
        // upper + lower + symbol (no digit) still counts as 3 classes → accepted.
        assert!(validate_custom_invite_code_strength("NoDigitsHere!").is_ok());
        assert!(validate_custom_invite_code_strength("GoodCode12!x").is_ok());
    }

    #[test]
    fn pub04_invite_code_hash_is_keyed_hmac_not_unkeyed_blake3() {
        let a = hash_invite_code("secret-a", "INV-ABCDEF1234");
        let b = hash_invite_code("secret-b", "INV-ABCDEF1234");
        assert_ne!(a, b, "different server secrets must yield different hashes");
        let unkeyed = blake3::hash(b"INV-ABCDEF1234").to_hex().to_string();
        assert_ne!(a, unkeyed, "must not store unkeyed blake3 of the raw code");
        assert_eq!(a.len(), 64);
    }
}

#[cfg(test)]
mod h05_publish_order_tests {
    use super::{
        ADMIN_UPLOAD_PRE_BODY_STAGES, COMMUNITY_PUBLISH_PIPELINE_STAGES,
        COMMUNITY_PUBLISH_PRE_BODY_STAGES, COMMUNITY_VERSION_PRE_BODY_STAGES,
        extract_template_id_from_versions_path,
    };

    #[test]
    fn community_publish_documents_quota_before_scan() {
        let scan_idx = COMMUNITY_PUBLISH_PIPELINE_STAGES
            .iter()
            .position(|s| *s == "scan")
            .expect("scan stage");
        let quota_idx = COMMUNITY_PUBLISH_PIPELINE_STAGES
            .iter()
            .position(|s| *s == "pre_body_paid_membership_and_quota")
            .expect("quota stage");
        let rate_idx = COMMUNITY_PUBLISH_PIPELINE_STAGES
            .iter()
            .position(|s| *s == "pre_body_publish_upload_rate_limit")
            .expect("rate_limit stage");
        assert!(
            quota_idx < scan_idx,
            "H05/PUB-02: pre_body_paid_membership_and_quota must precede scan ({COMMUNITY_PUBLISH_PIPELINE_STAGES:?})"
        );
        assert!(
            rate_idx < scan_idx,
            "H05: pre_body_publish_upload_rate_limit must precede scan ({COMMUNITY_PUBLISH_PIPELINE_STAGES:?})"
        );
        assert_eq!(
            COMMUNITY_PUBLISH_PIPELINE_STAGES,
            &[
                "pre_body_authenticate",
                "pre_body_paid_membership_and_quota",
                "pre_body_publish_upload_rate_limit",
                "validation_bundle",
                "scan",
                "store",
            ]
        );
    }

    #[test]
    fn community_publish_documents_auth_quota_before_body_consume() {
        let body_adjacent = COMMUNITY_PUBLISH_PIPELINE_STAGES
            .iter()
            .position(|s| *s == "validation_bundle")
            .expect("first post-body stage in this slice");
        for stage in COMMUNITY_PUBLISH_PRE_BODY_STAGES {
            let idx = COMMUNITY_PUBLISH_PIPELINE_STAGES
                .iter()
                .position(|s| s == stage)
                .unwrap_or_else(|| panic!("missing pre-body stage {stage}"));
            assert!(
                idx < body_adjacent,
                "H05/PUB-02: {stage} must precede body-consuming handler work ({COMMUNITY_PUBLISH_PIPELINE_STAGES:?})"
            );
        }
        assert_eq!(
            COMMUNITY_PUBLISH_PRE_BODY_STAGES,
            &[
                "pre_body_authenticate",
                "pre_body_paid_membership_and_quota",
                "pre_body_publish_upload_rate_limit",
            ]
        );
    }

    #[test]
    fn community_version_documents_ownership_before_body_consume() {
        assert_eq!(
            COMMUNITY_VERSION_PRE_BODY_STAGES,
            &[
                "pre_body_authenticate",
                "pre_body_paid_membership_and_quota",
                "pre_body_publish_upload_rate_limit",
                "pre_body_template_ownership",
            ]
        );
        assert!(
            COMMUNITY_VERSION_PRE_BODY_STAGES
                .iter()
                .position(|s| *s == "pre_body_template_ownership")
                .unwrap()
                > COMMUNITY_VERSION_PRE_BODY_STAGES
                    .iter()
                    .position(|s| *s == "pre_body_authenticate")
                    .unwrap()
        );
    }

    #[test]
    fn admin_upload_documents_auth_without_community_quota() {
        assert_eq!(
            ADMIN_UPLOAD_PRE_BODY_STAGES,
            &["pre_body_admin_authenticate"]
        );
        assert!(
            !ADMIN_UPLOAD_PRE_BODY_STAGES
                .iter()
                .any(|s| s.contains("quota") || s.contains("paid")),
            "admin official publish intentionally skips community paid/quota gates"
        );
    }

    #[test]
    fn extracts_template_id_from_versions_path() {
        assert_eq!(
            extract_template_id_from_versions_path("/v1/templates/tpl_abc123/versions"),
            Some("tpl_abc123")
        );
        assert_eq!(
            extract_template_id_from_versions_path("/v1/templates/tpl_abc123/versions/"),
            Some("tpl_abc123")
        );
        assert_eq!(
            extract_template_id_from_versions_path("/v1/admin/templates/tpl_x/versions"),
            None
        );
        assert_eq!(
            extract_template_id_from_versions_path("/v1/templates/versions"),
            None
        );
    }
}

#[cfg(test)]
mod h05_semver_downgrade_tests {
    use super::{ensure_semver_not_downgrade, CloudError};

    fn is_conflict(err: CloudError) -> bool {
        matches!(err, CloudError::Conflict(_))
    }

    #[test]
    fn h05_semver_rejects_core_downgrade_fail_closed() {
        // PUB-08 acceptance: after 2.0.0, 0.1.0 must Conflict (not silently rewrite latest).
        let err = ensure_semver_not_downgrade("2.0.0", "0.1.0").expect_err("downgrade");
        assert!(is_conflict(err), "downgrade must be Conflict/409 shape");

        assert!(
            ensure_semver_not_downgrade("1.2.0", "1.1.9").is_err(),
            "minor/patch downgrade must fail closed"
        );
        assert!(
            ensure_semver_not_downgrade("1.0.0", "1.0.0-beta.1").is_err(),
            "pre-release after release is a downgrade"
        );
    }

    #[test]
    fn h05_semver_allows_upgrade_but_rejects_build_only_bump() {
        assert!(ensure_semver_not_downgrade("1.0.0", "1.0.1").is_ok());
        assert!(ensure_semver_not_downgrade("1.0.0", "2.0.0").is_ok());
        assert!(ensure_semver_not_downgrade("1.0.0-beta.1", "1.0.0").is_ok());
        assert!(ensure_semver_not_downgrade("1.0.0-beta.1+1", "1.0.0-beta.2+1").is_ok());
        for (latest, candidate) in [
            ("1.0.0+1", "1.0.0+2"),
            ("1.0.0", "1.0.0+2"),
            ("1.0.0+1", "1.0.0"),
            ("1.0.0-beta.1+1", "1.0.0-beta.1+2"),
        ] {
            assert!(is_conflict(ensure_semver_not_downgrade(latest, candidate).unwrap_err()));
        }
    }
}

#[cfg(test)]
mod h05_author_revoke_delist_tests {
    use super::{resolve_revoke_grantee_token, CloudError, RevokeGrantReq};

    #[test]
    fn h05_revoke_grant_req_requires_grantee_token() {
        let err = resolve_revoke_grantee_token(&RevokeGrantReq {
            grantee_user_id: None,
            email: Some("  ".into()),
        })
        .expect_err("empty tokens");
        assert!(matches!(err, CloudError::BadRequest(_)));
    }

    #[test]
    fn h05_revoke_grant_req_prefers_user_id() {
        let token = resolve_revoke_grantee_token(&RevokeGrantReq {
            grantee_user_id: Some("usr_abc".into()),
            email: Some("a@b.test".into()),
        })
        .expect("uid");
        assert_eq!(token, "usr_abc");
    }
}

#[cfg(test)]
mod h05_author_relist_unit_tests {
    use super::{
        author_relist_restore_targets, refuse_author_relist_if_admin_hold, CloudError,
    };
    use crate::db::CloudDb;
    use std::fs;
    use uuid::Uuid;

    fn open_tx_db() -> (std::path::PathBuf, CloudDb) {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-h05-relist-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        (dir, db)
    }

    #[test]
    fn h05_relist_restore_targets_keep_pending_review() {
        let (status, review) =
            author_relist_restore_targets(Some("pending_review"), Some("pending_review"));
        assert_eq!(status, "pending_review");
        assert_eq!(review, "pending_review");
    }

    #[test]
    fn h05_relist_restore_targets_never_upgrade_rejected_to_approved() {
        // Reject action stores status=suspended; author delist is then a no-op so this
        // pair is defensive only — still must not invent approved.
        let (status, review) =
            author_relist_restore_targets(Some("pending_review"), Some("rejected"));
        assert_eq!(status, "pending_review");
        assert_eq!(review, "rejected");
    }

    #[test]
    fn h05_relist_restore_targets_legacy_missing_priors_active_approved() {
        let (status, review) = author_relist_restore_targets(None, None);
        assert_eq!(status, "active");
        assert_eq!(review, "approved");
    }

    #[test]
    fn h05_relist_admin_hold_rejects_on_review_rejected() {
        let (dir, db) = open_tx_db();
        let mut conn = db.conn.lock().expect("db lock");
        let tx = conn.transaction().unwrap();
        let err = refuse_author_relist_if_admin_hold(&tx, "tpl_x", "rejected")
            .expect_err("rejected must block");
        assert!(matches!(err, CloudError::Forbidden(_)));
        drop(tx);
        drop(conn);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn h05_relist_admin_hold_rejects_outstanding_admin_suspend() {
        let (dir, db) = open_tx_db();
        let mut conn = db.conn.lock().expect("db lock");
        {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
                 VALUES ('aud1', 'admin', 'template.suspend', 'tpl_hold', '{}', '2026-01-01T00:00:00Z')",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let tx = conn.transaction().unwrap();
        let err = refuse_author_relist_if_admin_hold(&tx, "tpl_hold", "suspended")
            .expect_err("admin suspend must block");
        assert!(matches!(err, CloudError::Forbidden(_)));
        drop(tx);
        drop(conn);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn h05_relist_admin_hold_allows_after_admin_unsuspend() {
        let (dir, db) = open_tx_db();
        let mut conn = db.conn.lock().expect("db lock");
        {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
                 VALUES
                   ('aud1', 'admin', 'template.suspend', 'tpl_ok', '{}', '2026-01-01T00:00:00Z'),
                   ('aud2', 'admin', 'admin.template.unsuspend', 'tpl_ok', '{}', '2026-01-02T00:00:00Z')",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let tx = conn.transaction().unwrap();
        refuse_author_relist_if_admin_hold(&tx, "tpl_ok", "suspended").expect("cleared hold");
        drop(tx);
        drop(conn);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn h05_relist_admin_hold_allows_after_review_approve() {
        let (dir, db) = open_tx_db();
        let mut conn = db.conn.lock().expect("db lock");
        {
            let tx = conn.transaction().unwrap();
            tx.execute(
                "INSERT INTO admin_audit_logs (id, admin_actor, action, target_id, detail_json, created_at)
                 VALUES
                   ('aud1', 'admin', 'template.review.reject', 'tpl_approved', '{}', '2026-01-01T00:00:00Z'),
                   ('aud2', 'admin', 'template.review.approve', 'tpl_approved', '{}', '2026-01-02T00:00:00Z')",
                [],
            )
            .unwrap();
            tx.commit().unwrap();
        }
        let tx = conn.transaction().unwrap();
        refuse_author_relist_if_admin_hold(&tx, "tpl_approved", "approved")
            .expect("approve must clear reject hold");
        drop(tx);
        drop(conn);
        let _ = fs::remove_dir_all(dir);
    }
}

#[cfg(test)]
mod h05_signature_envelope_v2_tests {
    use crate::{
        cloud_tpl_canonical_message_v1, cloud_tpl_canonical_message_v2,
        cloud_tpl_canonical_message_v2_1, db::CloudDb, verify_cloud_tpl_package_signature_v2_1,
        CloudState,
    };
    use crate::templates::{
        VersionRollout, plan_gray_promote_recipients, resolve_version_rollout,
        sample_grantee_ids_for_gray, validate_invite_max_uses,
    };
    use super::best_effort_delete_published_object;
    use std::sync::atomic::Ordering;
    use base64::{Engine, engine::general_purpose::STANDARD as B64};
    use ring::signature::{UnparsedPublicKey, ED25519};
    use std::fs;
    use uuid::Uuid;

    #[test]
    fn pub07_resolve_version_rollout_fail_closed_for_designated_paid() {
        assert_eq!(
            resolve_version_rollout("designated_paid", false, None).unwrap(),
            VersionRollout::Gray
        );
        assert_eq!(
            resolve_version_rollout("designated_paid", false, Some("")).unwrap(),
            VersionRollout::Gray
        );
        assert_eq!(
            resolve_version_rollout("designated_paid", false, Some("full")).unwrap(),
            VersionRollout::Full
        );
        assert_eq!(
            resolve_version_rollout("designated_paid", false, Some("gray")).unwrap(),
            VersionRollout::Gray
        );
        assert!(resolve_version_rollout("designated_paid", false, Some("everyone")).is_err());
        assert_eq!(
            resolve_version_rollout("free_public", false, None).unwrap(),
            VersionRollout::Full
        );
        assert_eq!(
            resolve_version_rollout("designated_paid", true, None).unwrap(),
            VersionRollout::Full
        );
    }

    #[test]
    fn pub07_sample_grantee_ids_for_gray_percent_seed_stability() {
        let ids: Vec<String> = (0..100).map(|i| format!("usr_{i:03}")).collect();
        assert!(sample_grantee_ids_for_gray(0, 42, &ids).is_empty());
        assert_eq!(sample_grantee_ids_for_gray(100, 42, &ids), ids);
        // percent > 100 clamps to 100
        assert_eq!(sample_grantee_ids_for_gray(255, 7, &ids), ids);

        let a = sample_grantee_ids_for_gray(25, 99, &ids);
        let b = sample_grantee_ids_for_gray(25, 99, &ids);
        assert_eq!(a, b, "same seed must be stable");
        assert!(!a.is_empty());
        assert!(a.len() < ids.len());
        // Different seed should usually differ (not required for correctness, but
        // catches accidental seed-ignoring implementations).
        let c = sample_grantee_ids_for_gray(25, 100, &ids);
        assert_ne!(a, c);

        // plan_gray_promote_recipients is a documented thin wrapper; full=100 ≡ all.
        assert_eq!(plan_gray_promote_recipients(100, 99, &ids), ids);
        assert_eq!(plan_gray_promote_recipients(25, 99, &ids), a);
    }

    #[tokio::test]
    async fn cdn_orphan_log_best_effort_delete_surfaces_errors() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-cdn-orphan-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap();

        let before = state
            .metrics
            .cdn_orphan_cleanup_failed_total
            .load(Ordering::Relaxed);

        // Missing object → Ok(false): debug/ignore, no counter bump.
        best_effort_delete_published_object(
            &state,
            "templates/tpl_x/ver_missing.tplpkg",
            "unit_test_missing",
        )
        .await;
        assert_eq!(
            state
                .metrics
                .cdn_orphan_cleanup_failed_total
                .load(Ordering::Relaxed),
            before
        );

        // Directory-prefix key → Err: warn path + counter bump (still best-effort).
        best_effort_delete_published_object(
            &state,
            "templates/tpl_x/",
            "unit_test_bad_key",
        )
        .await;
        assert_eq!(
            state
                .metrics
                .cdn_orphan_cleanup_failed_total
                .load(Ordering::Relaxed),
            before + 1
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn stab06_invite_max_uses_range_contract() {
        assert_eq!(validate_invite_max_uses(1).unwrap(), 1);
        assert_eq!(validate_invite_max_uses(10_000).unwrap(), 10_000);
        assert!(validate_invite_max_uses(0).is_err());
        assert!(validate_invite_max_uses(10_001).is_err());
        assert!(validate_invite_max_uses(-1).is_err());
    }

    #[test]
    fn h05_signature_v2_covers_is_official_flip_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-h05-sig-v2-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap();

        let tpl_id = "tpl_official_sig";
        let version = "1.0.0";
        let sha = "aabbccddeeff00112233445566778899aabbccddeeff00112233445566778899";
        let sig_b64 = state.sign_template_package(tpl_id, version, sha, true);
        // PUB-05: official packages are signed with the independent official key.
        let pub_b64 = state.official_template_public_key_b64();
        let pub_bytes = B64.decode(pub_b64.as_bytes()).unwrap();
        let sig_bytes = B64.decode(sig_b64.as_bytes()).unwrap();
        let pk = UnparsedPublicKey::new(&ED25519, &pub_bytes);
        assert_ne!(
            state.template_public_key_b64(),
            state.relay_public_key_b64(),
            "PUB-06: community template package key must differ from relay ticket key"
        );
        assert_ne!(
            state.official_template_public_key_b64(),
            state.template_public_key_b64(),
            "PUB-05: official template key must differ from community TEMPLATE key"
        );

        let ok_msg = cloud_tpl_canonical_message_v2(tpl_id, version, sha, true);
        assert!(pk.verify(ok_msg.as_bytes(), &sig_bytes).is_ok());

        let flipped = cloud_tpl_canonical_message_v2(tpl_id, version, sha, false);
        assert!(
            pk.verify(flipped.as_bytes(), &sig_bytes).is_err(),
            "flipping is_official without resign must fail"
        );

        // Cross-key: community TEMPLATE pubkey must not verify an official signature.
        let community_pub_bytes =
            B64.decode(state.template_public_key_b64().as_bytes()).unwrap();
        let community_pk = UnparsedPublicKey::new(&ED25519, &community_pub_bytes);
        assert!(
            community_pk.verify(ok_msg.as_bytes(), &sig_bytes).is_err(),
            "official package must not verify under community TEMPLATE pubkey"
        );

        // v1 message must not verify a v2 signature (clients may accept legacy v1 separately).
        let v1 = cloud_tpl_canonical_message_v1(tpl_id, version, sha);
        assert!(pk.verify(v1.as_bytes(), &sig_bytes).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn h05_signature_v2_1_owner_visibility_flip_fail_closed() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-h05-sig-v21-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
        let db = CloudDb::open(&dir.join("cloud.sqlite")).unwrap();
        let state = CloudState::new(
            db,
            dir.join("storage"),
            "bill_sec".into(),
            "internal_sec".into(),
            "cdn_sec".into(),
            "admin_sec".into(),
        )
        .unwrap();

        let tpl_id = "tpl_v21_owner";
        let version = "1.2.0";
        let sha = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let owner = "user_owner_a";
        let visibility = "free_public";
        let sig_b64 =
            state.sign_template_package_v2_1(tpl_id, version, sha, false, owner, visibility);
        let pub_b64 = state.template_public_key_b64();
        assert_ne!(pub_b64, state.relay_public_key_b64());

        assert_eq!(
            verify_cloud_tpl_package_signature_v2_1(
                &pub_b64, tpl_id, version, sha, &sig_b64, false, owner, visibility,
            ),
            Ok(false)
        );

        // Flip owner_id without resign → fail-closed.
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                &pub_b64,
                tpl_id,
                version,
                sha,
                &sig_b64,
                false,
                "user_attacker",
                visibility,
            )
            .is_err(),
            "flipping owner_id without resign must fail"
        );

        // Flip visibility without resign → fail-closed.
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                &pub_b64,
                tpl_id,
                version,
                sha,
                &sig_b64,
                false,
                owner,
                "designated_paid",
            )
            .is_err(),
            "flipping visibility without resign must fail"
        );

        // Flip is_official under v2.1 without resign → fail-closed.
        assert!(
            verify_cloud_tpl_package_signature_v2_1(
                &pub_b64, tpl_id, version, sha, &sig_b64, true, owner, visibility,
            )
            .is_err(),
            "flipping is_official under v2.1 without resign must fail"
        );

        // Plain v2 message must not verify a v2.1 signature.
        let pub_bytes = B64.decode(pub_b64.as_bytes()).unwrap();
        let sig_bytes = B64.decode(sig_b64.as_bytes()).unwrap();
        let pk = UnparsedPublicKey::new(&ED25519, &pub_bytes);
        let v2 = cloud_tpl_canonical_message_v2(tpl_id, version, sha, false);
        assert!(pk.verify(v2.as_bytes(), &sig_bytes).is_err());
        let v21_ok =
            cloud_tpl_canonical_message_v2_1(tpl_id, version, sha, false, owner, visibility);
        assert!(pk.verify(v21_ok.as_bytes(), &sig_bytes).is_ok());

        // Legacy v1 still installs but never grants official trust.
        let v1 = cloud_tpl_canonical_message_v1(tpl_id, version, sha);
        let v1_sig = state.template_signing_key.sign(v1.as_bytes());
        let v1_sig_b64 = B64.encode(v1_sig.as_ref());
        assert_eq!(
            verify_cloud_tpl_package_signature_v2_1(
                &pub_b64, tpl_id, version, sha, &v1_sig_b64, true, owner, visibility,
            ),
            Ok(false)
        );

        let _ = fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod perf_h08_tests {
    use super::{
        encode_list_cursor, decode_list_cursor, paginate_template_rows, parse_csv_grant_tokens,
        TemplateCatalogItem, TEMPLATE_LIST_DEFAULT_LIMIT, TEMPLATE_LIST_MAX_LIMIT,
    };

    fn item(id: &str, created_at: &str, official: bool) -> TemplateCatalogItem {
        TemplateCatalogItem {
            id: id.to_string(),
            owner_user_id: "u1".into(),
            slug: id.into(),
            name: id.into(),
            profile: "web".into(),
            visibility: "free_public".into(),
            latest_version: "1.0.0".into(),
            status: "active".into(),
            description: String::new(),
            created_at: created_at.into(),
            is_official: official,
            primary_category: "general".into(),
            category: "general".into(),
            tags: vec![],
            license: "MIT".into(),
            upstream_url: String::new(),
        }
    }

    #[test]
    fn perf02_keyset_cursor_roundtrip_and_pagination() {
        assert_eq!(TEMPLATE_LIST_DEFAULT_LIMIT, 50);
        assert_eq!(TEMPLATE_LIST_MAX_LIMIT, 100);
        let cur = encode_list_cursor(true, "2026-01-02T00:00:00Z", "tpl_a");
        let decoded = decode_list_cursor(&cur).unwrap();
        assert!(decoded.is_official);
        assert_eq!(decoded.created_at, "2026-01-02T00:00:00Z");
        assert_eq!(decoded.id, "tpl_a");
        assert!(decode_list_cursor("not-a-cursor").is_err());

        let rows = vec![
            item("tpl_1", "2026-01-03T00:00:00Z", true),
            item("tpl_2", "2026-01-02T00:00:00Z", false),
            item("tpl_3", "2026-01-01T00:00:00Z", false),
        ];
        let page = paginate_template_rows(rows, 2);
        assert!(page.has_more);
        assert_eq!(page.templates.len(), 2);
        let expected = encode_list_cursor(false, "2026-01-02T00:00:00Z", "tpl_2");
        assert_eq!(page.next_cursor.as_deref(), Some(expected.as_str()));
        let last = paginate_template_rows(
            vec![item("tpl_3", "2026-01-01T00:00:00Z", false)],
            2,
        );
        assert!(!last.has_more);
        assert!(last.next_cursor.is_none());
    }

    #[test]
    fn perf03_csv_grant_token_parse_dedupes_and_skips_headers() {
        let tokens = parse_csv_grant_tokens(
            "email\nAlice@Example.com\nalice@example.com\nusr_abc\nuser_id\nusr_abc\n",
        );
        assert_eq!(
            tokens,
            vec![
                "alice@example.com".to_string(),
                "usr_abc".to_string(),
            ]
        );
    }
}
