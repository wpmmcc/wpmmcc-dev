//! Official Track-B Ed25519-signed registry asset distribution (`mirrors.json`,
//! `capability-catalog.json`, `agent-adapters.json`) with ETag caching and hot reload.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};

use axum::{
    Json,
    extract::{Path as AxumPath, State},
    http::{
        HeaderMap, HeaderValue, StatusCode,
        header::{CACHE_CONTROL, ETAG, IF_NONE_MATCH},
    },
    response::{IntoResponse, Response},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use chrono::Utc;
use ring::rand::SystemRandom;
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};

use crate::{
    CloudError, CloudState,
    admin::{self, AdminRole, verify_admin_role},
    storage::sha256_hex,
};

pub const EMBEDDED_MIRRORS_JSON: &str = include_str!("../../../registry/mirrors.json");
pub const EMBEDDED_CAPABILITY_CATALOG_JSON: &str =
    include_str!("../../../registry/capability-catalog.json");
pub const EMBEDDED_AGENT_ADAPTERS_JSON: &str =
    include_str!("../../../registry/agent-adapters.json");

pub const REGISTRY_ASSET_NAMES: &[&str] = &[
    "mirrors.json",
    "capability-catalog.json",
    "agent-adapters.json",
];

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRegistryEnvelope {
    pub version: String,
    pub asset_kind: String,
    pub payload_json: String,
    pub signature_b64: String,
    /// SHA-256 hex of the Track-B Ed25519 public key (H06 registry envelope metadata).
    pub key_id: String,
    /// Envelope expiry (`unix:<secs>` or RFC3339). Clients must fail closed when past.
    pub expires_at: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RegistryAssetSummary {
    pub asset_kind: String,
    pub version: String,
    pub sha256: String,
    pub source: String,
    pub updated_at: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RegistryBundleSnapshot {
    pub public_key_b64: String,
    pub key_id: String,
    pub generated_at: String,
    pub bundle_etag: String,
    pub envelopes: BTreeMap<String, SignedRegistryEnvelope>,
    pub summaries: BTreeMap<String, RegistryAssetSummary>,
}

const DEFAULT_ENVELOPE_TTL_SECS: i64 = 30 * 24 * 60 * 60;

fn canonical_signing_bytes(
    version: &str,
    asset_kind: &str,
    key_id: &str,
    expires_at: &str,
    payload_json: &str,
) -> Vec<u8> {
    format!("wpmmcc-registry-v1\n{version}\n{asset_kind}\n{key_id}\n{expires_at}\n{payload_json}")
        .into_bytes()
}

pub fn normalize_registry_asset_name(raw: &str) -> Option<&'static str> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "mirrors" | "mirrors.json" => Some("mirrors.json"),
        "capability-catalog" | "capability-catalog.json" => Some("capability-catalog.json"),
        "agent-adapters" | "agent-adapters.json" => Some("agent-adapters.json"),
        _ => None,
    }
}

fn embedded_default_for_asset(asset: &str) -> Option<&'static str> {
    match asset {
        "mirrors.json" => Some(EMBEDDED_MIRRORS_JSON),
        "capability-catalog.json" => Some(EMBEDDED_CAPABILITY_CATALOG_JSON),
        "agent-adapters.json" => Some(EMBEDDED_AGENT_ADAPTERS_JSON),
        _ => None,
    }
}

fn derive_version_from_payload(parsed: &serde_json::Value) -> String {
    if let Some(updated) = parsed.get("updated_at").and_then(|v| v.as_str()) {
        let digits: String = updated.chars().filter(|c| c.is_ascii_digit()).collect();
        if digits.len() >= 14 {
            return format!(
                "{}.{}.{}.{}",
                &digits[0..4],
                &digits[4..6],
                &digits[6..8],
                &digits[8..14]
            );
        }
        if digits.len() >= 8 {
            return format!("{}.{}.{}", &digits[0..4], &digits[4..6], &digits[6..8]);
        }
    }
    if let Some(sv) = parsed.get("schema_version").and_then(|v| v.as_str()) {
        let clean = sv.trim();
        if !clean.is_empty() {
            return clean.to_string();
        }
    }
    "1.0.0".to_string()
}

fn validate_raw_asset_json(asset: &str, raw: &str) -> Result<serde_json::Value, CloudError> {
    let val: serde_json::Value = serde_json::from_str(raw)
        .map_err(|e| CloudError::Internal(format!("注册表资产 `{asset}` JSON 无效: {e}")))?;
    match asset {
        "mirrors.json" => {
            if !val.get("layers").is_some_and(|v| v.is_object())
                || !val.get("catalog").is_some_and(|v| v.is_array())
            {
                return Err(CloudError::Internal(
                    "mirrors.json 缺少 layers 或 catalog 字段".to_string(),
                ));
            }
            if let Some(arr) = val.get("catalog").and_then(|v| v.as_array()) {
                for item in arr {
                    if let Some(plats) = item.get("platforms").and_then(|v| v.as_object()) {
                        for (plat, spec) in plats {
                            let sha = spec
                                .get("sha256")
                                .and_then(|v| v.as_str())
                                .map(str::trim)
                                .unwrap_or("");
                            if sha.len() != 64 || !sha.bytes().all(|b| b.is_ascii_hexdigit()) {
                                return Err(CloudError::Internal(format!(
                                    "mirrors.json 平台 `{plat}` 缺少有效 SHA256"
                                )));
                            }
                        }
                    }
                }
            }
        }
        "capability-catalog.json" => {
            let caps = val
                .get("capabilities")
                .and_then(|v| v.as_array())
                .ok_or_else(|| {
                    CloudError::Internal("capability-catalog.json 缺少 capabilities 数组".to_string())
                })?;
            if caps.is_empty() {
                return Err(CloudError::Internal(
                    "capability-catalog.json capabilities 不能为空".to_string(),
                ));
            }
            for item in caps {
                let id = item
                    .get("capability_id")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                let img = item
                    .get("image")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .unwrap_or("");
                if id.is_empty() || img.is_empty() || img.ends_with(":latest") {
                    return Err(CloudError::Internal(format!(
                        "capability-catalog.json 条目 `{id}` 镜像非法 `{img}`"
                    )));
                }
            }
        }
        "agent-adapters.json" if !val.get("adapters").is_some_and(|v| v.is_array()) => {
            return Err(CloudError::Internal(
                "agent-adapters.json 缺少 adapters 数组".to_string(),
            ));
        }
        _ => {}
    }
    Ok(val)
}

fn sign_envelope_with_key(
    kp: &Ed25519KeyPair,
    asset: &str,
    version: String,
    payload_json: String,
) -> SignedRegistryEnvelope {
    let key_id = sha256_hex(kp.public_key().as_ref());
    let expires_at = format!(
        "unix:{}",
        Utc::now().timestamp() + DEFAULT_ENVELOPE_TTL_SECS
    );
    let msg = canonical_signing_bytes(&version, asset, &key_id, &expires_at, &payload_json);
    let sig = kp.sign(&msg);
    SignedRegistryEnvelope {
        version,
        asset_kind: asset.to_string(),
        payload_json,
        signature_b64: B64.encode(sig.as_ref()),
        key_id,
        expires_at,
    }
}

/// Returns `(keypair, loaded_from_env)`.
pub fn load_or_create_registry_signing_key(
    storage_dir: &Path,
) -> Result<(Ed25519KeyPair, bool), CloudError> {
    if let Ok(b64) = std::env::var("WPMMCC_REGISTRY_SIGNING_PKCS8_B64") {
        let trimmed = b64.trim();
        if !trimmed.is_empty() {
            let bytes = B64.decode(trimmed.as_bytes()).map_err(|_| {
                CloudError::Internal("WPMMCC_REGISTRY_SIGNING_PKCS8_B64 不是有效 Base64".to_string())
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal("WPMMCC_REGISTRY_SIGNING_PKCS8_B64 不是有效 Ed25519 PKCS#8".to_string())
            })?;
            return Ok((kp, true));
        }
    }

    if let Ok(path_str) = std::env::var("WPMMCC_REGISTRY_SIGNING_KEY_PATH") {
        let trimmed = path_str.trim();
        if !trimmed.is_empty() {
            let bytes = fs::read(Path::new(trimmed)).map_err(|e| {
                CloudError::Internal(format!("读取 Track-B 签名私钥 `{trimmed}` 失败: {e}"))
            })?;
            let kp = Ed25519KeyPair::from_pkcs8(&bytes).map_err(|_| {
                CloudError::Internal("Track-B 私钥文件不是有效 Ed25519 PKCS#8".to_string())
            })?;
            return Ok((kp, true));
        }
    }

    let key_path = storage_dir.join("cloud-registry-ed25519.pkcs8");
    if key_path.is_file()
        && let Ok(bytes) = fs::read(&key_path)
        && let Ok(kp) = Ed25519KeyPair::from_pkcs8(&bytes)
    {
        return Ok((kp, false));
    }

    let doc = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new())
        .map_err(|_| CloudError::Internal("生成官方 Track-B Ed25519 私钥失败".to_string()))?;
    let kp = Ed25519KeyPair::from_pkcs8(doc.as_ref())
        .map_err(|_| CloudError::Internal("解析官方 Track-B Ed25519 私钥失败".to_string()))?;
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&key_path)?;
        file.write_all(doc.as_ref())?;
        file.sync_all()?;
        let _ = fs::set_permissions(&key_path, fs::Permissions::from_mode(0o600));
    }
    #[cfg(not(unix))]
    {
        fs::write(&key_path, doc.as_ref())?;
    }
    Ok((kp, false))
}

pub fn build_registry_snapshot(
    kp: &Ed25519KeyPair,
    bundle_dir: Option<&Path>,
) -> Result<RegistryBundleSnapshot, CloudError> {
    let pub_bytes = kp.public_key().as_ref();
    let public_key_b64 = B64.encode(pub_bytes);
    let key_id = sha256_hex(pub_bytes);

    let mut envelopes = BTreeMap::new();
    let mut summaries = BTreeMap::new();
    let mut etag_seed = String::new();

    for &asset in REGISTRY_ASSET_NAMES {
        let pre_signed_path = bundle_dir.map(|d| d.join(format!("{asset}.signed.json")));
        let raw_file_path = bundle_dir.map(|d| d.join(asset));

        let (envelope, updated_at, source) = if let Some(ref ps_path) = pre_signed_path
            && ps_path.is_file()
        {
            let raw = fs::read_to_string(ps_path)?;
            let env: SignedRegistryEnvelope = serde_json::from_str(&raw).map_err(|e| {
                CloudError::Internal(format!("解析预签名注册表 `{}` 失败: {e}", ps_path.display()))
            })?;
            if normalize_registry_asset_name(&env.asset_kind) != Some(asset) {
                return Err(CloudError::Internal(format!(
                    "预签名文件 `{}` asset_kind 不匹配 `{}`",
                    ps_path.display(),
                    env.asset_kind
                )));
            }
            if env.key_id.trim().is_empty() || env.expires_at.trim().is_empty() {
                return Err(CloudError::Internal(format!(
                    "预签名文件 `{}` 缺少 key_id/expires_at（H06 fail-closed）",
                    ps_path.display()
                )));
            }
            let expected_key_id = sha256_hex(pub_bytes);
            if env.key_id.trim() != expected_key_id {
                return Err(CloudError::Internal(format!(
                    "预签名文件 `{}` key_id 与当前 Track-B 公钥不匹配",
                    ps_path.display()
                )));
            }
            let sig_bytes = B64.decode(env.signature_b64.trim().as_bytes()).map_err(|_| {
                CloudError::Internal("预签名文件包含无效 signature_b64".to_string())
            })?;
            let msg = canonical_signing_bytes(
                &env.version,
                &env.asset_kind,
                env.key_id.trim(),
                env.expires_at.trim(),
                &env.payload_json,
            );
            UnparsedPublicKey::new(&ED25519, pub_bytes)
                .verify(&msg, &sig_bytes)
                .map_err(|_| {
                    CloudError::Internal(format!(
                        "预签名文件 `{}` 与当前 Track-B 公钥不匹配",
                        ps_path.display()
                    ))
                })?;
            let val = validate_raw_asset_json(asset, &env.payload_json)?;
            let upd = val
                .get("updated_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            (env, upd, "presigned_bundle_dir".to_string())
        } else if let Some(ref raw_path) = raw_file_path
            && raw_path.is_file()
        {
            let raw = fs::read_to_string(raw_path)?;
            let val = validate_raw_asset_json(asset, &raw)?;
            let version = derive_version_from_payload(&val);
            let upd = val
                .get("updated_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            (
                sign_envelope_with_key(kp, asset, version, raw),
                upd,
                "bundle_dir".to_string(),
            )
        } else {
            let raw = embedded_default_for_asset(asset).ok_or_else(|| {
                CloudError::Internal(format!("缺少内嵌默认注册表 `{asset}`"))
            })?;
            let val = validate_raw_asset_json(asset, raw)?;
            let version = derive_version_from_payload(&val);
            let upd = val
                .get("updated_at")
                .and_then(|v| v.as_str())
                .map(ToString::to_string);
            (
                sign_envelope_with_key(kp, asset, version, raw.to_string()),
                upd,
                "embedded".to_string(),
            )
        };

        let digest = sha256_hex(envelope.payload_json.as_bytes());
        etag_seed.push_str(&format!("{}:{}:{};", asset, envelope.version, digest));
        summaries.insert(
            asset.to_string(),
            RegistryAssetSummary {
                asset_kind: asset.to_string(),
                version: envelope.version.clone(),
                sha256: digest,
                source,
                updated_at,
            },
        );
        envelopes.insert(asset.to_string(), envelope);
    }

    let bundle_etag = format!("\"{}\"", &sha256_hex(etag_seed.as_bytes())[..24]);
    Ok(RegistryBundleSnapshot {
        public_key_b64,
        key_id,
        generated_at: Utc::now().to_rfc3339(),
        bundle_etag,
        envelopes,
        summaries,
    })
}

pub fn resolve_registry_bundle_dir_from_env() -> Option<PathBuf> {
    std::env::var("WPMMCC_REGISTRY_BUNDLE_DIR")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(PathBuf::from)
}

fn etag_matches(headers: &HeaderMap, expected_etag: &str) -> bool {
    let Some(raw) = headers.get(IF_NONE_MATCH).and_then(|v| v.to_str().ok()) else {
        return false;
    };
    let clean_expected = expected_etag.trim().trim_matches('"');
    raw.split(',')
        .map(|part| part.trim().trim_start_matches("W/").trim_matches('"'))
        .any(|candidate| candidate == "*" || candidate == clean_expected)
}

fn not_modified_response(etag: &str) -> Response {
    let mut resp = StatusCode::NOT_MODIFIED.into_response();
    if let Ok(val) = HeaderValue::from_str(etag) {
        resp.headers_mut().insert(ETAG, val);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    resp
}

fn json_with_etag<T: Serialize>(body: &T, etag: &str) -> Response {
    let mut resp = Json(body).into_response();
    if let Ok(val) = HeaderValue::from_str(etag) {
        resp.headers_mut().insert(ETAG, val);
    }
    resp.headers_mut()
        .insert(CACHE_CONTROL, HeaderValue::from_static("public, max-age=300"));
    resp
}

pub fn init_registry_cache(
    kp: &Ed25519KeyPair,
    bundle_dir: Option<&Path>,
) -> Result<Arc<RwLock<RegistryBundleSnapshot>>, CloudError> {
    let snapshot = build_registry_snapshot(kp, bundle_dir)?;
    Ok(Arc::new(RwLock::new(snapshot)))
}

/// `GET /v1/meta/registry-public-key`
pub async fn registry_public_key(State(state): State<CloudState>) -> impl IntoResponse {
    let snap = state
        .registry_cache
        .read()
        .unwrap_or_else(|e| e.into_inner());
    Json(serde_json::json!({
        "ok": true,
        "algorithm": "ed25519",
        "key_id": snap.key_id,
        "public_key_b64": snap.public_key_b64,
    }))
}

/// `GET /v1/meta/registry/bundle`
pub async fn registry_bundle(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Response {
    let snap = state
        .registry_cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    if etag_matches(&headers, &snap.bundle_etag) {
        return not_modified_response(&snap.bundle_etag);
    }
    let payload = serde_json::json!({
        "ok": true,
        "schema_version": "1.0",
        "algorithm": "ed25519",
        "etag": snap.bundle_etag,
        "generated_at": snap.generated_at,
        "key_id": snap.key_id,
        "public_key_b64": snap.public_key_b64,
        "summaries": snap.summaries,
        "envelopes": snap.envelopes,
    });
    json_with_etag(&payload, &snap.bundle_etag)
}

/// `GET /v1/meta/registry/{asset}`
pub async fn registry_single_asset(
    State(state): State<CloudState>,
    headers: HeaderMap,
    AxumPath(asset): AxumPath<String>,
) -> Result<Response, CloudError> {
    let Some(canonical) = normalize_registry_asset_name(&asset) else {
        return Err(CloudError::NotFound(format!("未知注册表资产 `{asset}`")));
    };
    let snap = state
        .registry_cache
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let Some(envelope) = snap.envelopes.get(canonical) else {
        return Err(CloudError::NotFound(format!("未找到注册表资产 `{canonical}`")));
    };
    let digest = snap
        .summaries
        .get(canonical)
        .map(|s| s.sha256.as_str())
        .unwrap_or("");
    let asset_etag = format!("\"{}\"", &digest[..digest.len().min(24)]);
    if etag_matches(&headers, &asset_etag) {
        return Ok(not_modified_response(&asset_etag));
    }
    Ok(json_with_etag(envelope, &asset_etag))
}

/// `POST /v1/admin/registry/reload`
pub async fn admin_reload_registry(
    State(state): State<CloudState>,
    headers: HeaderMap,
) -> Result<impl IntoResponse, CloudError> {
    let authed = verify_admin_role(
        &state,
        &headers,
        &[AdminRole::SuperAdmin, AdminRole::TemplateReviewer],
    )
    .await?;

    let bundle_dir = state
        .registry_bundle_dir
        .clone()
        .or_else(resolve_registry_bundle_dir_from_env);
    let fresh = build_registry_snapshot(&state.registry_signing_key, bundle_dir.as_deref())?;
    let detail = serde_json::json!({
        "bundle_etag": fresh.bundle_etag,
        "key_id": fresh.key_id,
        "summaries": fresh.summaries,
    });

    {
        let mut guard = state
            .registry_cache
            .write()
            .unwrap_or_else(|e| e.into_inner());
        *guard = fresh.clone();
    }

    if let Some(pg) = &state.pg_store {
        pg.admin_insert_audit_log(&authed.actor, "admin.registry.reload", "track-b", &detail)
            .await?;
    } else {
        let conn = state.db.conn.lock().expect("db lock");
        admin::insert_sqlite_audit_log(
            &conn,
            &authed.actor,
            "admin.registry.reload",
            "track-b",
            &detail,
        )?;
    }

    Ok(Json(serde_json::json!({
        "ok": true,
        "etag": fresh.bundle_etag,
        "key_id": fresh.key_id,
        "public_key_b64": fresh.public_key_b64,
        "summaries": fresh.summaries,
    })))
}
