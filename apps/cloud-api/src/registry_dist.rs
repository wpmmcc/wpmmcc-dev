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

/// Serde default when `schema_version` is omitted (legacy envelopes → v1 dual-read).
fn default_envelope_schema_version() -> u32 {
    1
}

/// New cloud signs emit schema 2 (schema_version in Ed25519 canonical). Must match runtime-mgr.
const CURRENT_ENVELOPE_SCHEMA_VERSION: u32 = 2;
const MAX_ENVELOPE_SCHEMA_VERSION: u32 = 2;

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
    /// Issue instant (`unix:<secs>` or RFC3339). Signed into canonical (REG-02).
    #[serde(default)]
    pub issued_at: String,
    /// Monotonic per-asset sequence. `0` means missing (REG-02 fail-closed on clients).
    #[serde(default)]
    pub sequence: u64,
    /// Envelope schema major. Dual-read default 1; new signs use 2 (in canonical).
    #[serde(default = "default_envelope_schema_version")]
    pub schema_version: u32,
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
    /// REG-02-BUNDLE: monotonic identity sequence covered by `bundle_signature_b64`.
    pub bundle_sequence: u64,
    /// REG-02-BUNDLE: Ed25519 over ordered asset signature + issued_at + sequence.
    pub bundle_signature_b64: String,
    pub envelopes: BTreeMap<String, SignedRegistryEnvelope>,
    pub summaries: BTreeMap<String, RegistryAssetSummary>,
}

const DEFAULT_ENVELOPE_TTL_SECS: i64 = 30 * 24 * 60 * 60;

fn canonical_signing_bytes_v1(
    version: &str,
    asset_kind: &str,
    key_id: &str,
    expires_at: &str,
    issued_at: &str,
    sequence: u64,
    payload_json: &str,
) -> Vec<u8> {
    format!(
        "wpmmcc-registry-v1\n{version}\n{asset_kind}\n{key_id}\n{expires_at}\n{issued_at}\n{sequence}\n{payload_json}"
    )
    .into_bytes()
}

#[allow(clippy::too_many_arguments)] // mirrors fixed registry canonical field order
fn canonical_signing_bytes_v2(
    schema_version: u32,
    version: &str,
    asset_kind: &str,
    key_id: &str,
    expires_at: &str,
    issued_at: &str,
    sequence: u64,
    payload_json: &str,
) -> Vec<u8> {
    format!(
        "wpmmcc-registry-v2\n{schema_version}\n{version}\n{asset_kind}\n{key_id}\n{expires_at}\n{issued_at}\n{sequence}\n{payload_json}"
    )
    .into_bytes()
}

/// Match runtime-mgr: schema ≥2 → v2 canonical (includes schema_version); else legacy v1.
#[allow(clippy::too_many_arguments)] // mirrors fixed registry canonical field order
fn canonical_signing_bytes_for_schema(
    schema_version: u32,
    version: &str,
    asset_kind: &str,
    key_id: &str,
    expires_at: &str,
    issued_at: &str,
    sequence: u64,
    payload_json: &str,
) -> Result<Vec<u8>, CloudError> {
    let schema = if schema_version == 0 {
        1
    } else {
        schema_version
    };
    if schema > MAX_ENVELOPE_SCHEMA_VERSION {
        return Err(CloudError::Internal(format!(
            "Track-B 注册表信封 schema_version={schema} 不受支持"
        )));
    }
    if schema >= 2 {
        Ok(canonical_signing_bytes_v2(
            schema,
            version,
            asset_kind,
            key_id,
            expires_at,
            issued_at,
            sequence,
            payload_json,
        ))
    } else {
        Ok(canonical_signing_bytes_v1(
            version,
            asset_kind,
            key_id,
            expires_at,
            issued_at,
            sequence,
            payload_json,
        ))
    }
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
    sequence: u64,
) -> SignedRegistryEnvelope {
    let key_id = sha256_hex(kp.public_key().as_ref());
    let now = Utc::now().timestamp();
    let issued_at = format!("unix:{now}");
    let expires_at = format!("unix:{}", now + DEFAULT_ENVELOPE_TTL_SECS);
    let seq = sequence.max(1);
    let schema_version = CURRENT_ENVELOPE_SCHEMA_VERSION;
    let msg = canonical_signing_bytes_for_schema(
        schema_version,
        &version,
        asset,
        &key_id,
        &expires_at,
        &issued_at,
        seq,
        &payload_json,
    )
    .expect("CURRENT_ENVELOPE_SCHEMA_VERSION must be ≤ MAX");
    let sig = kp.sign(&msg);
    SignedRegistryEnvelope {
        version,
        asset_kind: asset.to_string(),
        payload_json,
        signature_b64: B64.encode(sig.as_ref()),
        key_id,
        expires_at,
        issued_at,
        sequence: seq,
        schema_version,
    }
}

/// REG-02-BUNDLE: canonical bytes binding every asset signature into one bundle identity.
fn registry_bundle_canonical_bytes(
    bundle_sequence: u64,
    envelopes: &BTreeMap<String, SignedRegistryEnvelope>,
) -> Vec<u8> {
    let mut out = format!("wpmmcc-registry-bundle-v1\n{bundle_sequence}\n");
    for (name, env) in envelopes {
        out.push_str(name);
        out.push('\n');
        out.push_str(env.signature_b64.trim());
        out.push('\n');
        out.push_str(env.issued_at.trim());
        out.push('\n');
        out.push_str(&env.sequence.to_string());
        out.push('\n');
    }
    out.into_bytes()
}

fn sign_bundle_identity(
    kp: &Ed25519KeyPair,
    bundle_sequence: u64,
    envelopes: &BTreeMap<String, SignedRegistryEnvelope>,
) -> String {
    let msg = registry_bundle_canonical_bytes(bundle_sequence, envelopes);
    B64.encode(kp.sign(&msg).as_ref())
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

    let base_seq = (Utc::now().timestamp_millis() as u64).max(1);
    for (asset_idx, &asset) in REGISTRY_ASSET_NAMES.iter().enumerate() {
        let seq = base_seq + asset_idx as u64;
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
            if env.key_id.trim().is_empty()
                || env.expires_at.trim().is_empty()
                || env.issued_at.trim().is_empty()
                || env.sequence == 0
            {
                return Err(CloudError::Internal(format!(
                    "预签名文件 `{}` 缺少 key_id/expires_at/issued_at/sequence（REG-02 fail-closed）",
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
            let msg = canonical_signing_bytes_for_schema(
                env.schema_version,
                &env.version,
                &env.asset_kind,
                env.key_id.trim(),
                env.expires_at.trim(),
                env.issued_at.trim(),
                env.sequence,
                &env.payload_json,
            )?;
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
                sign_envelope_with_key(kp, asset, version, raw, seq),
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
                sign_envelope_with_key(kp, asset, version, raw.to_string(), seq),
                upd,
                "embedded".to_string(),
            )
        };

        let digest = sha256_hex(envelope.payload_json.as_bytes());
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

    let bundle_sequence = envelopes
        .values()
        .map(|e| e.sequence)
        .max()
        .unwrap_or(base_seq)
        .max(1);
    let bundle_signature_b64 = sign_bundle_identity(kp, bundle_sequence, &envelopes);
    let bundle_etag = envelope_etag(envelopes.values());
    Ok(RegistryBundleSnapshot {
        public_key_b64,
        key_id,
        generated_at: Utc::now().to_rfc3339(),
        bundle_etag,
        bundle_sequence,
        bundle_signature_b64,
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

// REG-02-BUNDLE: ETag digests signature + issued_at + sequence (not payload alone).
// Re-signing any asset must bust cache even when payloads are byte-identical.
fn envelope_etag<'a>(envelopes: impl IntoIterator<Item = &'a SignedRegistryEnvelope>) -> String {
    let mut ordered: BTreeMap<&str, &SignedRegistryEnvelope> = BTreeMap::new();
    for env in envelopes {
        ordered.insert(env.asset_kind.trim(), env);
    }
    let mut seed = String::new();
    for (name, env) in ordered {
        seed.push_str(name);
        seed.push('\n');
        seed.push_str(env.signature_b64.trim());
        seed.push('\n');
        seed.push_str(env.issued_at.trim());
        seed.push('\n');
        seed.push_str(&env.sequence.to_string());
        seed.push('\n');
    }
    format!("\"{}\"", &sha256_hex(seed.as_bytes())[..24])
}

fn not_modified_response<'a>(
    etag: &str,
    envelopes: impl IntoIterator<Item = (&'a str, &'a SignedRegistryEnvelope)>,
) -> Response {
    let mut resp = StatusCode::NOT_MODIFIED.into_response();
    // Echo the exact signed fields of *each* asset; never manufacture a fresh TTL here.
    let timing: BTreeMap<_, _> = envelopes.into_iter().map(|(name, env)| {
        (name, [&env.issued_at, &env.expires_at])
    }).collect();
    let json = serde_json::to_string(&timing).expect("string map serializes to JSON");
    let Ok(value) = HeaderValue::from_bytes(json.as_bytes()) else {
        return StatusCode::INTERNAL_SERVER_ERROR.into_response();
    };
    resp.headers_mut().insert("x-wpmmcc-registry-timing", value);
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
        return not_modified_response(&snap.bundle_etag, snap.envelopes.iter().map(|(k, v)| (k.as_str(), v)));
    }
    let payload = serde_json::json!({
        "ok": true,
        "schema_version": "1.0",
        "algorithm": "ed25519",
        "etag": snap.bundle_etag,
        "generated_at": snap.generated_at,
        "key_id": snap.key_id,
        "public_key_b64": snap.public_key_b64,
        "bundle_sequence": snap.bundle_sequence,
        "bundle_signature_b64": snap.bundle_signature_b64,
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
    let asset_etag = envelope_etag([envelope]);
    if etag_matches(&headers, &asset_etag) {
        return Ok(not_modified_response(&asset_etag, [(canonical, envelope)]));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reg_02_reissuing_one_envelope_changes_asset_and_bundle_etags() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let mut bundle = build_registry_snapshot(&key, None).unwrap();
        let env = bundle.envelopes.get_mut("mirrors.json").unwrap();
        let old_asset_tag = envelope_etag([&*env]);
        *env = sign_envelope_with_key(
            &key, &env.asset_kind, env.version.clone(), env.payload_json.clone(), env.sequence + 1,
        );
        assert_ne!(envelope_etag([&*env]), old_asset_tag);
        assert_ne!(envelope_etag(bundle.envelopes.values()), bundle.bundle_etag);
    }

    #[test]
    fn reg_02_bundle_signature_covers_all_asset_signatures() {
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&SystemRandom::new()).unwrap();
        let key = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let bundle = build_registry_snapshot(&key, None).unwrap();
        assert!(bundle.bundle_sequence > 0);
        assert!(!bundle.bundle_signature_b64.is_empty());

        let msg = registry_bundle_canonical_bytes(bundle.bundle_sequence, &bundle.envelopes);
        let sig = B64.decode(bundle.bundle_signature_b64.as_bytes()).unwrap();
        UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
            .verify(&msg, &sig)
            .expect("bundle signature must verify");

        // Tamper one asset signature without re-signing the bundle → verify fails.
        let mut tampered = bundle.envelopes.clone();
        tampered.get_mut("mirrors.json").unwrap().signature_b64 =
            B64.encode([0u8; 64]);
        let bad_msg = registry_bundle_canonical_bytes(bundle.bundle_sequence, &tampered);
        assert!(
            UnparsedPublicKey::new(&ED25519, key.public_key().as_ref())
                .verify(&bad_msg, &sig)
                .is_err()
        );

        // Re-sign bundle over tampered envelopes → new identity differs.
        let resign = sign_bundle_identity(&key, bundle.bundle_sequence, &tampered);
        assert_ne!(resign, bundle.bundle_signature_b64);
        assert_ne!(
            envelope_etag(tampered.values()),
            bundle.bundle_etag,
            "ETag must bust when any envelope signature changes"
        );
    }
}
