//! Ed25519-signed Track-B registry asset hot-reload (`mirrors.json`, `agent-adapters.json`,
//! and `capability-catalog.json`) with cryptographic verification (`ring::signature::ED25519`)
//! and automatic embedded fallback.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use reqwest::header::{ETAG, IF_NONE_MATCH};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wpmmcc_protocol::{RegistryOfficialSyncReport, RegistryRefreshReport};

use crate::{MirrorsManifest, RuntimeError};

const REGISTRY_STATE_FILENAME: &str = "registry-state.json";
const EXPECTED_BUNDLE_ASSETS: &[&str] = &[
    "mirrors.json",
    "capability-catalog.json",
    "agent-adapters.json",
];

/// Signed envelope transferred over HTTPS or air-gapped local files for Track-B hot-reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRegistryEnvelope {
    pub version: String,
    pub asset_kind: String,
    pub payload_json: String,
    pub signature_b64: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistrySyncAssetMeta {
    pub version: String,
    pub sha256: String,
    pub updated_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistrySyncState {
    #[serde(default)]
    pub api_base_url: Option<String>,
    #[serde(default)]
    pub bundle_etag: Option<String>,
    #[serde(default)]
    pub last_synced_at: Option<String>,
    #[serde(default)]
    pub assets: BTreeMap<String, RegistrySyncAssetMeta>,
}

#[derive(Debug, Clone, Deserialize)]
struct SignedRegistryBundleResponse {
    #[serde(default)]
    etag: Option<String>,
    #[serde(default)]
    generated_at: Option<String>,
    #[serde(default)]
    envelopes: BTreeMap<String, SignedRegistryEnvelope>,
}

fn parse_version_segments(raw: &str) -> Option<Vec<u64>> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let parts: Vec<u64> = trimmed
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter(|s| !s.is_empty())
        .map(|s| s.parse::<u64>().ok())
        .collect::<Option<Vec<_>>>()?;
    (!parts.is_empty()).then_some(parts)
}

/// Compare dotted/numeric Track-B versions while stripping trailing zeros safely.
pub fn compare_registry_versions(candidate: &str, current: &str) -> Option<Ordering> {
    let mut a = parse_version_segments(candidate)?;
    let mut b = parse_version_segments(current)?;
    let len = a.len().max(b.len());
    a.resize(len, 0);
    b.resize(len, 0);
    Some(a.cmp(&b))
}

fn read_registry_state(registry_dir: &Path) -> RegistrySyncState {
    let path = registry_dir.join(REGISTRY_STATE_FILENAME);
    fs::read_to_string(&path)
        .ok()
        .and_then(|raw| serde_json::from_str::<RegistrySyncState>(&raw).ok())
        .unwrap_or_default()
}

fn write_registry_state_atomic(
    registry_dir: &Path,
    state: &RegistrySyncState,
) -> Result<(), RuntimeError> {
    fs::create_dir_all(registry_dir)?;
    let path = registry_dir.join(REGISTRY_STATE_FILENAME);
    let tmp = registry_dir.join(format!(".{REGISTRY_STATE_FILENAME}.tmp"));
    let body = serde_json::to_string_pretty(state)
        .map_err(|e| RuntimeError::Manifest(format!("序列化 registry-state.json 失败: {e}")))?;
    fs::write(&tmp, format!("{body}\n").as_bytes())?;
    fs::rename(&tmp, &path)?;
    Ok(())
}

fn current_unix_iso_like() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

fn canonical_signing_bytes(version: &str, asset_kind: &str, payload_json: &str) -> Vec<u8> {
    format!("wpmmcc-registry-v1\n{version}\n{asset_kind}\n{payload_json}").into_bytes()
}

/// Sign a Track-B registry JSON payload (`mirrors.json` or `agent-adapters.json`) with Ed25519 PKCS#8.
pub fn sign_registry_envelope(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
) -> Result<(SignedRegistryEnvelope, String), RuntimeError> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
        .map_err(|_| RuntimeError::Manifest("无效的 Ed25519 PKCS#8 私钥".to_string()))?;
    let msg = canonical_signing_bytes(version, asset_kind, payload_json);
    let sig = kp.sign(&msg);
    let pub_b64 = B64.encode(kp.public_key().as_ref());
    Ok((
        SignedRegistryEnvelope {
            version: version.to_string(),
            asset_kind: asset_kind.to_string(),
            payload_json: payload_json.to_string(),
            signature_b64: B64.encode(sig.as_ref()),
        },
        pub_b64,
    ))
}

/// Verify Ed25519 signature over canonical envelope fields before parsing or writing any file.
pub fn verify_signed_envelope(
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<(), RuntimeError> {
    let pub_bytes = B64
        .decode(public_key_b64.trim().as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("无效的公钥 Base64: {e}")))?;
    let sig_bytes = B64
        .decode(envelope.signature_b64.trim().as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("无效的签名 Base64: {e}")))?;
    let msg = canonical_signing_bytes(
        &envelope.version,
        &envelope.asset_kind,
        &envelope.payload_json,
    );
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(&msg, &sig_bytes)
        .map_err(|_| {
            RuntimeError::Manifest(
                "Track-B 注册表资产 Ed25519 签名校验失败，已拒绝覆盖本地缓存".to_string(),
            )
        })
}

fn validate_asset_payload(asset_kind: &str, payload_json: &str) -> Result<String, RuntimeError> {
    match asset_kind.trim() {
        "mirrors" | "mirrors.json" => {
            let manifest: MirrorsManifest = serde_json::from_str(payload_json)
                .map_err(|e| RuntimeError::Manifest(format!("mirrors.json 架构无效: {e}")))?;
            for entry in &manifest.catalog {
                for (plat, spec) in &entry.platforms {
                    if !crate::is_valid_sha256_hex(&spec.sha256) {
                        return Err(RuntimeError::Manifest(format!(
                            "mirrors.json 中 `{}` 平台 `{plat}` 缺少有效 64 位 SHA256 校验值",
                            entry.tool_id
                        )));
                    }
                }
            }
            Ok("mirrors.json".to_string())
        }
        "agent-adapters" | "agent-adapters.json" => {
            let val: serde_json::Value = serde_json::from_str(payload_json)
                .map_err(|e| RuntimeError::Manifest(format!("agent-adapters.json 解析失败: {e}")))?;
            if !val.get("adapters").is_some_and(|a| a.is_array()) {
                return Err(RuntimeError::Manifest(
                    "agent-adapters.json 缺少 adapters 数组字段".to_string(),
                ));
            }
            Ok("agent-adapters.json".to_string())
        }
        "capability-catalog" | "capability-catalog.json" => {
            let catalog = crate::parse_and_validate_capability_catalog(payload_json)?;
            if catalog.capabilities.is_empty() {
                return Err(RuntimeError::Manifest(
                    "capability-catalog.json 缺少至少一条 capabilities 原子定义".to_string(),
                ));
            }
            Ok("capability-catalog.json".to_string())
        }
        other => Err(RuntimeError::Manifest(format!(
            "未知的 Track-B 资产类型 `{other}`（支持 mirrors.json / agent-adapters.json / capability-catalog.json）"
        ))),
    }
}

/// Verify Ed25519 signature, anti-downgrade order, and JSON schema, then atomically write into `registry_dir`.
pub fn apply_signed_registry_envelope(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    verify_signed_envelope(envelope, public_key_b64)?;
    let filename = validate_asset_payload(&envelope.asset_kind, &envelope.payload_json)?;

    let mut hasher = Sha256::new();
    hasher.update(envelope.payload_json.as_bytes());
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");

    let mut state = read_registry_state(registry_dir);
    let target = registry_dir.join(&filename);
    if target.is_file()
        && let Some(prev) = state.assets.get(&filename)
        && prev.sha256 != sha256
        && compare_registry_versions(&envelope.version, &prev.version) == Some(Ordering::Less)
    {
        return Err(RuntimeError::Manifest(format!(
            "拒绝回滚 Track-B 注册表资产 `{filename}`：新版本 `{}` 低于本地已安装版本 `{}`",
            envelope.version, prev.version
        )));
    }

    fs::create_dir_all(registry_dir)?;
    let tmp = registry_dir.join(format!(".{filename}.tmp"));
    fs::write(&tmp, envelope.payload_json.as_bytes())?;
    fs::rename(&tmp, &target)?;

    state.assets.insert(
        filename.clone(),
        RegistrySyncAssetMeta {
            version: envelope.version.clone(),
            sha256: sha256.clone(),
            updated_at: current_unix_iso_like(),
        },
    );
    write_registry_state_atomic(registry_dir, &state)?;

    Ok(RegistryRefreshReport {
        asset_kind: filename,
        version: envelope.version.clone(),
        installed_path: target.to_string_lossy().to_string(),
        sha256,
        verified_ed25519: true,
    })
}

fn payload_sha256_hex(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(raw.as_bytes());
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("")
}

/// Sync all Track-B manifests (`mirrors.json`, `capability-catalog.json`, `agent-adapters.json`)
/// from Cloud API `/v1/meta/registry/bundle` using ETag conditional GET (`304 Not Modified`),
/// strict Ed25519 verification against the pinned official public key, and anti-downgrade guards.
pub async fn sync_official_registry_bundle(
    registry_dir: &Path,
    api_base_url: &str,
    pinned_public_key_b64: &str,
    force: bool,
) -> Result<RegistryOfficialSyncReport, RuntimeError> {
    let pub_clean = pinned_public_key_b64.trim();
    let pub_bytes = B64
        .decode(pub_clean.as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("官方 Track-B 公钥 Base64 无效: {e}")))?;
    if pub_bytes.len() != 32 {
        return Err(RuntimeError::Manifest(
            "官方 Track-B Ed25519 公钥长度必须为 32 字节".to_string(),
        ));
    }

    let base = api_base_url.trim().trim_end_matches('/');
    if base.is_empty() {
        return Err(RuntimeError::Manifest(
            "官方 Registry 同步地址不能为空".to_string(),
        ));
    }
    let bundle_url = format!("{base}/v1/meta/registry/bundle");

    let mut state = read_registry_state(registry_dir);
    let all_cached = EXPECTED_BUNDLE_ASSETS
        .iter()
        .all(|name| registry_dir.join(name).is_file());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .no_proxy()
        .build()?;

    let mut req = client.get(&bundle_url);
    if !force
        && all_cached
        && let Some(ref etag) = state.bundle_etag
        && !etag.trim().is_empty()
    {
        req = req.header(IF_NONE_MATCH, etag.trim());
    }

    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        let header_etag = resp
            .headers()
            .get(ETAG)
            .and_then(|v| v.to_str().ok())
            .map(ToString::to_string)
            .or_else(|| state.bundle_etag.clone())
            .unwrap_or_default();
        let now = current_unix_iso_like();
        state.api_base_url = Some(base.to_string());
        state.last_synced_at = Some(now.clone());
        let _ = write_registry_state_atomic(registry_dir, &state);
        return Ok(RegistryOfficialSyncReport {
            api_base_url: base.to_string(),
            bundle_etag: header_etag,
            not_modified: true,
            updated_assets: vec![],
            skipped_assets: EXPECTED_BUNDLE_ASSETS.iter().map(|s| (*s).to_string()).collect(),
            synced_at: now,
            verified_ed25519: true,
        });
    }

    if !resp.status().is_success() {
        return Err(RuntimeError::BadStatus(resp.status().as_u16()));
    }

    let header_etag = resp
        .headers()
        .get(ETAG)
        .and_then(|v| v.to_str().ok())
        .map(ToString::to_string);
    let bundle: SignedRegistryBundleResponse = resp
        .json()
        .await
        .map_err(|e| RuntimeError::Manifest(format!("解析官方 Registry Bundle 失败: {e}")))?;

    if bundle.envelopes.is_empty() {
        return Err(RuntimeError::Manifest(
            "官方 Registry Bundle 未返回任何签名资产".to_string(),
        ));
    }

    // Verify all envelopes first before applying any writes so a partial tampered bundle is atomic-rejected.
    for (asset_name, env) in &bundle.envelopes {
        verify_signed_envelope(env, pub_clean)?;
        let canonical = validate_asset_payload(&env.asset_kind, &env.payload_json)?;
        if &canonical != asset_name && asset_name.trim() != canonical {
            return Err(RuntimeError::Manifest(format!(
                "官方 Registry Bundle 键名 `{asset_name}` 与签名资产类型 `{canonical}` 不匹配"
            )));
        }
    }

    let mut updated_assets = Vec::new();
    let mut skipped_assets = Vec::new();
    for env in bundle.envelopes.values() {
        let filename = validate_asset_payload(&env.asset_kind, &env.payload_json)?;
        let incoming_sha = payload_sha256_hex(&env.payload_json);
        let disk_path = registry_dir.join(&filename);
        let disk_matches = if disk_path.is_file() {
            fs::read_to_string(&disk_path)
                .map(|raw| payload_sha256_hex(&raw) == incoming_sha)
                .unwrap_or(false)
        } else {
            false
        };
        if !force && disk_matches {
            skipped_assets.push(filename);
            continue;
        }
        let report = apply_signed_registry_envelope(registry_dir, env, pub_clean)?;
        updated_assets.push(report);
    }

    let etag_final = header_etag
        .or(bundle.etag)
        .unwrap_or_default();
    let synced_at = bundle
        .generated_at
        .unwrap_or_else(current_unix_iso_like);

    state = read_registry_state(registry_dir);
    state.api_base_url = Some(base.to_string());
    state.bundle_etag = (!etag_final.is_empty()).then_some(etag_final.clone());
    state.last_synced_at = Some(synced_at.clone());
    write_registry_state_atomic(registry_dir, &state)?;

    Ok(RegistryOfficialSyncReport {
        api_base_url: base.to_string(),
        bundle_etag: etag_final,
        not_modified: false,
        updated_assets,
        skipped_assets,
        synced_at,
        verified_ed25519: true,
    })
}

/// Load a signed Track-B envelope from HTTP(S) URL or local path / `file://` URL and apply it.
pub async fn fetch_and_apply_signed_registry(
    registry_dir: &Path,
    url_or_path: &str,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    let trimmed = url_or_path.trim();
    let raw = if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .build()?;
        let resp = client.get(trimmed).send().await?;
        if !resp.status().is_success() {
            return Err(RuntimeError::BadStatus(resp.status().as_u16()));
        }
        resp.text().await?
    } else {
        let local_path: PathBuf = if let Some(stripped) = trimmed.strip_prefix("file://") {
            PathBuf::from(stripped)
        } else {
            PathBuf::from(trimmed)
        };
        fs::read_to_string(&local_path)?
    };

    let envelope: SignedRegistryEnvelope = serde_json::from_str(&raw)
        .map_err(|e| RuntimeError::Manifest(format!("解析签名包 JSON 失败: {e}")))?;
    apply_signed_registry_envelope(registry_dir, &envelope, public_key_b64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ring::rand::SystemRandom;

    #[test]
    fn ed25519_signed_registry_applies_valid_and_rejects_tampered_payload() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-reg-test-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let updated_mirrors = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": [{
                "tool_id": "uv",
                "display_name": "uv (Hot Reloaded)",
                "version": "0.9.9",
                "binary_name": "uv",
                "archive_format": "tar.gz",
                "install_strategy": "download_or_offline",
                "official": "https://example.com/uv.tar.gz",
                "cn_mirror": "https://mirror.example.com/uv.tar.gz"
            }]
        })
        .to_string();

        let (mut env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.11.29", "mirrors.json", &updated_mirrors)
                .unwrap();

        let rep = apply_signed_registry_envelope(&dir, &env, &pub_b64).unwrap();
        assert!(rep.verified_ed25519);
        assert_eq!(rep.asset_kind, "mirrors.json");
        let loaded = crate::load_mirrors_manifest(Some(&dir.join("mirrors.json"))).unwrap();
        assert_eq!(loaded.schema_version, "2.0");
        assert_eq!(loaded.catalog[0].version, "0.9.9");

        // Tamper payload: signature verification MUST reject and preserve valid cache
        env.payload_json = env.payload_json.replace("0.9.9", "9.9.9");
        assert!(apply_signed_registry_envelope(&dir, &env, &pub_b64).is_err());
        let still_valid = crate::load_mirrors_manifest(Some(&dir.join("mirrors.json"))).unwrap();
        assert_eq!(still_valid.catalog[0].version, "0.9.9");

        // Anti-downgrade: valid signature for an OLDER version MUST be rejected!
        let older_mirrors = serde_json::json!({
            "schema_version": "1.1",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();
        let (older_env, _) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.10.01", "mirrors.json", &older_mirrors)
                .unwrap();
        let rollback_err = apply_signed_registry_envelope(&dir, &older_env, &pub_b64).unwrap_err();
        assert!(
            rollback_err.to_string().contains("拒绝回滚"),
            "unexpected rollback error: {rollback_err}"
        );
        let preserved = crate::load_mirrors_manifest(Some(&dir.join("mirrors.json"))).unwrap();
        assert_eq!(preserved.catalog[0].version, "0.9.9");

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn official_registry_bundle_sync_applies_and_honors_304_etag() {
        use axum::{Router, http::{HeaderMap, StatusCode}, routing::get};

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (mirrors_env, pub_b64) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.06.010000",
            "mirrors.json",
            crate::EMBEDDED_MIRRORS_JSON,
        )
        .unwrap();
        let (caps_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.06.010000",
            "capability-catalog.json",
            crate::EMBEDDED_CAPABILITY_CATALOG_JSON,
        )
        .unwrap();
        let adapters_json = include_str!("../../../registry/agent-adapters.json");
        let (adapters_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.06.010000",
            "agent-adapters.json",
            adapters_json,
        )
        .unwrap();

        let etag = "\"bundle-v1-etag\"";
        let bundle_body = serde_json::json!({
            "ok": true,
            "schema_version": "1.0",
            "etag": etag,
            "generated_at": "2026-12-06T01:00:00Z",
            "public_key_b64": pub_b64,
            "envelopes": {
                "mirrors.json": mirrors_env,
                "capability-catalog.json": caps_env,
                "agent-adapters.json": adapters_env,
            }
        });

        let app = Router::new().route(
            "/v1/meta/registry/bundle",
            get(move |headers: HeaderMap| {
                let body = bundle_body.clone();
                async move {
                    if headers
                        .get(IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        .is_some_and(|v| v.contains("bundle-v1-etag"))
                    {
                        return (
                            StatusCode::NOT_MODIFIED,
                            [(ETAG, etag)],
                            axum::Json(serde_json::json!({})),
                        );
                    }
                    (StatusCode::OK, [(ETAG, etag)], axum::Json(body))
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-bundle-sync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let base = format!("http://{addr}");

        let rep1 = sync_official_registry_bundle(&dir, &base, &pub_b64, false)
            .await
            .unwrap();
        assert!(!rep1.not_modified);
        assert_eq!(rep1.updated_assets.len(), 3);
        assert!(dir.join("mirrors.json").is_file());
        assert!(dir.join("capability-catalog.json").is_file());
        assert!(dir.join("agent-adapters.json").is_file());

        // Second sync with cached files + ETag hits 304 Not Modified cleanly
        let rep2 = sync_official_registry_bundle(&dir, &base, &pub_b64, false)
            .await
            .unwrap();
        assert!(rep2.not_modified);
        assert!(rep2.updated_assets.is_empty());

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }
}
