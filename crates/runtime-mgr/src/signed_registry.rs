//! Ed25519-signed Track-B registry asset hot-reload (`mirrors.json`, `agent-adapters.json`,
//! and `capability-catalog.json`) with cryptographic verification (`ring::signature::ED25519`)
//! and automatic embedded fallback.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wpmmcc_protocol::RegistryRefreshReport;

use crate::{MirrorsManifest, RuntimeError};

/// Signed envelope transferred over HTTPS or air-gapped local files for Track-B hot-reload.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRegistryEnvelope {
    pub version: String,
    pub asset_kind: String,
    pub payload_json: String,
    pub signature_b64: String,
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

/// Verify Ed25519 signature, validate JSON schema, and atomically write into `registry_dir`.
pub fn apply_signed_registry_envelope(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    verify_signed_envelope(envelope, public_key_b64)?;
    let filename = validate_asset_payload(&envelope.asset_kind, &envelope.payload_json)?;

    fs::create_dir_all(registry_dir)?;
    let target = registry_dir.join(&filename);
    let tmp = registry_dir.join(format!(".{filename}.tmp"));
    fs::write(&tmp, envelope.payload_json.as_bytes())?;
    fs::rename(&tmp, &target)?;

    let mut hasher = Sha256::new();
    hasher.update(envelope.payload_json.as_bytes());
    let sha256 = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<Vec<_>>()
        .join("");

    Ok(RegistryRefreshReport {
        asset_kind: filename,
        version: envelope.version.clone(),
        installed_path: target.to_string_lossy().to_string(),
        sha256,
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

        let _ = fs::remove_dir_all(dir);
    }
}
