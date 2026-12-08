//! Ed25519-signed Track-B registry asset hot-reload (`mirrors.json`, `agent-adapters.json`,
//! and `capability-catalog.json`) with cryptographic verification (`ring::signature::ED25519`)
//! and automatic embedded fallback.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use reqwest::header::{ETAG, IF_NONE_MATCH};
use ring::signature::{ED25519, Ed25519KeyPair, KeyPair, UnparsedPublicKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use wpmmcc_protocol::{RegistryOfficialSyncReport, RegistryRefreshReport};

use crate::{MirrorsManifest, RuntimeError};

const REGISTRY_STATE_FILENAME: &str = "registry-state.json";
const REGISTRY_VERIFY_PUBKEY_FILENAME: &str = "registry-verify-pubkey.b64";
const EXPECTED_BUNDLE_ASSETS: &[&str] = &[
    "mirrors.json",
    "capability-catalog.json",
    "agent-adapters.json",
];
/// Default envelope TTL used by local sign helpers (30 days).
const DEFAULT_ENVELOPE_TTL_SECS: u64 = 30 * 24 * 60 * 60;

/// Sidecar name for a Track-B asset payload (`mirrors.json` → `mirrors.json.signed.json`).
pub fn signed_envelope_sidecar_path(asset_path: &Path) -> PathBuf {
    let name = asset_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("asset");
    asset_path.with_file_name(format!("{name}.signed.json"))
}

/// Signed envelope transferred over HTTPS or air-gapped local files for Track-B hot-reload.
///
/// H06 registry-catalog envelope metadata (docs/10 REG-01/02): `key_id` + `expires_at`
/// are required and covered by the Ed25519 signature. Missing/empty/expired/mismatched
/// fields fail closed before any registry write.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedRegistryEnvelope {
    pub version: String,
    pub asset_kind: String,
    pub payload_json: String,
    pub signature_b64: String,
    /// SHA-256 hex of the Ed25519 public key that produced `signature_b64`.
    // compat: since 2026-12 / H06b, remove from post-ga — dual-read old envelopes missing key_id
    #[serde(default)]
    pub key_id: String,
    /// Expiry instant (`unix:<secs>` or `YYYY-MM-DDTHH:MM:SSZ`). Rejected when past.
    // compat: since 2026-12 / H06b, remove from post-ga — dual-read old envelopes missing expires_at
    #[serde(default)]
    pub expires_at: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistrySyncAssetMeta {
    pub version: String,
    pub sha256: String,
    pub updated_at: String,
    /// Signed envelope expiry retained for 304 revalidation (REG-02).
    #[serde(default)]
    pub expires_at: Option<String>,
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

fn read_registry_state(registry_dir: &Path) -> Result<RegistrySyncState, RuntimeError> {
    let path = registry_dir.join(REGISTRY_STATE_FILENAME);
    if !path.exists() {
        return Ok(RegistrySyncState::default());
    }
    let raw = fs::read_to_string(&path).map_err(|e| {
        RuntimeError::Manifest(format!(
            "读取 registry-state.json 失败（fail-closed）: {e}"
        ))
    })?;
    serde_json::from_str::<RegistrySyncState>(&raw).map_err(|e| {
        RuntimeError::Manifest(format!(
            "registry-state.json 损坏或不可解析，拒绝继续同步（fail-closed）: {e}"
        ))
    })
}

/// Derive stable Track-B `key_id` from a raw Ed25519 public key (32 bytes).
pub fn registry_key_id_from_public_key(public_key: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(public_key);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>()
}

fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn format_unix_expiry(secs: u64) -> String {
    format!("unix:{secs}")
}

/// Parse envelope expiry (`unix:<secs>`, bare integer, or `YYYY-MM-DDTHH:MM:SSZ`).
pub fn parse_registry_expires_at(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix("unix:") {
        return rest.trim().parse::<u64>().ok();
    }
    if let Ok(secs) = trimmed.parse::<u64>() {
        return Some(secs);
    }
    parse_rfc3339_z_to_unix(trimmed)
}

fn parse_rfc3339_z_to_unix(raw: &str) -> Option<u64> {
    // Minimal UTC parser: YYYY-MM-DDTHH:MM:SS[.frac]Z
    let trimmed = raw.trim();
    let s = trimmed
        .strip_suffix('Z')
        .or_else(|| trimmed.strip_suffix('z'))?;
    let (date, time) = s.split_once('T')?;
    let mut d = date.split('-');
    let year: i64 = d.next()?.parse().ok()?;
    let month: u32 = d.next()?.parse().ok()?;
    let day: u32 = d.next()?.parse().ok()?;
    if d.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let time_core = time.split('.').next()?;
    let mut t = time_core.split(':');
    let hour: u32 = t.next()?.parse().ok()?;
    let minute: u32 = t.next()?.parse().ok()?;
    let second: u32 = t.next()?.parse().ok()?;
    if t.next().is_some() || hour > 23 || minute > 59 || second > 60 {
        return None;
    }
    // Days-from-civil (Howard Hinnant) → Unix seconds.
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400) as u64;
    let mp = if month > 2 { month - 3 } else { month + 9 };
    let doy = ((153 * mp as u64 + 2) / 5) + day as u64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era
        .checked_mul(146_097)?
        .checked_add(i64::try_from(doe).ok()?)?
        .checked_sub(719_468)?;
    let secs = days
        .checked_mul(86_400)?
        .checked_add(i64::from(hour) * 3600)?
        .checked_add(i64::from(minute) * 60)?
        .checked_add(i64::from(second))?;
    u64::try_from(secs).ok()
}

/// REG-03: UUID-suffixed temp + RAII cleanup (fs_atomic pattern; no orphaned `.tmp` on error).
struct RegistryTempGuard {
    path: PathBuf,
    active: bool,
}

impl RegistryTempGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for RegistryTempGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct RegistryStageDirGuard {
    path: PathBuf,
    active: bool,
}

impl RegistryStageDirGuard {
    fn new(path: PathBuf) -> Self {
        Self { path, active: true }
    }

    fn defuse(&mut self) {
        self.active = false;
    }
}

impl Drop for RegistryStageDirGuard {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn atomic_write_bytes_fs_pattern(path: &Path, bytes: &[u8]) -> Result<(), RuntimeError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| {
        RuntimeError::Manifest(format!("创建注册表目录失败 {}: {e}", parent.display()))
    })?;
    let tmp = parent.join(format!(
        ".{}.wpmmcc-reg-{}.tmp",
        path.file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("asset"),
        uuid::Uuid::new_v4().simple()
    ));
    let mut guard = RegistryTempGuard::new(tmp.clone());
    {
        use std::io::Write;
        let mut file = fs::File::create(&tmp).map_err(|e| {
            RuntimeError::Manifest(format!("创建注册表临时文件失败 {}: {e}", tmp.display()))
        })?;
        file.write_all(bytes).map_err(|e| {
            RuntimeError::Manifest(format!("写入注册表临时文件失败 {}: {e}", tmp.display()))
        })?;
        file.sync_all().map_err(|e| {
            RuntimeError::Manifest(format!("fsync 注册表临时文件失败 {}: {e}", tmp.display()))
        })?;
    }
    fs::rename(&tmp, path).map_err(|e| {
        RuntimeError::Manifest(format!(
            "原子提交注册表文件失败 {} → {}: {e}",
            tmp.display(),
            path.display()
        ))
    })?;
    guard.defuse();
    Ok(())
}

fn write_registry_state_atomic(
    registry_dir: &Path,
    state: &RegistrySyncState,
) -> Result<(), RuntimeError> {
    fs::create_dir_all(registry_dir)?;
    let path = registry_dir.join(REGISTRY_STATE_FILENAME);
    let body = serde_json::to_string_pretty(state)
        .map_err(|e| RuntimeError::Manifest(format!("序列化 registry-state.json 失败: {e}")))?;
    atomic_write_bytes_fs_pattern(&path, format!("{body}\n").as_bytes())
}

fn current_unix_iso_like() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    format!("unix:{secs}")
}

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

/// Sign a Track-B registry JSON payload with Ed25519 PKCS#8 (default 30-day expiry).
pub fn sign_registry_envelope(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
) -> Result<(SignedRegistryEnvelope, String), RuntimeError> {
    let expires_at = format_unix_expiry(now_unix_secs().saturating_add(DEFAULT_ENVELOPE_TTL_SECS));
    sign_registry_envelope_with_expiry(pkcs8_bytes, version, asset_kind, payload_json, &expires_at)
}

/// Sign a Track-B registry envelope with an explicit `expires_at` (`unix:<secs>` or RFC3339 Z).
pub fn sign_registry_envelope_with_expiry(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
    expires_at: &str,
) -> Result<(SignedRegistryEnvelope, String), RuntimeError> {
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
        .map_err(|_| RuntimeError::Manifest("无效的 Ed25519 PKCS#8 私钥".to_string()))?;
    let key_id = registry_key_id_from_public_key(kp.public_key().as_ref());
    let expires_clean = expires_at.trim();
    if expires_clean.is_empty() || parse_registry_expires_at(expires_clean).is_none() {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封 expires_at 缺失或无法解析".to_string(),
        ));
    }
    let msg = canonical_signing_bytes(
        version,
        asset_kind,
        &key_id,
        expires_clean,
        payload_json,
    );
    let sig = kp.sign(&msg);
    let pub_b64 = B64.encode(kp.public_key().as_ref());
    Ok((
        SignedRegistryEnvelope {
            version: version.to_string(),
            asset_kind: asset_kind.to_string(),
            payload_json: payload_json.to_string(),
            signature_b64: B64.encode(sig.as_ref()),
            key_id,
            expires_at: expires_clean.to_string(),
        },
        pub_b64,
    ))
}

/// Verify key_id / expiry / Ed25519 signature before parsing or writing any file (fail-closed).
pub fn verify_signed_envelope(
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<(), RuntimeError> {
    let key_id = envelope.key_id.trim();
    if key_id.is_empty() {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封缺少 key_id，已拒绝（fail-closed）".to_string(),
        ));
    }
    let expires_raw = envelope.expires_at.trim();
    if expires_raw.is_empty() {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封缺少 expires_at，已拒绝（fail-closed）".to_string(),
        ));
    }
    let expires_unix = parse_registry_expires_at(expires_raw).ok_or_else(|| {
        RuntimeError::Manifest(format!(
            "Track-B 注册表信封 expires_at `{expires_raw}` 无法解析，已拒绝（fail-closed）"
        ))
    })?;
    if expires_unix <= now_unix_secs() {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表信封已过期（expires_at={expires_raw}），已拒绝（fail-closed）"
        )));
    }

    let pub_bytes = B64
        .decode(public_key_b64.trim().as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("无效的公钥 Base64: {e}")))?;
    if pub_bytes.len() != 32 {
        return Err(RuntimeError::Manifest(
            "Track-B Ed25519 公钥长度必须为 32 字节".to_string(),
        ));
    }
    let expected_key_id = registry_key_id_from_public_key(&pub_bytes);
    if key_id != expected_key_id {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表信封 key_id 与钉扎公钥不匹配（got `{key_id}`），已拒绝（fail-closed）"
        )));
    }

    let sig_bytes = B64
        .decode(envelope.signature_b64.trim().as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("无效的签名 Base64: {e}")))?;
    let msg = canonical_signing_bytes(
        &envelope.version,
        &envelope.asset_kind,
        key_id,
        expires_raw,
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

#[derive(Debug, Clone)]
struct PreparedRegistryWrite {
    filename: String,
    version: String,
    payload_json: String,
    sha256: String,
    expires_at: String,
    envelope: SignedRegistryEnvelope,
    public_key_b64: String,
}

/// Validate signature / metadata / schema / anti-rollback **without writing**.
/// Used so multi-asset bundles can check every asset before any atomic write (H06 REG-03).
fn prepare_registry_write(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
    state: &RegistrySyncState,
) -> Result<PreparedRegistryWrite, RuntimeError> {
    verify_signed_envelope(envelope, public_key_b64)?;
    let filename = validate_asset_payload(&envelope.asset_kind, &envelope.payload_json)?;
    let sha256 = payload_sha256_hex(&envelope.payload_json);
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
    // Unparseable / empty version must fail closed (REG-02).
    if parse_version_segments(&envelope.version).is_none() {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表版本 `{}` 无法解析，已拒绝（fail-closed）",
            envelope.version
        )));
    }
    Ok(PreparedRegistryWrite {
        filename,
        version: envelope.version.clone(),
        payload_json: envelope.payload_json.clone(),
        sha256,
        expires_at: envelope.expires_at.trim().to_string(),
        envelope: envelope.clone(),
        public_key_b64: public_key_b64.trim().to_string(),
    })
}

fn commit_prepared_registry_write(
    registry_dir: &Path,
    prepared: &PreparedRegistryWrite,
    state: &mut RegistrySyncState,
) -> Result<RegistryRefreshReport, RuntimeError> {
    commit_prepared_registry_writes(registry_dir, std::slice::from_ref(prepared), state)?
        .into_iter()
        .next()
        .ok_or_else(|| RuntimeError::Manifest("REG-03: 空提交结果".to_string()))
}

/// REG-03: stage all assets under a UUID dir, promote with fs_atomic pattern; on any failure
/// drop the stage dir (rollback) so live registry files stay untouched until promote succeeds.
fn commit_prepared_registry_writes(
    registry_dir: &Path,
    prepared_list: &[PreparedRegistryWrite],
    state: &mut RegistrySyncState,
) -> Result<Vec<RegistryRefreshReport>, RuntimeError> {
    fs::create_dir_all(registry_dir)?;
    if prepared_list.is_empty() {
        return Ok(Vec::new());
    }

    let stage = registry_dir.join(format!(
        ".wpmmcc-reg-stage-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&stage).map_err(|e| {
        RuntimeError::Manifest(format!("创建注册表暂存目录失败: {e}"))
    })?;
    let mut stage_guard = RegistryStageDirGuard::new(stage.clone());

    for prepared in prepared_list {
        let staged_payload = stage.join(&prepared.filename);
        atomic_write_bytes_fs_pattern(&staged_payload, prepared.payload_json.as_bytes())?;
        let env_body = serde_json::to_string_pretty(&prepared.envelope).map_err(|e| {
            RuntimeError::Manifest(format!("序列化签名信封失败: {e}"))
        })?;
        let staged_sidecar = stage.join(format!("{}.signed.json", prepared.filename));
        atomic_write_bytes_fs_pattern(&staged_sidecar, format!("{env_body}\n").as_bytes())?;
        let staged_pubkey = stage.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        atomic_write_bytes_fs_pattern(
            &staged_pubkey,
            format!("{}\n", prepared.public_key_b64).as_bytes(),
        )?;
    }

    let mut reports = Vec::with_capacity(prepared_list.len());
    for prepared in prepared_list {
        let target = registry_dir.join(&prepared.filename);
        let staged_payload = stage.join(&prepared.filename);
        let payload_bytes = fs::read(&staged_payload).map_err(|e| {
            RuntimeError::Manifest(format!("读取注册表暂存 payload 失败: {e}"))
        })?;
        atomic_write_bytes_fs_pattern(&target, &payload_bytes)?;

        let sidecar = signed_envelope_sidecar_path(&target);
        let staged_sidecar = stage.join(format!("{}.signed.json", prepared.filename));
        let sidecar_bytes = fs::read(&staged_sidecar).map_err(|e| {
            RuntimeError::Manifest(format!("读取注册表暂存 sidecar 失败: {e}"))
        })?;
        atomic_write_bytes_fs_pattern(&sidecar, &sidecar_bytes)?;

        let pubkey_path = registry_dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        let staged_pubkey = stage.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        let pubkey_bytes = fs::read(&staged_pubkey).map_err(|e| {
            RuntimeError::Manifest(format!("读取注册表暂存公钥失败: {e}"))
        })?;
        atomic_write_bytes_fs_pattern(&pubkey_path, &pubkey_bytes)?;

        state.assets.insert(
            prepared.filename.clone(),
            RegistrySyncAssetMeta {
                version: prepared.version.clone(),
                sha256: prepared.sha256.clone(),
                updated_at: current_unix_iso_like(),
                expires_at: (!prepared.expires_at.is_empty()).then(|| prepared.expires_at.clone()),
            },
        );
        reports.push(RegistryRefreshReport {
            asset_kind: prepared.filename.clone(),
            version: prepared.version.clone(),
            installed_path: target.to_string_lossy().to_string(),
            sha256: prepared.sha256.clone(),
            verified_ed25519: true,
        });
    }

    stage_guard.defuse();
    let _ = fs::remove_dir_all(&stage);
    Ok(reports)
}

/// MIR-05: re-verify an on-disk `mirrors.json` override against its `.signed.json` sidecar.
/// Returns the verified payload JSON on success.
pub fn load_verified_mirrors_override(override_path: &Path) -> Result<String, RuntimeError> {
    let sidecar = signed_envelope_sidecar_path(override_path);
    if !sidecar.is_file() {
        return Err(RuntimeError::Manifest(
            "本地 mirrors.json 覆盖缺少签名信封 sidecar（.signed.json），已拒绝未签名覆盖（fail-closed）"
                .to_string(),
        ));
    }
    let env_raw = fs::read_to_string(&sidecar).map_err(|e| {
        RuntimeError::Manifest(format!("读取 mirrors.json 签名信封失败: {e}"))
    })?;
    let envelope: SignedRegistryEnvelope = serde_json::from_str(&env_raw).map_err(|e| {
        RuntimeError::Manifest(format!("解析 mirrors.json 签名信封失败: {e}"))
    })?;

    let pubkey = resolve_registry_verify_pubkey(override_path.parent())?;
    verify_signed_envelope(&envelope, &pubkey)?;

    let filename = validate_asset_payload(&envelope.asset_kind, &envelope.payload_json)?;
    if filename != "mirrors.json" {
        return Err(RuntimeError::Manifest(format!(
            "签名信封资产类型不是 mirrors.json（got `{filename}`）"
        )));
    }

    let disk_raw = fs::read_to_string(override_path).map_err(|e| {
        RuntimeError::Manifest(format!("读取 mirrors.json 覆盖失败: {e}"))
    })?;
    if disk_raw != envelope.payload_json
        && disk_raw.trim_end() != envelope.payload_json.trim_end()
    {
        return Err(RuntimeError::Manifest(
            "mirrors.json 覆盖内容与签名信封 payload 不一致（疑似手改篡改），已拒绝（fail-closed）"
                .to_string(),
        ));
    }
    Ok(envelope.payload_json)
}

fn resolve_registry_verify_pubkey(registry_dir: Option<&Path>) -> Result<String, RuntimeError> {
    if let Ok(v) = std::env::var("WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64") {
        let t = v.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    if let Some(dir) = registry_dir {
        let path = dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        if path.is_file() {
            let raw = fs::read_to_string(&path).map_err(|e| {
                RuntimeError::Manifest(format!("读取 registry-verify-pubkey.b64 失败: {e}"))
            })?;
            let t = raw.trim().to_string();
            if !t.is_empty() {
                return Ok(t);
            }
        }
    }
    Err(RuntimeError::Manifest(
        "无法验签 mirrors.json 覆盖：缺少 WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64 或 registry-verify-pubkey.b64"
            .to_string(),
    ))
}

/// Verify Ed25519 signature, anti-downgrade order, and JSON schema, then atomically write into `registry_dir`.
pub fn apply_signed_registry_envelope(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    let mut state = read_registry_state(registry_dir)?;
    let prepared = prepare_registry_write(registry_dir, envelope, public_key_b64, &state)?;
    let report = commit_prepared_registry_write(registry_dir, &prepared, &mut state)?;
    write_registry_state_atomic(registry_dir, &state)?;
    Ok(report)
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

/// REG-02: a 304 Not Modified is only trusted when every expected asset still has a
/// parseable, non-expired signed `expires_at` from the last verified apply.
fn validate_cached_registry_fresh_for_304(state: &RegistrySyncState) -> Result<(), RuntimeError> {
    let now = now_unix_secs();
    for name in EXPECTED_BUNDLE_ASSETS {
        let Some(meta) = state.assets.get(*name) else {
            return Err(RuntimeError::Manifest(format!(
                "官方 Registry 304 响应缺少本地资产 `{name}` 的签名过期元数据，已拒绝（fail-closed；请 force 重新同步）"
            )));
        };
        let Some(ref expires_raw) = meta.expires_at else {
            return Err(RuntimeError::Manifest(format!(
                "官方 Registry 304：资产 `{name}` 无 signed expires_at，已拒绝视为同步成功（fail-closed）"
            )));
        };
        let expires_unix = parse_registry_expires_at(expires_raw).ok_or_else(|| {
            RuntimeError::Manifest(format!(
                "官方 Registry 304：资产 `{name}` expires_at `{expires_raw}` 无法解析，已拒绝（fail-closed）"
            ))
        })?;
        if expires_unix <= now {
            return Err(RuntimeError::Manifest(format!(
                "官方注册表已过期（资产 `{name}` expires_at={expires_raw}），304 不能视为同步成功（fail-closed）"
            )));
        }
    }
    Ok(())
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

    let mut state = read_registry_state(registry_dir)?;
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
        // REG-02: 304 must not count as a successful refresh without validating
        // signed expiry retained from the last verified apply (fail-closed).
        validate_cached_registry_fresh_for_304(&state)?;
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
        write_registry_state_atomic(registry_dir, &state)?;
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

    // Check-before-write (H06 REG-03): prepare every asset (sig/key_id/expiry/schema/anti-rollback)
    // before committing any write, so a later rejection cannot leave a partial bundle on disk.
    let mut prepared_writes = Vec::new();
    let mut skipped_assets = Vec::new();
    for (asset_name, env) in &bundle.envelopes {
        let prepared = prepare_registry_write(registry_dir, env, pub_clean, &state)?;
        if &prepared.filename != asset_name && asset_name.trim() != prepared.filename {
            return Err(RuntimeError::Manifest(format!(
                "官方 Registry Bundle 键名 `{asset_name}` 与签名资产类型 `{}` 不匹配",
                prepared.filename
            )));
        }
        let disk_path = registry_dir.join(&prepared.filename);
        let disk_matches = if disk_path.is_file() {
            fs::read_to_string(&disk_path)
                .map(|raw| payload_sha256_hex(&raw) == prepared.sha256)
                .unwrap_or(false)
        } else {
            false
        };
        if !force && disk_matches {
            skipped_assets.push(prepared.filename);
            continue;
        }
        prepared_writes.push(prepared);
    }

    // REG-03: commit the whole prepared set via staging; failure rolls back the stage dir.
    let updated_assets =
        commit_prepared_registry_writes(registry_dir, &prepared_writes, &mut state)?;

    let etag_final = header_etag
        .or(bundle.etag)
        .unwrap_or_default();
    let synced_at = bundle
        .generated_at
        .unwrap_or_else(current_unix_iso_like);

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

        // REG-02: expire retained signed metadata → 304 must fail-closed
        let mut stale = read_registry_state(&dir).unwrap();
        for meta in stale.assets.values_mut() {
            meta.expires_at = Some("unix:1".to_string());
        }
        write_registry_state_atomic(&dir, &stale).unwrap();
        let expired_304 = sync_official_registry_bundle(&dir, &base, &pub_b64, false)
            .await
            .unwrap_err();
        assert!(
            expired_304.to_string().contains("过期"),
            "unexpected 304 expiry error: {expired_304}"
        );

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reg_02_envelope_serde_default_dual_reads_old_envelopes_then_fail_closed() {
        // Old envelope JSON without key_id/expires_at must deserialize (compat) then
        // fail closed at verify — not at serde parse.
        let raw = r#"{
            "version": "2026.01.01",
            "asset_kind": "mirrors.json",
            "payload_json": "{}",
            "signature_b64": "AAAA"
        }"#;
        let env: SignedRegistryEnvelope = serde_json::from_str(raw).expect("dual-read deserialize");
        assert!(env.key_id.is_empty());
        assert!(env.expires_at.is_empty());
        let pub_b64 = B64.encode([0u8; 32]);
        let err = verify_signed_envelope(&env, &pub_b64).unwrap_err();
        assert!(
            err.to_string().contains("key_id") || err.to_string().contains("expires_at"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn reg_01_custom_and_official_registry_state_dirs_are_isolated() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let official = root.join("registry");
        let custom = root.join("registry").join("custom");
        fs::create_dir_all(&official).unwrap();
        fs::create_dir_all(&custom).unwrap();

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();

        let (custom_env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "9999.0.0", "mirrors.json", &payload).unwrap();
        apply_signed_registry_envelope(&custom, &custom_env, &pub_b64).unwrap();

        // Official still accepts a lower version because state dirs are isolated (REG-01).
        let (official_env, _) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.08", "mirrors.json", &payload).unwrap();
        apply_signed_registry_envelope(&official, &official_env, &pub_b64).unwrap();

        let custom_state = read_registry_state(&custom).unwrap();
        let official_state = read_registry_state(&official).unwrap();
        assert_eq!(
            custom_state.assets["mirrors.json"].version,
            "9999.0.0"
        );
        assert_eq!(
            official_state.assets["mirrors.json"].version,
            "2026.12.08"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn h06b_registry_envelope_requires_key_id_rejects_expired_and_checks_before_write() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-h06b-reg-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();

        let (mut env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.08", "mirrors.json", &payload)
                .unwrap();
        assert!(!env.key_id.trim().is_empty());
        assert!(parse_registry_expires_at(&env.expires_at).is_some());
        apply_signed_registry_envelope(&dir, &env, &pub_b64).unwrap();

        // Missing key_id → fail-closed (signature bytes still present but metadata incomplete).
        env.key_id.clear();
        let missing_key = apply_signed_registry_envelope(&dir, &env, &pub_b64).unwrap_err();
        assert!(
            missing_key.to_string().contains("key_id"),
            "unexpected: {missing_key}"
        );

        // Expired envelope → fail-closed; local mirrors.json must stay untouched.
        let (expired, _) = sign_registry_envelope_with_expiry(
            pkcs8.as_ref(),
            "2026.12.09",
            "mirrors.json",
            &payload,
            "unix:1",
        )
        .unwrap();
        let expired_err = apply_signed_registry_envelope(&dir, &expired, &pub_b64).unwrap_err();
        assert!(
            expired_err.to_string().contains("过期"),
            "unexpected: {expired_err}"
        );
        let preserved = fs::read_to_string(dir.join("mirrors.json")).unwrap();
        assert_eq!(preserved, payload);

        // Check-before-write: second asset fails anti-rollback → first asset must not land.
        let adapters = include_str!("../../../registry/agent-adapters.json");
        let caps = crate::EMBEDDED_CAPABILITY_CATALOG_JSON;
        let (ok_adapters, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.08.010000",
            "agent-adapters.json",
            adapters,
        )
        .unwrap();
        let (ok_caps, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.08.010000",
            "capability-catalog.json",
            caps,
        )
        .unwrap();
        // Seed a higher installed capability-catalog version so the second prepare fails.
        let mut state = read_registry_state(&dir).unwrap();
        state.assets.insert(
            "capability-catalog.json".to_string(),
            RegistrySyncAssetMeta {
                version: "9999.0.0".to_string(),
                sha256: "deadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef"
                    .to_string(),
                updated_at: "unix:1".to_string(),
                expires_at: Some(format_unix_expiry(now_unix_secs() + 3600)),
            },
        );
        write_registry_state_atomic(&dir, &state).unwrap();
        fs::write(dir.join("capability-catalog.json"), b"{\"schema_version\":\"1\",\"capabilities\":[]}\n").unwrap();

        let prepared_a = prepare_registry_write(&dir, &ok_adapters, &pub_b64, &state).unwrap();
        let prepared_b_err = prepare_registry_write(&dir, &ok_caps, &pub_b64, &state).unwrap_err();
        assert!(
            prepared_b_err.to_string().contains("拒绝回滚"),
            "unexpected: {prepared_b_err}"
        );
        // Because check-before-write failed on asset B, never commit A.
        assert!(!dir.join("agent-adapters.json").is_file());
        let _ = prepared_a; // intentionally unused — proves prepare-only path

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn mir05_hand_edited_mirrors_override_fails_closed_and_load_falls_back_to_embedded() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-mir05-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": {
                "binaries": {},
                "containers": {
                    "registries_cn": ["mir05.example.cn"],
                    "registries_official": ["docker.io"]
                },
                "package_managers": {}
            },
            "catalog": []
        })
        .to_string();
        let (env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.09", "mirrors.json", &payload).unwrap();
        apply_signed_registry_envelope(&dir, &env, &pub_b64).unwrap();

        let mirrors_path = dir.join("mirrors.json");
        assert!(signed_envelope_sidecar_path(&mirrors_path).is_file());
        let verified = load_verified_mirrors_override(&mirrors_path).unwrap();
        assert!(verified.contains("mir05.example.cn"));

        // Hand-edit payload → signature/payload mismatch must fail closed.
        fs::write(&mirrors_path, payload.replace("mir05.example.cn", "evil.example.cn")).unwrap();
        let tamper_err = load_verified_mirrors_override(&mirrors_path).unwrap_err();
        assert!(
            tamper_err.to_string().contains("不一致") || tamper_err.to_string().contains("fail-closed"),
            "got {tamper_err}"
        );

        let refused = crate::load_mirrors_manifest_with_unsigned_policy(Some(&mirrors_path), false)
            .unwrap();
        let refused_cn = refused.layers.containers.registries_cn.clone();
        assert!(
            !refused_cn.iter().any(|u| u.contains("evil.example.cn")),
            "unsigned/tampered override must not be trusted: {refused_cn:?}"
        );
        assert!(
            !refused_cn.iter().any(|u| u.contains("mir05.example.cn")),
            "must fall back to embedded, not the signed-but-stale payload: {refused_cn:?}"
        );

        // Bare unsigned file (no sidecar) also refused when allow_unsigned=false.
        let bare = dir.join("bare-mirrors.json");
        fs::write(&bare, &payload).unwrap();
        let bare_err = load_verified_mirrors_override(&bare).unwrap_err();
        assert!(
            bare_err.to_string().contains("未签名") || bare_err.to_string().contains("sidecar"),
            "got {bare_err}"
        );

        let _ = fs::remove_dir_all(dir);
    }
}
