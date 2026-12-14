//! Ed25519-signed Track-B registry asset hot-reload (`mirrors.json`, `agent-adapters.json`,
//! and `capability-catalog.json`) with cryptographic verification (`ring::signature::ED25519`)
//! and automatic embedded fallback.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Test-only: fail promote once promoted.len() reaches this count (thread-local).
#[cfg(test)]
std::thread_local! {
    static TEST_FAIL_PROMOTE_AFTER: std::cell::Cell<usize> = const { std::cell::Cell::new(usize::MAX) };
}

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

/// REG-01: official Track-B sync namespace under `<data_dir>/registry/official/`.
///
/// Disagreements doc rejects "official key overrides custom-signed content"; isolation is by
/// directory, not by key takeover.
pub const OFFICIAL_REGISTRY_SUBDIR: &str = "official";
/// REG-01: custom / third-party signed refresh namespace under `<data_dir>/registry/custom/`.
pub const CUSTOM_REGISTRY_SUBDIR: &str = "custom";

/// Which Track-B on-disk namespace a registry directory belongs to (REG-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegistryAssetNamespace {
    Official,
    Custom,
}

/// `<registry_root>/official` — destination for Cloud API Track-B bundle sync.
pub fn official_registry_dir(registry_root: &Path) -> PathBuf {
    registry_root.join(OFFICIAL_REGISTRY_SUBDIR)
}

/// `<registry_root>/custom` — destination for user/third-party signed refresh.
pub fn custom_registry_dir(registry_root: &Path) -> PathBuf {
    registry_root.join(CUSTOM_REGISTRY_SUBDIR)
}

/// Infer namespace from the directory leaf name (`official` / `custom`).
///
/// Returns `None` for legacy flat dirs or unrelated paths (callers decide compat vs fail-closed).
pub fn registry_dir_namespace(dir: &Path) -> Option<RegistryAssetNamespace> {
    match dir.file_name().and_then(|s| s.to_str()) {
        Some(OFFICIAL_REGISTRY_SUBDIR) => Some(RegistryAssetNamespace::Official),
        Some(CUSTOM_REGISTRY_SUBDIR) => Some(RegistryAssetNamespace::Custom),
        _ => None,
    }
}

/// Fail-closed when a sync/apply target is clearly the wrong REG-01 namespace.
///
/// - Official sync must never target `…/custom`.
/// - Custom refresh must never target `…/official`.
/// - Legacy flat dirs (no leaf match) are allowed for low-level tests / pre-migration callers.
pub fn assert_registry_dir_namespace(
    dir: &Path,
    expected: RegistryAssetNamespace,
) -> Result<(), RuntimeError> {
    match (registry_dir_namespace(dir), expected) {
        (Some(got), exp) if got != exp => Err(RuntimeError::Manifest(format!(
            "REG-01: 注册表目录命名空间错误（期望 {:?}，实际 {:?}，path={}），已拒绝混写（fail-closed）",
            exp,
            got,
            dir.display()
        ))),
        _ => Ok(()),
    }
}

fn legacy_flat_registry_filenames() -> impl Iterator<Item = String> {
    let mut names: Vec<String> = EXPECTED_BUNDLE_ASSETS
        .iter()
        .flat_map(|asset| {
            [
                (*asset).to_string(),
                format!("{asset}.signed.json"),
            ]
        })
        .collect();
    names.push(REGISTRY_STATE_FILENAME.to_string());
    names.push(REGISTRY_VERIFY_PUBKEY_FILENAME.to_string());
    names.into_iter()
}

/// One-shot REG-01 migration: treat legacy flat `<registry_root>/<asset>` as **official** and
/// adopt into `<registry_root>/official/` when the destination is missing.
///
/// Honesty limits (documented for agents / operators):
/// - Flat files are assumed to be prior official sync output, not custom.
/// - **Never** reads, moves, or deletes anything under `custom/` — user custom stays put.
/// - If `official/<file>` already exists, the flat twin is left untouched (no blind overwrite);
///   operators may delete stale flat leftovers after verifying `official/`.
/// - Returns `Ok(true)` when at least one file was moved/copied into `official/`.
pub fn migrate_legacy_flat_registry_into_official(
    registry_root: &Path,
) -> Result<bool, RuntimeError> {
    if !registry_root.is_dir() {
        return Ok(false);
    }
    let official = official_registry_dir(registry_root);
    let mut moved_any = false;
    for name in legacy_flat_registry_filenames() {
        let src = registry_root.join(&name);
        if !src.is_file() {
            continue;
        }
        // Skip if somehow a "file" is the custom/official directory name — only migrate assets.
        if name == CUSTOM_REGISTRY_SUBDIR || name == OFFICIAL_REGISTRY_SUBDIR {
            continue;
        }
        let dest = official.join(&name);
        if dest.exists() {
            // Prefer existing official/; do not clobber or delete flat blindly.
            continue;
        }
        fs::create_dir_all(&official).map_err(|e| {
            RuntimeError::Manifest(format!(
                "REG-01: 创建 official/ 失败 {}: {e}",
                official.display()
            ))
        })?;
        match fs::rename(&src, &dest) {
            Ok(()) => moved_any = true,
            Err(_) => {
                // Cross-device or busy: copy then remove source so dual-read cannot freeze sync.
                fs::copy(&src, &dest).map_err(|e| {
                    RuntimeError::Manifest(format!(
                        "REG-01: 迁移 {} → {} 失败: {e}",
                        src.display(),
                        dest.display()
                    ))
                })?;
                let _ = fs::remove_file(&src);
                moved_any = true;
            }
        }
    }
    Ok(moved_any)
}

/// Ensure `official/` + `custom/` exist and run flat→official migration once.
pub fn ensure_registry_namespace_layout(registry_root: &Path) -> Result<(), RuntimeError> {
    fs::create_dir_all(official_registry_dir(registry_root)).map_err(|e| {
        RuntimeError::Manifest(format!(
            "REG-01: 创建 official/ 失败: {e}"
        ))
    })?;
    fs::create_dir_all(custom_registry_dir(registry_root)).map_err(|e| {
        RuntimeError::Manifest(format!("REG-01: 创建 custom/ 失败: {e}"))
    })?;
    let _ = migrate_legacy_flat_registry_into_official(registry_root)?;
    Ok(())
}

/// Sidecar name for a Track-B asset payload (`mirrors.json` → `mirrors.json.signed.json`).
pub fn signed_envelope_sidecar_path(asset_path: &Path) -> PathBuf {
    let name = asset_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("asset");
    asset_path.with_file_name(format!("{name}.signed.json"))
}

/// Serde default when `schema_version` is omitted on wire (legacy envelopes → v1 dual-read).
fn default_envelope_schema_version() -> u32 {
    1
}

/// New signs use schema 2 so `schema_version` is covered by Ed25519 canonical bytes.
pub const CURRENT_ENVELOPE_SCHEMA_VERSION: u32 = 2;
/// Highest schema major this build can verify (fail-closed above).
pub const MAX_ENVELOPE_SCHEMA_VERSION: u32 = 2;

/// Signed envelope transferred over HTTPS or air-gapped local files for Track-B hot-reload.
///
/// H06 registry-catalog envelope metadata (docs/10 REG-01/02): `key_id`, `expires_at`,
/// `issued_at`, and monotonic `sequence` are required and covered by the Ed25519 signature.
///
/// Missing/empty/expired/mismatched fields fail closed before any registry write.
///
/// `schema_version`: dual-read default `1` when omitted. New signs emit `2` and bind it in
/// canonical (`wpmmcc-registry-v2\n{schema_version}\n…`). Legacy `schema_version==1` (or
/// missing → 1) still verifies against `wpmmcc-registry-v1\n…` without `schema_version` in
/// the signed bytes. Unknown majors `> MAX_ENVELOPE_SCHEMA_VERSION` fail closed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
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
    /// Issue instant (`unix:<secs>` or RFC3339 Z). Required on verify for new envelopes.
    // compat: since 2026-12 / REG-02, remove from post-ga — dual-read old envelopes missing issued_at
    #[serde(default)]
    pub issued_at: String,
    /// Monotonic per-asset sequence (signed). `0` means missing (fail-closed on verify).
    // compat: since 2026-12 / REG-02, remove from post-ga — dual-read old envelopes missing sequence
    #[serde(default)]
    pub sequence: u64,
    /// Envelope schema major. Dual-read default 1; new signs use 2 (in canonical). Reject > max.
    // compat: since 2026-12 / REG-02-BUNDLE, remove from post-ga — dual-read old envelopes
    #[serde(default = "default_envelope_schema_version")]
    pub schema_version: u32,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegistrySyncAssetMeta {
    pub version: String,
    pub sha256: String,
    pub updated_at: String,
    /// Signed envelope expiry retained for 304 revalidation (REG-02).
    #[serde(default)]
    pub expires_at: Option<String>,
    /// Last accepted signed sequence (REG-02 anti-rollback).
    #[serde(default)]
    pub sequence: Option<u64>,
    /// Last accepted signed issued_at (informational / dual-read).
    #[serde(default)]
    pub issued_at: Option<String>,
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
    /// REG-02-BUNDLE: Ed25519 over ordered asset signature identity (optional dual-read).
    #[serde(default)]
    bundle_signature_b64: Option<String>,
    /// REG-02-BUNDLE: monotonic bundle sequence covered by `bundle_signature_b64`.
    #[serde(default)]
    bundle_sequence: Option<u64>,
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

/// Legacy canonical (schema_version 1 / missing): `schema_version` is **not** in the signed bytes.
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

/// Schema ≥2 canonical: binds `schema_version` so unsigned bumps fail verify.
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

/// Resolve effective schema (0 → 1) and build the matching canonical message.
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
) -> Result<Vec<u8>, RuntimeError> {
    let schema = if schema_version == 0 {
        1
    } else {
        schema_version
    };
    if schema > MAX_ENVELOPE_SCHEMA_VERSION {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表信封 schema_version={schema} 不受支持，已拒绝（fail-closed）"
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

/// REG-02-BUNDLE: canonical bytes for a multi-asset bundle identity.
///
/// Ordered by asset name; each line binds `signature_b64` + `issued_at` + `sequence` so
/// re-signing any asset (even with identical payload) changes the bundle identity.
pub fn registry_bundle_canonical_bytes<'a>(
    bundle_sequence: u64,
    envelopes: impl IntoIterator<Item = (&'a str, &'a SignedRegistryEnvelope)>,
) -> Vec<u8> {
    let mut ordered: BTreeMap<&str, &SignedRegistryEnvelope> = BTreeMap::new();
    for (name, env) in envelopes {
        ordered.insert(name, env);
    }
    let mut out = format!("wpmmcc-registry-bundle-v1\n{bundle_sequence}\n");
    for (name, env) in ordered {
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

/// Digest used as HTTP ETag / local cache identity for a verified envelope set (REG-02-BUNDLE).
///
/// Explicitly includes each envelope's signature + issued_at + sequence (not payload alone),
/// so any envelope re-sign busts cache even when payloads are byte-identical.
pub fn registry_bundle_identity_etag<'a>(
    envelopes: impl IntoIterator<Item = &'a SignedRegistryEnvelope>,
) -> String {
    let mut seed = String::new();
    let mut ordered: BTreeMap<&str, &SignedRegistryEnvelope> = BTreeMap::new();
    for env in envelopes {
        let key = env.asset_kind.trim();
        ordered.insert(key, env);
    }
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
    let digest = {
        let mut hasher = Sha256::new();
        hasher.update(seed.as_bytes());
        hasher
            .finalize()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>()
    };
    format!("\"{}\"", &digest[..24])
}

/// Sign a multi-asset bundle identity with the same Track-B Ed25519 key (REG-02-BUNDLE).
pub fn sign_registry_bundle_identity(
    pkcs8_bytes: &[u8],
    bundle_sequence: u64,
    envelopes: &BTreeMap<String, SignedRegistryEnvelope>,
) -> Result<String, RuntimeError> {
    if bundle_sequence == 0 {
        return Err(RuntimeError::Manifest(
            "Track-B registry bundle_sequence 必须为非零单调序号".to_string(),
        ));
    }
    let kp = Ed25519KeyPair::from_pkcs8(pkcs8_bytes)
        .map_err(|_| RuntimeError::Manifest("无效的 Ed25519 PKCS#8 私钥".to_string()))?;
    let msg = registry_bundle_canonical_bytes(
        bundle_sequence,
        envelopes.iter().map(|(k, v)| (k.as_str(), v)),
    );
    let sig = kp.sign(&msg);
    Ok(B64.encode(sig.as_ref()))
}

/// Verify optional bundle-level signature (fail-closed when present; dual-read when omitted).
pub fn verify_registry_bundle_signature(
    public_key_b64: &str,
    bundle_sequence: u64,
    bundle_signature_b64: &str,
    envelopes: &BTreeMap<String, SignedRegistryEnvelope>,
) -> Result<(), RuntimeError> {
    let sig_raw = bundle_signature_b64.trim();
    if sig_raw.is_empty() {
        return Err(RuntimeError::Manifest(
            "Track-B registry bundle_signature_b64 为空，已拒绝（fail-closed）".to_string(),
        ));
    }
    if bundle_sequence == 0 {
        return Err(RuntimeError::Manifest(
            "Track-B registry bundle_sequence 缺失或为 0，已拒绝（fail-closed）".to_string(),
        ));
    }
    let pub_bytes = B64
        .decode(public_key_b64.trim().as_bytes())
        .map_err(|e| RuntimeError::Manifest(format!("无效的公钥 Base64: {e}")))?;
    if pub_bytes.len() != 32 {
        return Err(RuntimeError::Manifest(
            "Track-B Ed25519 公钥长度必须为 32 字节".to_string(),
        ));
    }
    let sig_bytes = B64.decode(sig_raw.as_bytes()).map_err(|e| {
        RuntimeError::Manifest(format!("无效的 bundle_signature_b64 Base64: {e}"))
    })?;
    let msg = registry_bundle_canonical_bytes(
        bundle_sequence,
        envelopes.iter().map(|(k, v)| (k.as_str(), v)),
    );
    UnparsedPublicKey::new(&ED25519, &pub_bytes)
        .verify(&msg, &sig_bytes)
        .map_err(|_| {
            RuntimeError::Manifest(
                "Track-B registry bundle 级 Ed25519 签名校验失败（资产签名已变但 bundle 身份未更新），已拒绝（fail-closed）"
                    .to_string(),
            )
        })
}

/// Sign a Track-B registry JSON payload with Ed25519 PKCS#8 (default 30-day expiry).
pub fn sign_registry_envelope(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
) -> Result<(SignedRegistryEnvelope, String), RuntimeError> {
    let now = now_unix_secs();
    let expires_at = format_unix_expiry(now.saturating_add(DEFAULT_ENVELOPE_TTL_SECS));
    let issued_at = format_unix_expiry(now);
    // Default sequence: unix millis (monotonic for successive local signs within a second).
    let seq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(now)
        .max(1);
    sign_registry_envelope_with_meta(
        pkcs8_bytes,
        version,
        asset_kind,
        payload_json,
        &issued_at,
        seq,
        &expires_at,
    )
}

/// Sign a Track-B registry envelope with an explicit `expires_at` (`unix:<secs>` or RFC3339 Z).
pub fn sign_registry_envelope_with_expiry(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
    expires_at: &str,
) -> Result<(SignedRegistryEnvelope, String), RuntimeError> {
    let now = now_unix_secs();
    let issued_at = format_unix_expiry(now);
    let seq = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(now)
        .max(1);
    sign_registry_envelope_with_meta(
        pkcs8_bytes,
        version,
        asset_kind,
        payload_json,
        &issued_at,
        seq,
        expires_at,
    )
}

/// Sign a Track-B registry envelope with explicit REG-02 `issued_at` + monotonic `sequence`.
pub fn sign_registry_envelope_with_meta(
    pkcs8_bytes: &[u8],
    version: &str,
    asset_kind: &str,
    payload_json: &str,
    issued_at: &str,
    sequence: u64,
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
    let issued_clean = issued_at.trim();
    if issued_clean.is_empty() || parse_registry_expires_at(issued_clean).is_none() {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封 issued_at 缺失或无法解析".to_string(),
        ));
    }
    if sequence == 0 {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封 sequence 必须为非零单调序号".to_string(),
        ));
    }
    let schema_version = CURRENT_ENVELOPE_SCHEMA_VERSION;
    let msg = canonical_signing_bytes_for_schema(
        schema_version,
        version,
        asset_kind,
        &key_id,
        expires_clean,
        issued_clean,
        sequence,
        payload_json,
    )?;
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
            issued_at: issued_clean.to_string(),
            sequence,
            schema_version,
        },
        pub_b64,
    ))
}

/// Verify key_id / expiry / issued_at / sequence / Ed25519 signature before any write (fail-closed).
pub fn verify_signed_envelope(
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<(), RuntimeError> {
    // Reject unknown schema majors before crypto / key_id checks (fail-closed).
    let schema = if envelope.schema_version == 0 {
        1
    } else {
        envelope.schema_version
    };
    if schema > MAX_ENVELOPE_SCHEMA_VERSION {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表信封 schema_version={schema} 不受支持，已拒绝（fail-closed）"
        )));
    }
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

    let issued_raw = envelope.issued_at.trim();
    if issued_raw.is_empty() {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封缺少 issued_at，已拒绝（fail-closed）".to_string(),
        ));
    }
    if parse_registry_expires_at(issued_raw).is_none() {
        return Err(RuntimeError::Manifest(format!(
            "Track-B 注册表信封 issued_at `{issued_raw}` 无法解析，已拒绝（fail-closed）"
        )));
    }
    if envelope.sequence == 0 {
        return Err(RuntimeError::Manifest(
            "Track-B 注册表信封缺少 sequence（或为 0），已拒绝（fail-closed）".to_string(),
        ));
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
    // schema ≥2 → v2 canonical (includes schema_version); schema 1 / missing → legacy v1 path.
    let msg = canonical_signing_bytes_for_schema(
        envelope.schema_version,
        &envelope.version,
        &envelope.asset_kind,
        key_id,
        expires_raw,
        issued_raw,
        envelope.sequence,
        &envelope.payload_json,
    )?;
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
    allow_cached_replay: bool,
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
    // REG-02: monotonic sequence anti-rollback (fail-closed when rolling back).
    if let Some(prev) = state.assets.get(&filename)
        && let Some(prev_seq) = prev.sequence
        && envelope.sequence <= prev_seq
    {
        // A 200 can renew only one asset. The other signed envelopes may be
        // replayed idempotently only if their full verified metadata/payload matches.
        let unchanged = allow_cached_replay && envelope.sequence == prev_seq
            && prev.sha256 == sha256 && prev.version == envelope.version
            && prev.issued_at.as_ref() == Some(&envelope.issued_at)
            && prev.expires_at.as_ref() == Some(&envelope.expires_at);
        if !unchanged {
            return Err(RuntimeError::Manifest(format!(
                "拒绝回滚 Track-B 注册表序号 `{filename}`：新 sequence `{}` ≤ 本地已安装 `{}`（fail-closed）",
                envelope.sequence, prev_seq
            )));
        }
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

/// Promote one staged file into the live registry tree, keeping a rollback copy when needed.
fn promote_staged_file(
    staged: &Path,
    live: &Path,
    rollback_dir: &Path,
    promoted: &mut Vec<(PathBuf, Option<PathBuf>)>,
) -> Result<(), RuntimeError> {
    #[cfg(test)]
    {
        let fail_after = TEST_FAIL_PROMOTE_AFTER.with(|c| c.get());
        if promoted.len() >= fail_after {
            return Err(RuntimeError::Manifest(
                "REG-03: test-injected mid-promote failure".to_string(),
            ));
        }
    }
    let backup = if live.exists() {
        let name = live
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("asset");
        let backup_path = rollback_dir.join(format!(
            "{name}.bak-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::rename(live, &backup_path).map_err(|e| {
            RuntimeError::Manifest(format!(
                "REG-03: 备份注册表文件失败 {} → {}: {e}",
                live.display(),
                backup_path.display()
            ))
        })?;
        Some(backup_path)
    } else {
        None
    };

    let promote_result = match fs::rename(staged, live) {
        Ok(()) => Ok(()),
        Err(_) => {
            // Cross-device: copy via UUID temp + rename (fs_atomic pattern).
            match fs::read(staged) {
                Ok(bytes) => atomic_write_bytes_fs_pattern(live, &bytes),
                Err(e) => Err(RuntimeError::Manifest(format!(
                    "REG-03: 读取暂存文件失败 {}: {e}",
                    staged.display()
                ))),
            }
        }
    };

    match promote_result {
        Ok(()) => {
            promoted.push((live.to_path_buf(), backup));
            Ok(())
        }
        Err(e) => {
            // Undo this attempt's backup move before bubbling up.
            if let Some(ref backup_path) = backup {
                let _ = fs::rename(backup_path, live);
            }
            Err(e)
        }
    }
}

fn rollback_promoted_files(promoted: &[(PathBuf, Option<PathBuf>)]) {
    for (live, backup) in promoted.iter().rev() {
        let _ = fs::remove_file(live);
        if let Some(backup_path) = backup {
            let _ = fs::rename(backup_path, live);
        }
    }
}

/// REG-03: stage all assets under a UUID dir, then promote with per-file backup.
///
/// On any mid-promote failure, already-promoted live files are restored from the rollback
/// dir (no half-applied official/custom tree). Stage + rollback dirs are RAII-cleaned.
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

    let rollback = registry_dir.join(format!(
        ".wpmmcc-reg-rollback-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&rollback).map_err(|e| {
        RuntimeError::Manifest(format!("创建注册表回滚目录失败: {e}"))
    })?;
    let mut rollback_guard = RegistryStageDirGuard::new(rollback.clone());

    let pubkey_b64 = prepared_list
        .last()
        .map(|p| p.public_key_b64.clone())
        .unwrap_or_default();

    for prepared in prepared_list {
        let staged_payload = stage.join(&prepared.filename);
        atomic_write_bytes_fs_pattern(&staged_payload, prepared.payload_json.as_bytes())?;
        let env_body = serde_json::to_string_pretty(&prepared.envelope).map_err(|e| {
            RuntimeError::Manifest(format!("序列化签名信封失败: {e}"))
        })?;
        let staged_sidecar = stage.join(format!("{}.signed.json", prepared.filename));
        atomic_write_bytes_fs_pattern(&staged_sidecar, format!("{env_body}\n").as_bytes())?;
    }
    atomic_write_bytes_fs_pattern(
        &stage.join(REGISTRY_VERIFY_PUBKEY_FILENAME),
        format!("{pubkey_b64}\n").as_bytes(),
    )?;

    let mut promoted: Vec<(PathBuf, Option<PathBuf>)> = Vec::new();
    let promote_all = (|| -> Result<Vec<RegistryRefreshReport>, RuntimeError> {
        let mut reports = Vec::with_capacity(prepared_list.len());
        for prepared in prepared_list {
            let target = registry_dir.join(&prepared.filename);
            let staged_payload = stage.join(&prepared.filename);
            promote_staged_file(&staged_payload, &target, &rollback, &mut promoted)?;

            let sidecar = signed_envelope_sidecar_path(&target);
            let staged_sidecar = stage.join(format!("{}.signed.json", prepared.filename));
            promote_staged_file(&staged_sidecar, &sidecar, &rollback, &mut promoted)?;

            reports.push(RegistryRefreshReport {
                asset_kind: prepared.filename.clone(),
                version: prepared.version.clone(),
                installed_path: target.to_string_lossy().to_string(),
                sha256: prepared.sha256.clone(),
                verified_ed25519: true,
            });
        }
        let pubkey_path = registry_dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        let staged_pubkey = stage.join(REGISTRY_VERIFY_PUBKEY_FILENAME);
        promote_staged_file(&staged_pubkey, &pubkey_path, &rollback, &mut promoted)?;
        Ok(reports)
    })();

    let reports = match promote_all {
        Ok(reports) => reports,
        Err(e) => {
            rollback_promoted_files(&promoted);
            return Err(e);
        }
    };

    // Mutate in-memory state only after the full live tree promote succeeded.
    for prepared in prepared_list {
        state.assets.insert(
            prepared.filename.clone(),
            RegistrySyncAssetMeta {
                version: prepared.version.clone(),
                sha256: prepared.sha256.clone(),
                updated_at: current_unix_iso_like(),
                expires_at: (!prepared.expires_at.is_empty()).then(|| prepared.expires_at.clone()),
                sequence: (prepared.envelope.sequence > 0).then_some(prepared.envelope.sequence),
                issued_at: {
                    let issued = prepared.envelope.issued_at.trim();
                    (!issued.is_empty()).then(|| issued.to_string())
                },
            },
        );
    }

    stage_guard.defuse();
    rollback_guard.defuse();
    let _ = fs::remove_dir_all(&stage);
    let _ = fs::remove_dir_all(&rollback);
    Ok(reports)
}

/// REG-03 / L3: clear official Track-B sync artifacts under `registry_dir` (fail-closed).
///
/// Removes expected assets, sidecars, `registry-state.json`, and the verify pubkey pin file.
/// Does **not** touch `custom/` (callers must pass the official dir). Used by
/// [`sync_official_registry_bundle`] when `force=true`; no new MCP/L3 product command.
pub fn reset_official_registry_state(registry_dir: &Path) -> Result<(), RuntimeError> {
    assert_registry_dir_namespace(registry_dir, RegistryAssetNamespace::Official)?;
    if !registry_dir.exists() {
        return Ok(());
    }
    for name in EXPECTED_BUNDLE_ASSETS {
        let asset = registry_dir.join(name);
        if asset.is_file() {
            fs::remove_file(&asset).map_err(|e| {
                RuntimeError::Manifest(format!(
                    "REG-03: 重置删除 {} 失败: {e}",
                    asset.display()
                ))
            })?;
        }
        let sidecar = signed_envelope_sidecar_path(&asset);
        if sidecar.is_file() {
            fs::remove_file(&sidecar).map_err(|e| {
                RuntimeError::Manifest(format!(
                    "REG-03: 重置删除 sidecar {} 失败: {e}",
                    sidecar.display()
                ))
            })?;
        }
    }
    for name in [REGISTRY_STATE_FILENAME, REGISTRY_VERIFY_PUBKEY_FILENAME] {
        let path = registry_dir.join(name);
        if path.is_file() {
            fs::remove_file(&path).map_err(|e| {
                RuntimeError::Manifest(format!(
                    "REG-03: 重置删除 {} 失败: {e}",
                    path.display()
                ))
            })?;
        }
    }
    // Best-effort cleanup of interrupted stage/rollback dirs.
    if let Ok(entries) = fs::read_dir(registry_dir) {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(s) = name.to_str() else { continue };
            if (s.starts_with(".wpmmcc-reg-stage-") || s.starts_with(".wpmmcc-reg-rollback-"))
                && entry.path().is_dir()
            {
                let _ = fs::remove_dir_all(entry.path());
            }
        }
    }
    Ok(())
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
    // Prefer the per-namespace pin written at apply time (`registry/custom/` vs
    // `registry/official/`). Env `WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64` must not
    // override a custom refresh key or MIR-05 re-verify falls back to embedded.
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
    if let Ok(v) = std::env::var("WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64") {
        let t = v.trim().to_string();
        if !t.is_empty() {
            return Ok(t);
        }
    }
    Err(RuntimeError::Manifest(
        "无法验签 mirrors.json 覆盖：缺少 registry-verify-pubkey.b64 或 WPMMCC_OFFICIAL_REGISTRY_PUBKEY_B64"
            .to_string(),
    ))
}

/// Verify Ed25519 signature, anti-downgrade order, and JSON schema, then atomically write into `registry_dir`.
///
/// Low-level apply used by tests and both namespaces. Prefer
/// [`apply_custom_signed_registry_envelope`] for user refresh and
/// [`sync_official_registry_bundle`] for official sync so REG-01 namespaces stay isolated.
pub fn apply_signed_registry_envelope(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    let mut state = read_registry_state(registry_dir)?;
    let prepared = prepare_registry_write(registry_dir, envelope, public_key_b64, &state, false)?;
    let report = commit_prepared_registry_write(registry_dir, &prepared, &mut state)?;
    write_registry_state_atomic(registry_dir, &state)?;
    Ok(report)
}

/// Apply a custom/third-party signed envelope into the **custom** namespace only (REG-01).
///
/// Fail-closed if `registry_dir` is clearly `…/official` — official key must not overwrite
/// custom-signed content via this path, and custom must not write into official/.
pub fn apply_custom_signed_registry_envelope(
    registry_dir: &Path,
    envelope: &SignedRegistryEnvelope,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    assert_registry_dir_namespace(registry_dir, RegistryAssetNamespace::Custom)?;
    apply_signed_registry_envelope(registry_dir, envelope, public_key_b64)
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
fn validate_cached_registry_fresh_for_304(
    state: &RegistrySyncState,
    headers: &reqwest::header::HeaderMap,
    now: u64,
) -> Result<(), RuntimeError> {
    let mut expected = BTreeMap::new();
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
        let issued = meta.issued_at.as_deref().filter(|s| parse_registry_expires_at(s).is_some())
            .ok_or_else(|| RuntimeError::Manifest(format!(
                "官方 Registry 304：资产 `{name}` 缺少有效 signed issued_at；请重新同步"
            )))?;
        expected.insert(*name, [issued, expires_raw.as_str()]);
    }
    // Transport hints can confirm signed times, never replace or extend them.
    let mut hints = headers.get_all("x-wpmmcc-registry-timing").iter();
    if let Some(hint) = hints.next() {
        let timing: BTreeMap<&str, [&str; 2]> = serde_json::from_slice(hint.as_bytes())
            .map_err(|_| RuntimeError::Manifest("官方 Registry 304：时间头无效".into()))?;
        if hints.next().is_some() || timing != expected {
            return Err(RuntimeError::Manifest(
                "官方 Registry 304：时间头与本地已验签信封不一致".into(),
            ));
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
    // REG-01: never write official sync into the custom/ namespace (fail-closed).
    assert_registry_dir_namespace(registry_dir, RegistryAssetNamespace::Official)?;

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

    // REG-03: force sync clears local official state first (library L3 reset; no new MCP tool).
    if force {
        reset_official_registry_state(registry_dir)?;
    }

    let mut state = read_registry_state(registry_dir)?;
    let all_cached = EXPECTED_BUNDLE_ASSETS
        .iter()
        .all(|name| registry_dir.join(name).is_file());

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(12))
        .no_proxy()
        .build()?;

    let mut req = client.get(&bundle_url);
    let cached_key_matches = fs::read_to_string(registry_dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME))
        .is_ok_and(|key| key.trim() == pub_clean);
    let conditional = !force
        && all_cached
        && state.api_base_url.as_deref() == Some(base)
        && cached_key_matches;
    let validator = state.bundle_etag.as_deref().map(str::trim)
        .filter(|s| conditional && !s.is_empty());
    if let Some(etag) = validator {
        req = req.header(IF_NONE_MATCH, etag);
    }

    let resp = req.send().await?;
    if resp.status() == reqwest::StatusCode::NOT_MODIFIED {
        // REG-02: 304 must not count as a successful refresh without validating
        // signed expiry retained from the last verified apply (fail-closed).
        let etag = validator
            .filter(|etag| resp.headers().get(ETAG).is_none_or(|v| v.as_bytes() == etag.as_bytes()))
            .ok_or_else(|| RuntimeError::Manifest("官方 Registry 304：未发送或不匹配的 ETag".into()))?
            .to_owned();
        validate_cached_registry_fresh_for_304(&state, resp.headers(), now_unix_secs())?;
        let now = current_unix_iso_like();
        state.api_base_url = Some(base.to_string());
        state.last_synced_at = Some(now.clone());
        write_registry_state_atomic(registry_dir, &state)?;
        return Ok(RegistryOfficialSyncReport {
            api_base_url: base.to_string(),
            bundle_etag: etag,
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

    if bundle.envelopes.len() != EXPECTED_BUNDLE_ASSETS.len()
        || !EXPECTED_BUNDLE_ASSETS.iter().all(|name| bundle.envelopes.contains_key(*name))
    {
        return Err(RuntimeError::Manifest(
            "官方 Registry Bundle 必须包含全部预期签名资产".to_string(),
        ));
    }

    // REG-02-BUNDLE: when the server sends a bundle signature, verify fail-closed.
    // Older servers that omit it remain dual-read compatible.
    let bundle_sig = bundle
        .bundle_signature_b64
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    if let Some(sig) = bundle_sig {
        let seq = bundle.bundle_sequence.unwrap_or(0);
        verify_registry_bundle_signature(pub_clean, seq, sig, &bundle.envelopes)?;
    }

    // Check-before-write (H06 REG-03): prepare every asset (sig/key_id/expiry/schema/anti-rollback)
    // before committing any write, so a later rejection cannot leave a partial bundle on disk.
    let mut prepared_writes = Vec::new();
    let mut skipped_assets = Vec::new();
    for (asset_name, env) in &bundle.envelopes {
        let prepared = prepare_registry_write(registry_dir, env, pub_clean, &state, true)?;
        let cached_sidecar = signed_envelope_sidecar_path(&registry_dir.join(asset_name));
        let exact_replay = fs::read(cached_sidecar).ok()
            .and_then(|bytes| serde_json::from_slice::<SignedRegistryEnvelope>(&bytes).ok())
            .is_some_and(|cached| cached == *env);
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
        // For equal sequences, prepare already established equality of the signed metadata.
        if !force && cached_key_matches && disk_matches && exact_replay
            && state.assets.get(asset_name).is_some_and(|m| m.sequence == Some(env.sequence))
        {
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
///
/// Low-level helper (no namespace assert). Prefer [`fetch_and_apply_custom_signed_registry`]
/// for `registry.refresh` so REG-01 custom/ stays isolated from official/.
pub async fn fetch_and_apply_signed_registry(
    registry_dir: &Path,
    url_or_path: &str,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    let envelope = fetch_signed_registry_envelope(url_or_path).await?;
    apply_signed_registry_envelope(registry_dir, &envelope, public_key_b64)
}

/// Custom-namespace fetch+apply (REG-01). Fail-closed if `registry_dir` is `…/official`.
pub async fn fetch_and_apply_custom_signed_registry(
    registry_dir: &Path,
    url_or_path: &str,
    public_key_b64: &str,
) -> Result<RegistryRefreshReport, RuntimeError> {
    let envelope = fetch_signed_registry_envelope(url_or_path).await?;
    apply_custom_signed_registry_envelope(registry_dir, &envelope, public_key_b64)
}

async fn fetch_signed_registry_envelope(
    url_or_path: &str,
) -> Result<SignedRegistryEnvelope, RuntimeError> {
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

    serde_json::from_str(&raw)
        .map_err(|e| RuntimeError::Manifest(format!("解析签名包 JSON 失败: {e}")))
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
    async fn reg_02_official_registry_bundle_sync_applies_and_honors_304_etag() {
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

        let response = std::sync::Arc::new(std::sync::Mutex::new((
            etag, bundle_body, None::<String>,
        )));
        let served = response.clone();
        let app = Router::new().route(
            "/v1/meta/registry/bundle",
            get(move |headers: HeaderMap| {
                let (etag, body, hint) = served.lock().unwrap().clone();
                async move {
                    use axum::response::IntoResponse;
                    if headers
                        .get(IF_NONE_MATCH)
                        .and_then(|v| v.to_str().ok())
                        == Some(etag)
                    {
                        let mut res = (StatusCode::NOT_MODIFIED, [(ETAG, etag)]).into_response();
                        if let Some(hint) = hint {
                            res.headers_mut().insert("x-wpmmcc-registry-timing", hint.parse().unwrap());
                        }
                        return res;
                    }
                    (StatusCode::OK, [(ETAG, etag)], axum::Json(body)).into_response()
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

        fs::remove_file(dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME)).unwrap();
        let repaired = sync_official_registry_bundle(&dir, &base, &pub_b64, false).await.unwrap();
        assert!(!repaired.not_modified);
        assert_eq!(fs::read_to_string(dir.join(REGISTRY_VERIFY_PUBKEY_FILENAME)).unwrap().trim(), pub_b64);

        // A 200 reissues just one asset over unchanged bytes; persist its signed times,
        // while allowing the other two *identical* envelopes to remain installed.
        let (renewed, _) = sign_registry_envelope_with_meta(
            pkcs8.as_ref(), &mirrors_env.version, &mirrors_env.asset_kind,
            &mirrors_env.payload_json, &mirrors_env.issued_at, mirrors_env.sequence + 1,
            &format_unix_expiry(now_unix_secs() + 120),
        ).unwrap();
        {
            let mut r = response.lock().unwrap();
            r.0 = "\"renewed\"";
            r.1["envelopes"]["mirrors.json"] = serde_json::json!(renewed);
            r.2 = Some(serde_json::json!({
                "mirrors.json": [renewed.issued_at, renewed.expires_at],
                "agent-adapters.json": [adapters_env.issued_at, adapters_env.expires_at],
                "capability-catalog.json": [caps_env.issued_at, caps_env.expires_at],
            }).to_string());
        }
        let renewal = sync_official_registry_bundle(&dir, &base, &pub_b64, false).await.unwrap();
        assert_eq!(renewal.updated_assets.len(), 1);
        assert_eq!(renewal.skipped_assets.len(), 2);
        let confirmed = sync_official_registry_bundle(&dir, &base, &pub_b64, false).await.unwrap();
        assert!(confirmed.not_modified);
        let baseline = fs::read(dir.join(REGISTRY_STATE_FILENAME)).unwrap();
        let mut wrong: serde_json::Value = serde_json::from_str(
            response.lock().unwrap().2.as_ref().unwrap(),
        ).unwrap();
        wrong["mirrors.json"][1] = serde_json::json!("unix:9999999999");
        for invalid in [wrong.to_string(), "{}".into(), "invalid".into()] {
            response.lock().unwrap().2 = Some(invalid);
            assert!(sync_official_registry_bundle(&dir, &base, &pub_b64, false).await.is_err());
            assert_eq!(fs::read(dir.join(REGISTRY_STATE_FILENAME)).unwrap(), baseline);
        }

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
    fn reg_02_304_expires_at_deadline_with_or_without_timing_header() {
        let mut state = RegistrySyncState::default();
        let mut timing = BTreeMap::new();
        for &name in EXPECTED_BUNDLE_ASSETS {
            let expiry = if name == "mirrors.json" { "unix:100" } else { "unix:200" };
            state.assets.insert(name.into(), RegistrySyncAssetMeta {
                issued_at: Some("unix:50".into()),
                expires_at: Some(expiry.into()),
                ..Default::default()
            });
            timing.insert(name, ["unix:50", expiry]);
        }
        let mut headers = reqwest::header::HeaderMap::new();
        for include_hint in [false, true] {
            if include_hint {
                headers.insert("x-wpmmcc-registry-timing", serde_json::to_string(&timing).unwrap().parse().unwrap());
            }
            validate_cached_registry_fresh_for_304(&state, &headers, 99).unwrap();
            for now in [100, 120, 300] {
                let err = validate_cached_registry_fresh_for_304(&state, &headers, now).unwrap_err();
                assert!(err.to_string().contains("注册表已过期"), "{err}");
            }
        }
    }

    #[test]
    fn reg_02_envelope_serde_default_dual_reads_old_envelopes_then_fail_closed() {
        // Old envelope JSON without key_id/expires_at/issued_at/sequence must deserialize
        // (compat) then fail closed at verify — not at serde parse.
        let raw = r#"{
            "version": "2026.01.01",
            "asset_kind": "mirrors.json",
            "payload_json": "{}",
            "signature_b64": "AAAA"
        }"#;
        let env: SignedRegistryEnvelope = serde_json::from_str(raw).expect("dual-read deserialize");
        assert!(env.key_id.is_empty());
        assert!(env.expires_at.is_empty());
        assert!(env.issued_at.is_empty());
        assert_eq!(env.sequence, 0);
        let pub_b64 = B64.encode([0u8; 32]);
        let err = verify_signed_envelope(&env, &pub_b64).unwrap_err();
        assert!(
            err.to_string().contains("key_id")
                || err.to_string().contains("expires_at")
                || err.to_string().contains("issued_at")
                || err.to_string().contains("sequence"),
            "unexpected: {err}"
        );
    }

    #[test]
    fn reg_02_issued_at_and_sequence_required_and_sequence_anti_rollback() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-reg02-seq-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();

        let (env1, pub_b64) = sign_registry_envelope_with_meta(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "mirrors.json",
            &payload,
            "unix:1700000000",
            10,
            &format_unix_expiry(now_unix_secs() + 3600),
        )
        .unwrap();
        assert_eq!(env1.sequence, 10);
        assert_eq!(env1.issued_at, "unix:1700000000");
        apply_signed_registry_envelope(&dir, &env1, &pub_b64).unwrap();
        let state = read_registry_state(&dir).unwrap();
        assert_eq!(state.assets["mirrors.json"].sequence, Some(10));

        // Same or lower sequence → fail-closed anti-rollback.
        let (env_rollback, _) = sign_registry_envelope_with_meta(
            pkcs8.as_ref(),
            "2026.12.09.2",
            "mirrors.json",
            &payload,
            "unix:1700000001",
            10,
            &format_unix_expiry(now_unix_secs() + 3600),
        )
        .unwrap();
        let err = apply_signed_registry_envelope(&dir, &env_rollback, &pub_b64).unwrap_err();
        assert!(
            err.to_string().contains("拒绝回滚") && err.to_string().contains("sequence"),
            "unexpected: {err}"
        );

        // Higher sequence succeeds.
        let (env2, _) = sign_registry_envelope_with_meta(
            pkcs8.as_ref(),
            "2026.12.09.3",
            "mirrors.json",
            &payload,
            "unix:1700000002",
            11,
            &format_unix_expiry(now_unix_secs() + 3600),
        )
        .unwrap();
        apply_signed_registry_envelope(&dir, &env2, &pub_b64).unwrap();
        let state2 = read_registry_state(&dir).unwrap();
        assert_eq!(state2.assets["mirrors.json"].sequence, Some(11));

        // Missing issued_at after dual-read → verify fail-closed.
        let mut missing_issued = env2.clone();
        missing_issued.issued_at.clear();
        let miss = verify_signed_envelope(&missing_issued, &pub_b64).unwrap_err();
        assert!(miss.to_string().contains("issued_at"), "unexpected: {miss}");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reg_01_custom_and_official_registry_state_dirs_are_isolated() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let registry_root = root.join("registry");
        ensure_registry_namespace_layout(&registry_root).unwrap();
        let official = official_registry_dir(&registry_root);
        let custom = custom_registry_dir(&registry_root);
        assert_eq!(official, registry_root.join("official"));
        assert_eq!(custom, registry_root.join("custom"));

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();

        let (custom_env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "9999.0.0", "mirrors.json", &payload).unwrap();
        apply_custom_signed_registry_envelope(&custom, &custom_env, &pub_b64).unwrap();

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
        // Custom payload must remain untouched after official write; state files stay separate.
        assert_eq!(
            fs::read_to_string(custom.join("mirrors.json")).unwrap(),
            payload
        );
        assert!(custom.join(REGISTRY_STATE_FILENAME).is_file());
        assert!(official.join(REGISTRY_STATE_FILENAME).is_file());
        assert_ne!(
            custom.join(REGISTRY_STATE_FILENAME),
            official.join(REGISTRY_STATE_FILENAME)
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reg_01_wrong_namespace_dir_fail_closed() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-ns-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let registry_root = root.join("registry");
        ensure_registry_namespace_layout(&registry_root).unwrap();
        let official = official_registry_dir(&registry_root);
        let custom = custom_registry_dir(&registry_root);

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();
        let (env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.09", "mirrors.json", &payload).unwrap();

        // Custom apply into official/ → fail-closed.
        let err = apply_custom_signed_registry_envelope(&official, &env, &pub_b64).unwrap_err();
        assert!(
            err.to_string().contains("REG-01") && err.to_string().contains("命名空间"),
            "unexpected: {err}"
        );
        assert!(!official.join("mirrors.json").is_file());

        // Official sync into custom/ → fail-closed (async assert path).
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let sync_err = rt.block_on(sync_official_registry_bundle(
            &custom,
            "http://127.0.0.1:9",
            &pub_b64,
            false,
        ))
        .unwrap_err();
        assert!(
            sync_err.to_string().contains("REG-01") && sync_err.to_string().contains("命名空间"),
            "unexpected: {sync_err}"
        );

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reg_01_migrate_flat_layout_into_official_without_touching_custom() {
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-mig-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let registry_root = root.join("registry");
        fs::create_dir_all(&registry_root).unwrap();
        // Legacy flat official assets.
        fs::write(registry_root.join("mirrors.json"), b"{\"flat\":true}\n").unwrap();
        fs::write(
            registry_root.join("registry-state.json"),
            b"{\"assets\":{}}\n",
        )
        .unwrap();
        // Pre-existing custom must survive.
        let custom = custom_registry_dir(&registry_root);
        fs::create_dir_all(&custom).unwrap();
        fs::write(custom.join("mirrors.json"), b"{\"custom\":true,\"v\":\"9999.0\"}\n").unwrap();

        let moved = migrate_legacy_flat_registry_into_official(&registry_root).unwrap();
        assert!(moved);
        let official = official_registry_dir(&registry_root);
        assert!(official.join("mirrors.json").is_file());
        assert!(official.join("registry-state.json").is_file());
        assert!(!registry_root.join("mirrors.json").is_file());
        assert_eq!(
            fs::read_to_string(custom.join("mirrors.json")).unwrap(),
            "{\"custom\":true,\"v\":\"9999.0\"}\n"
        );

        // Second pass is a no-op; existing official/ not clobbered by re-adding flat.
        fs::write(registry_root.join("mirrors.json"), b"{\"flat\":\"again\"}\n").unwrap();
        let moved2 = migrate_legacy_flat_registry_into_official(&registry_root).unwrap();
        assert!(!moved2);
        assert_eq!(
            fs::read_to_string(official.join("mirrors.json")).unwrap(),
            "{\"flat\":true}\n"
        );
        // Flat leftover remains (honesty: we do not delete when official/ already has the file).
        assert!(registry_root.join("mirrors.json").is_file());

        let _ = fs::remove_dir_all(root);
    }

    #[tokio::test]
    async fn reg_01_custom_high_version_does_not_block_or_clobber_official_sync() {
        use axum::{Router, http::HeaderMap, routing::get};
        use axum::http::StatusCode;

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-sync-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let registry_root = root.join("registry");
        ensure_registry_namespace_layout(&registry_root).unwrap();
        let official = official_registry_dir(&registry_root);
        let custom = custom_registry_dir(&registry_root);

        let custom_payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": [{
                "tool_id": "custom-only",
                "display_name": "Custom High",
                "version": "9999.0",
                "binary_name": "custom-only",
                "archive_format": "tar.gz",
                "install_strategy": "download_or_offline",
                "official": "https://example.com/custom.tar.gz",
                "cn_mirror": "https://mirror.example.com/custom.tar.gz"
            }]
        })
        .to_string();
        let (custom_env, custom_pub) = sign_registry_envelope(
            pkcs8.as_ref(),
            "9999.0.0",
            "mirrors.json",
            &custom_payload,
        )
        .unwrap();
        apply_custom_signed_registry_envelope(&custom, &custom_env, &custom_pub).unwrap();
        let custom_before = fs::read(custom.join("mirrors.json")).unwrap();

        let (mirrors_env, pub_b64) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.010000",
            "mirrors.json",
            crate::EMBEDDED_MIRRORS_JSON,
        )
        .unwrap();
        let (caps_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.010000",
            "capability-catalog.json",
            crate::EMBEDDED_CAPABILITY_CATALOG_JSON,
        )
        .unwrap();
        let adapters_json = include_str!("../../../registry/agent-adapters.json");
        let (adapters_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.010000",
            "agent-adapters.json",
            adapters_json,
        )
        .unwrap();

        let etag = "\"reg01-bundle\"";
        let bundle_body = serde_json::json!({
            "ok": true,
            "schema_version": "1.0",
            "etag": etag,
            "generated_at": "2026-12-09T01:00:00Z",
            "public_key_b64": pub_b64,
            "envelopes": {
                "mirrors.json": mirrors_env,
                "capability-catalog.json": caps_env,
                "agent-adapters.json": adapters_env,
            }
        });
        let app = Router::new().route(
            "/v1/meta/registry/bundle",
            get(move |_headers: HeaderMap| {
                let body = bundle_body.clone();
                async move {
                    use axum::response::IntoResponse;
                    (StatusCode::OK, [(ETAG, etag)], axum::Json(body)).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");

        // Official sync into official/ must succeed despite custom 9999.0 (separate state).
        let rep = sync_official_registry_bundle(&official, &base, &pub_b64, false)
            .await
            .unwrap();
        assert!(!rep.not_modified);
        assert_eq!(rep.updated_assets.len(), 3);
        assert!(official.join("mirrors.json").is_file());
        assert!(
            !fs::read_to_string(official.join("mirrors.json"))
                .unwrap()
                .contains("custom-only"),
            "official sync must not pull custom payload"
        );
        // Custom high-version asset untouched (no clobber).
        assert_eq!(fs::read(custom.join("mirrors.json")).unwrap(), custom_before);
        let custom_state = read_registry_state(&custom).unwrap();
        assert_eq!(custom_state.assets["mirrors.json"].version, "9999.0.0");

        server.abort();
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
                sequence: Some(1),
                issued_at: Some("unix:1".to_string()),
            },
        );
        write_registry_state_atomic(&dir, &state).unwrap();
        fs::write(dir.join("capability-catalog.json"), b"{\"schema_version\":\"1\",\"capabilities\":[]}\n").unwrap();

        let prepared_a = prepare_registry_write(&dir, &ok_adapters, &pub_b64, &state, false).unwrap();
        let prepared_b_err = prepare_registry_write(&dir, &ok_caps, &pub_b64, &state, false).unwrap_err();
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

    #[test]
    fn reg_01_custom_mirrors_reverify_uses_colocated_pubkey_file() {
        let rng = SystemRandom::new();
        let custom_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let other_pub = {
            let kp = Ed25519KeyPair::from_pkcs8(other_pkcs8.as_ref()).unwrap();
            B64.encode(kp.public_key().as_ref())
        };
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-reg01-colocated-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let custom = custom_registry_dir(&dir);
        fs::create_dir_all(&custom).unwrap();

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": {
                "binaries": {
                    "caddy": {
                        "official": "http://127.0.0.1:9/official/caddy",
                        "cn_mirror": "http://127.0.0.1:9/cn/caddy"
                    }
                },
                "package_managers": {}
            },
            "catalog": []
        })
        .to_string();
        let (env, pub_b64) = sign_registry_envelope(
            custom_pkcs8.as_ref(),
            "2026.12.09",
            "mirrors.json",
            &payload,
        )
        .unwrap();
        apply_custom_signed_registry_envelope(&custom, &env, &pub_b64).unwrap();

        let mirrors_path = custom.join("mirrors.json");
        let verified = load_verified_mirrors_override(&mirrors_path).unwrap();
        assert!(verified.contains("127.0.0.1:9/official/caddy"));

        // Wrong colocated pin must fail closed (file is authoritative for the namespace).
        fs::write(custom.join(REGISTRY_VERIFY_PUBKEY_FILENAME), format!("{other_pub}\n")).unwrap();
        let err = load_verified_mirrors_override(&mirrors_path).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("key_id") || msg.contains("钉扎公钥") || msg.contains("Ed25519"),
            "got {msg}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reg_02_bundle_signature_tamper_one_asset_fails_matching_ok() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (mirrors, pub_b64) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "mirrors.json",
            crate::EMBEDDED_MIRRORS_JSON,
        )
        .unwrap();
        let (caps, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "capability-catalog.json",
            crate::EMBEDDED_CAPABILITY_CATALOG_JSON,
        )
        .unwrap();
        let adapters_json = include_str!("../../../registry/agent-adapters.json");
        let (adapters, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "agent-adapters.json",
            adapters_json,
        )
        .unwrap();

        let mut envelopes = BTreeMap::new();
        envelopes.insert("mirrors.json".into(), mirrors.clone());
        envelopes.insert("capability-catalog.json".into(), caps);
        envelopes.insert("agent-adapters.json".into(), adapters);

        let bundle_sequence = envelopes.values().map(|e| e.sequence).max().unwrap().max(1);
        let bundle_sig =
            sign_registry_bundle_identity(pkcs8.as_ref(), bundle_sequence, &envelopes).unwrap();
        verify_registry_bundle_signature(&pub_b64, bundle_sequence, &bundle_sig, &envelopes)
            .expect("matching bundle must verify");

        let etag_ok = registry_bundle_identity_etag(envelopes.values());
        // Tamper one asset signature without updating bundle identity.
        envelopes.get_mut("mirrors.json").unwrap().signature_b64 = B64.encode([7u8; 64]);
        let err = verify_registry_bundle_signature(
            &pub_b64,
            bundle_sequence,
            &bundle_sig,
            &envelopes,
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("bundle") || err.to_string().contains("fail-closed"),
            "unexpected: {err}"
        );
        assert_ne!(
            registry_bundle_identity_etag(envelopes.values()),
            etag_ok,
            "ETag/identity must change when any envelope signature changes"
        );

        // Re-sign bundle over tampered envelopes → verifies again (identity moved).
        let resign =
            sign_registry_bundle_identity(pkcs8.as_ref(), bundle_sequence + 1, &envelopes).unwrap();
        verify_registry_bundle_signature(&pub_b64, bundle_sequence + 1, &resign, &envelopes)
            .unwrap();
    }

    #[tokio::test]
    async fn reg_02_bundle_sync_rejects_stale_bundle_signature_dual_reads_omit() {
        use axum::{
            Router,
            http::{HeaderMap, StatusCode},
            routing::get,
        };

        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let (mirrors_env, pub_b64) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.020000",
            "mirrors.json",
            crate::EMBEDDED_MIRRORS_JSON,
        )
        .unwrap();
        let (caps_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.020000",
            "capability-catalog.json",
            crate::EMBEDDED_CAPABILITY_CATALOG_JSON,
        )
        .unwrap();
        let adapters_json = include_str!("../../../registry/agent-adapters.json");
        let (adapters_env, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.020000",
            "agent-adapters.json",
            adapters_json,
        )
        .unwrap();

        let mut envelopes = BTreeMap::new();
        envelopes.insert("mirrors.json".into(), mirrors_env.clone());
        envelopes.insert("capability-catalog.json".into(), caps_env.clone());
        envelopes.insert("agent-adapters.json".into(), adapters_env.clone());
        let bundle_sequence = envelopes.values().map(|e| e.sequence).max().unwrap();
        let good_sig =
            sign_registry_bundle_identity(pkcs8.as_ref(), bundle_sequence, &envelopes).unwrap();

        let etag = "\"bundle-sig-v1\"";
        let good_body = serde_json::json!({
            "ok": true,
            "schema_version": "1.0",
            "etag": etag,
            "generated_at": "2026-12-09T02:00:00Z",
            "public_key_b64": pub_b64,
            "bundle_sequence": bundle_sequence,
            "bundle_signature_b64": good_sig,
            "envelopes": {
                "mirrors.json": mirrors_env,
                "capability-catalog.json": caps_env,
                "agent-adapters.json": adapters_env,
            }
        });

        let response = std::sync::Arc::new(std::sync::Mutex::new(good_body));
        let served = response.clone();
        let app = Router::new().route(
            "/v1/meta/registry/bundle",
            get(move |_headers: HeaderMap| {
                let body = served.lock().unwrap().clone();
                async move {
                    use axum::response::IntoResponse;
                    (StatusCode::OK, [(ETAG, etag)], axum::Json(body)).into_response()
                }
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let base = format!("http://{addr}");
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-bundle-sig-{}",
            uuid::Uuid::new_v4().simple()
        ));

        sync_official_registry_bundle(&dir, &base, &pub_b64, false)
            .await
            .expect("signed bundle must apply");

        // Tamper one envelope signature in the response while leaving bundle_signature stale.
        {
            let mut body = response.lock().unwrap();
            body["envelopes"]["mirrors.json"]["signature_b64"] =
                serde_json::json!(B64.encode([9u8; 64]));
        }
        let err = sync_official_registry_bundle(&dir, &base, &pub_b64, true)
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("bundle") || err.to_string().contains("签名"),
            "unexpected: {err}"
        );

        // Dual-read: omit bundle signature → still accepted (older servers).
        {
            let mut body = response.lock().unwrap();
            // Restore a valid mirrors envelope by re-fetching from first good apply path:
            // rebuild envelopes without bundle fields.
            let (m2, _) = sign_registry_envelope(
                pkcs8.as_ref(),
                "2026.12.09.030000",
                "mirrors.json",
                crate::EMBEDDED_MIRRORS_JSON,
            )
            .unwrap();
            let (c2, _) = sign_registry_envelope(
                pkcs8.as_ref(),
                "2026.12.09.030000",
                "capability-catalog.json",
                crate::EMBEDDED_CAPABILITY_CATALOG_JSON,
            )
            .unwrap();
            let (a2, _) = sign_registry_envelope(
                pkcs8.as_ref(),
                "2026.12.09.030000",
                "agent-adapters.json",
                adapters_json,
            )
            .unwrap();
            *body = serde_json::json!({
                "ok": true,
                "schema_version": "1.0",
                "etag": "\"omit-bundle-sig\"",
                "generated_at": "2026-12-09T03:00:00Z",
                "public_key_b64": pub_b64,
                "envelopes": {
                    "mirrors.json": m2,
                    "capability-catalog.json": c2,
                    "agent-adapters.json": a2,
                }
            });
        }
        sync_official_registry_bundle(&dir, &base, &pub_b64, true)
            .await
            .expect("omitted bundle signature must dual-read");

        server.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reg_03_mid_promote_failure_rolls_back_first_asset() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-reg03-rollback-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();

        let original = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();
        let (seed, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.01", "mirrors.json", &original)
                .unwrap();
        apply_signed_registry_envelope(&dir, &seed, &pub_b64).unwrap();
        let original_bytes = fs::read(dir.join("mirrors.json")).unwrap();

        let new_mirrors = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": [{
                "tool_id": "uv",
                "display_name": "uv",
                "version": "1.2.3",
                "binary_name": "uv",
                "archive_format": "tar.gz",
                "install_strategy": "download_or_offline",
                "official": "https://example.com/uv.tar.gz",
                "cn_mirror": "https://mirror.example.com/uv.tar.gz"
            }]
        })
        .to_string();
        let (env_mirrors, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "mirrors.json",
            &new_mirrors,
        )
        .unwrap();
        let adapters = include_str!("../../../registry/agent-adapters.json");
        let (env_adapters, _) = sign_registry_envelope(
            pkcs8.as_ref(),
            "2026.12.09.1",
            "agent-adapters.json",
            adapters,
        )
        .unwrap();

        let mut state = read_registry_state(&dir).unwrap();
        let prepared_mirrors =
            prepare_registry_write(&dir, &env_mirrors, &pub_b64, &state, false).unwrap();
        let prepared_adapters =
            prepare_registry_write(&dir, &env_adapters, &pub_b64, &state, false).unwrap();

        // After mirrors payload + sidecar promote (2 files), inject failure before adapters.
        TEST_FAIL_PROMOTE_AFTER.with(|c| c.set(2));
        let err = commit_prepared_registry_writes(
            &dir,
            &[prepared_mirrors, prepared_adapters],
            &mut state,
        );
        TEST_FAIL_PROMOTE_AFTER.with(|c| c.set(usize::MAX));
        let err = err.unwrap_err();
        assert!(
            err.to_string().contains("REG-03") || err.to_string().contains("mid-promote"),
            "unexpected: {err}"
        );
        // First asset must be restored — no half-applied tree.
        assert_eq!(fs::read(dir.join("mirrors.json")).unwrap(), original_bytes);
        assert_eq!(
            read_registry_state(&dir).unwrap().assets["mirrors.json"].version,
            "2026.12.01"
        );
        // In-memory state must not have been partially advanced either.
        assert_eq!(state.assets["mirrors.json"].version, "2026.12.01");
        assert!(!state.assets.contains_key("agent-adapters.json"));
        // Stage/rollback dirs must not linger (RAII Drop on error path).
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .filter(|e| {
                e.file_name()
                    .to_str()
                    .is_some_and(|s| {
                        s.starts_with(".wpmmcc-reg-stage-") || s.starts_with(".wpmmcc-reg-rollback-")
                    })
            })
            .collect();
        assert!(leftovers.is_empty(), "leftover temps: {leftovers:?}");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn reg_03_reset_official_registry_state_clears_assets_fail_closed_on_custom() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let root = std::env::temp_dir().join(format!(
            "wpmmcc-reg03-reset-{}",
            uuid::Uuid::new_v4().simple()
        ));
        let registry_root = root.join("registry");
        ensure_registry_namespace_layout(&registry_root).unwrap();
        let official = official_registry_dir(&registry_root);
        let custom = custom_registry_dir(&registry_root);

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();
        let (env, pub_b64) =
            sign_registry_envelope(pkcs8.as_ref(), "2026.12.09", "mirrors.json", &payload)
                .unwrap();
        apply_signed_registry_envelope(&official, &env, &pub_b64).unwrap();
        apply_custom_signed_registry_envelope(&custom, &env, &pub_b64).unwrap();

        reset_official_registry_state(&official).unwrap();
        assert!(!official.join("mirrors.json").is_file());
        assert!(!official.join(REGISTRY_STATE_FILENAME).is_file());
        assert!(!official.join(REGISTRY_VERIFY_PUBKEY_FILENAME).is_file());
        // Custom untouched.
        assert!(custom.join("mirrors.json").is_file());

        let err = reset_official_registry_state(&custom).unwrap_err();
        assert!(
            err.to_string().contains("REG-01") || err.to_string().contains("命名空间"),
            "unexpected: {err}"
        );
        assert!(custom.join("mirrors.json").is_file());

        let _ = fs::remove_dir_all(root);
    }

    #[test]
    fn reg_02_envelope_schema_version_dual_read_default_rejects_unknown() {
        let raw = r#"{
            "version": "2026.01.01",
            "asset_kind": "mirrors.json",
            "payload_json": "{}",
            "signature_b64": "AAAA",
            "key_id": "abcd",
            "expires_at": "unix:9999999999",
            "issued_at": "unix:1",
            "sequence": 1
        }"#;
        let env: SignedRegistryEnvelope = serde_json::from_str(raw).unwrap();
        assert_eq!(env.schema_version, 1);

        let mut unknown = env.clone();
        unknown.schema_version = 99;
        let pub_b64 = B64.encode([0u8; 32]);
        let err = verify_signed_envelope(&unknown, &pub_b64).unwrap_err();
        assert!(
            err.to_string().contains("schema_version"),
            "unexpected: {err}"
        );
    }

    /// REG-02 remain: schema_version ≥2 is in Ed25519 canonical; unsigned bump fails.
    /// Legacy v1 fixtures (no schema in signed bytes) still verify; new signs emit v2.
    #[test]
    fn reg_02_schema_v2_in_canonical_rejects_unsigned_bump() {
        let rng = SystemRandom::new();
        let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).unwrap();
        let pub_b64 = B64.encode(kp.public_key().as_ref());
        let key_id = registry_key_id_from_public_key(kp.public_key().as_ref());

        let payload = serde_json::json!({
            "schema_version": "2.0",
            "layers": { "binaries": {}, "package_managers": {} },
            "catalog": []
        })
        .to_string();
        let expires_at = format_unix_expiry(now_unix_secs() + 3600);
        let issued_at = "unix:1700000000";
        let version = "2026.12.09";
        let asset_kind = "mirrors.json";
        let sequence = 7u64;

        // New sign defaults to schema_version=2 with v2 canonical.
        let (env_v2, _) = sign_registry_envelope_with_meta(
            pkcs8.as_ref(),
            version,
            asset_kind,
            &payload,
            issued_at,
            sequence,
            &expires_at,
        )
        .unwrap();
        assert_eq!(env_v2.schema_version, CURRENT_ENVELOPE_SCHEMA_VERSION);
        assert_eq!(env_v2.schema_version, 2);
        verify_signed_envelope(&env_v2, &pub_b64).unwrap();

        // Demote schema_version without resign → v1 path, signature mismatch.
        let mut demoted = env_v2.clone();
        demoted.schema_version = 1;
        let demote_err = verify_signed_envelope(&demoted, &pub_b64).unwrap_err();
        assert!(
            demote_err.to_string().contains("签名校验失败"),
            "unsigned demote must fail verify: {demote_err}"
        );

        // Hand-built legacy v1 envelope (schema not in canonical) still verifies.
        let msg_v1 = canonical_signing_bytes_v1(
            version,
            asset_kind,
            &key_id,
            &expires_at,
            issued_at,
            sequence,
            &payload,
        );
        let sig_v1 = kp.sign(&msg_v1);
        let env_v1 = SignedRegistryEnvelope {
            version: version.to_string(),
            asset_kind: asset_kind.to_string(),
            payload_json: payload.clone(),
            signature_b64: B64.encode(sig_v1.as_ref()),
            key_id: key_id.clone(),
            expires_at: expires_at.clone(),
            issued_at: issued_at.to_string(),
            sequence,
            schema_version: 1,
        };
        verify_signed_envelope(&env_v1, &pub_b64).unwrap();

        // Missing schema_version on wire → dual-read 1 → same v1 path still ok.
        let raw_v1 = serde_json::json!({
            "version": version,
            "asset_kind": asset_kind,
            "payload_json": payload,
            "signature_b64": env_v1.signature_b64,
            "key_id": key_id,
            "expires_at": expires_at,
            "issued_at": issued_at,
            "sequence": sequence
        });
        let env_missing: SignedRegistryEnvelope =
            serde_json::from_value(raw_v1).expect("dual-read omit schema_version");
        assert_eq!(env_missing.schema_version, 1);
        verify_signed_envelope(&env_missing, &pub_b64).unwrap();

        // Unsigned bump v1 → 2 must fail (v2 canonical differs).
        let mut bumped = env_v1.clone();
        bumped.schema_version = 2;
        let bump_err = verify_signed_envelope(&bumped, &pub_b64).unwrap_err();
        assert!(
            bump_err.to_string().contains("签名校验失败"),
            "unsigned schema bump must fail: {bump_err}"
        );

        // schema_version > known max fail-closed before signature.
        let mut too_new = env_v2.clone();
        too_new.schema_version = MAX_ENVELOPE_SCHEMA_VERSION + 1;
        let max_err = verify_signed_envelope(&too_new, &pub_b64).unwrap_err();
        assert!(
            max_err.to_string().contains("schema_version"),
            "unexpected: {max_err}"
        );
    }
}
