//! Private runtime binary manager, 2-second concurrent mirror race, Range resumable
//! downloads with SHA256 verification, Zip-Slip-safe offline `.tar.gz` imports, and scoped env.

pub mod signed_registry;
pub mod smart_resolver;

pub use smart_resolver::{
    CompatCheckInput, MirrorProviderSpec, SmartResolveRequest, analyze_mirror_compatibility,
    choose_recommended_cuda_tag, smart_resolve_mirror_resource, smart_resolve_ollama_cn_pull_model,
    summarize_providers, version_matches_constraint,
};

use std::collections::{BTreeMap, HashMap};
use std::ffi::OsStr;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::{Arc, Mutex as StdMutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use flate2::read::{DeflateDecoder, GzDecoder};
use fs2::FileExt;
use futures::StreamExt;
use reqwest::header::{RANGE, HeaderValue};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tar::{Archive, Header};
use thiserror::Error;
use tokio::task::JoinSet;
use wpmmcc_protocol::{
    CapabilityAtom, MirrorEndpointHealthDto, MirrorProbe, MirrorRaceResult,
    MirrorRouteStatusReport, RuntimeCatalogItem, RuntimeInstallReport,
};

const EMBEDDED_MIRRORS_JSON: &str = include_str!("../../../registry/mirrors.json");
const EMBEDDED_CAPABILITY_CATALOG_JSON: &str =
    include_str!("../../../registry/capability-catalog.json");

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CapabilityCatalogManifest {
    pub schema_version: String,
    pub updated_at: String,
    #[serde(default)]
    pub capabilities: Vec<CapabilityAtom>,
}

/// Parse and enforce strict invariants on `registry/capability-catalog.json`:
/// - Non-empty unique `capability_id`
/// - Pinned immutable/explicit image tag (strictly forbids `:latest` or bare untagged names)
/// - Positive `default_resources.mem_limit_mb` & non-empty `cpus`
pub fn parse_and_validate_capability_catalog(
    raw: &str,
) -> Result<CapabilityCatalogManifest, RuntimeError> {
    let manifest: CapabilityCatalogManifest = serde_json::from_str(raw)
        .map_err(|e| RuntimeError::Manifest(format!("capability-catalog.json 解析失败: {e}")))?;
    let mut seen = std::collections::BTreeSet::new();
    for atom in &manifest.capabilities {
        let id = atom.capability_id.trim();
        if id.is_empty() {
            return Err(RuntimeError::Manifest(
                "capability-catalog.json 存在空的 capability_id".to_string(),
            ));
        }
        if !seen.insert(id.to_string()) {
            return Err(RuntimeError::Manifest(format!(
                "capability-catalog.json 存在重复能力 ID `{id}`"
            )));
        }
        let img = atom.image.trim();
        if img.is_empty() || img.ends_with(":latest") {
            return Err(RuntimeError::Manifest(format!(
                "能力 `{id}` 镜像 `{img}` 禁止使用空镜像名或 :latest 浮动 tag"
            )));
        }
        let last_seg = img.rsplit('/').next().unwrap_or(img);
        if !last_seg.contains(':') {
            return Err(RuntimeError::Manifest(format!(
                "能力 `{id}` 镜像 `{img}` 必须显式锁定版本 tag"
            )));
        }
        if atom.default_resources.mem_limit_mb == 0 || atom.default_resources.cpus.trim().is_empty() {
            return Err(RuntimeError::Manifest(format!(
                "能力 `{id}` 缺少正数 mem_limit_mb 或 cpus 默认预算"
            )));
        }
        if let Some(ref digest) = atom.verified_digest {
            let clean = digest.trim();
            if !clean.is_empty() {
                let hex_part = clean.strip_prefix("sha256:").ok_or_else(|| {
                    RuntimeError::Manifest(format!(
                        "能力 `{id}` verified_digest `{clean}` 必须以 `sha256:` 开头"
                    ))
                })?;
                if !is_valid_sha256_hex(hex_part) {
                    return Err(RuntimeError::Manifest(format!(
                        "能力 `{id}` verified_digest `{clean}` 缺少合法 64 位 SHA256 digest"
                    )));
                }
            }
        }
    }
    Ok(manifest)
}

/// Load `registry/capability-catalog.json` from optional override path, falling back to embedded defaults.
pub fn load_capability_catalog(
    override_path: Option<&Path>,
) -> Result<CapabilityCatalogManifest, RuntimeError> {
    let raw = match override_path {
        Some(p) if p.is_file() => fs::read_to_string(p)?,
        _ => EMBEDDED_CAPABILITY_CATALOG_JSON.to_string(),
    };
    parse_and_validate_capability_catalog(&raw)
}

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Invalid mirror manifest: {0}")]
    Manifest(String),
    #[error("Invalid parameter: {0}")]
    InvalidParam(String),
    #[error("SHA256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("Offline archive safety violation: {0}")]
    UnsafeArchiveEntry(String),
    #[error("Download failed with HTTP status {0}")]
    BadStatus(u16),
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RegionMirrorProfile {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub probe_anchors: Vec<String>,
    #[serde(default)]
    pub apt_mirrors: Vec<String>,
    #[serde(default)]
    pub ubuntu_mirrors: Vec<String>,
    #[serde(default)]
    pub ubuntu_ports_mirrors: Vec<String>,
    #[serde(default)]
    pub alpine_mirrors: Vec<String>,
    #[serde(default)]
    pub container_registries: Vec<String>,
    #[serde(default)]
    pub github_release_proxies: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MirrorsManifest {
    pub schema_version: String,
    #[serde(default)]
    pub updated_at: Option<String>,
    #[serde(default)]
    pub providers: BTreeMap<String, MirrorProviderSpec>,
    #[serde(default)]
    pub presets: BTreeMap<String, serde_json::Value>,
    pub layers: MirrorLayers,
    #[serde(default)]
    pub catalog: Vec<CatalogRuntimeEntry>,
    #[serde(default)]
    pub regions: BTreeMap<String, RegionMirrorProfile>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformAssetSpec {
    pub url: String,
    #[serde(default)]
    pub cn_mirror: Option<String>,
    #[serde(default)]
    pub cn_mirrors: Vec<String>,
    pub archive_format: String,
    pub sha256: String,
    #[serde(default)]
    pub executable: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogRuntimeEntry {
    pub tool_id: String,
    pub display_name: String,
    pub version: String,
    pub binary_name: String,
    pub archive_format: String,
    pub install_strategy: String,
    #[serde(default)]
    pub install_kind: Option<String>,
    pub official: String,
    pub cn_mirror: String,
    #[serde(default)]
    pub cn_mirrors: Vec<String>,
    #[serde(default)]
    pub platforms: BTreeMap<String, PlatformAssetSpec>,
}

fn collect_unique_cn_urls(
    extra: &[String],
    primary: Option<&str>,
    official: &str,
) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let official_trimmed = official.trim();
    for raw in extra.iter().map(String::as_str).chain(primary) {
        let s = raw.trim();
        if !s.is_empty() && s != official_trimmed && !out.iter().any(|existing| existing == s) {
            out.push(s.to_string());
        }
    }
    out
}

impl PlatformAssetSpec {
    /// Ordered, deduplicated CN acceleration mirror URLs (multi-candidate `cn_mirrors` + legacy `cn_mirror`).
    pub fn effective_cn_urls(&self) -> Vec<String> {
        collect_unique_cn_urls(&self.cn_mirrors, self.cn_mirror.as_deref(), self.url.trim())
    }
}

impl CatalogRuntimeEntry {
    pub fn effective_install_kind(&self) -> &str {
        self.install_kind
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(self.install_strategy.as_str())
    }

    pub fn current_platform_asset(&self) -> Option<&PlatformAssetSpec> {
        self.platforms.get(&current_platform_key())
    }

    /// Ordered, deduplicated CN template mirror URLs (`cn_mirrors` + legacy `cn_mirror`).
    pub fn effective_cn_url_templates(&self) -> Vec<String> {
        collect_unique_cn_urls(&self.cn_mirrors, Some(self.cn_mirror.as_str()), self.official.trim())
    }
}

/// Enriched catalog item returned by `list_runtime_catalog` including current-platform
/// SHA256 verification metadata and platform availability.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCatalogEntry {
    pub tool_id: String,
    pub display_name: String,
    pub version: String,
    pub installed: bool,
    pub managed_path: Option<String>,
    pub system_path: Option<String>,
    pub archive_format: String,
    pub download_url_official: String,
    pub download_url_cn: String,
    pub install_strategy: String,
    pub expected_sha256: Option<String>,
    pub platform_supported: bool,
}

impl From<RuntimeCatalogEntry> for RuntimeCatalogItem {
    fn from(entry: RuntimeCatalogEntry) -> Self {
        Self {
            tool_id: entry.tool_id,
            display_name: entry.display_name,
            version: entry.version,
            installed: entry.installed,
            managed_path: entry.managed_path,
            system_path: entry.system_path,
            archive_format: entry.archive_format,
            download_url_official: entry.download_url_official,
            download_url_cn: entry.download_url_cn,
            install_strategy: entry.install_strategy,
        }
    }
}

/// Return canonical platform key (`macos-aarch64`, `macos-x86_64`, `linux-x86_64`,
/// `linux-aarch64`, `windows-x86_64`, `windows-aarch64`).
pub fn current_platform_key() -> String {
    platform_key_for(std::env::consts::OS, std::env::consts::ARCH)
}

/// Normalize OS/arch pair into canonical platform key used by `registry/mirrors.json`.
pub fn platform_key_for(os: &str, arch: &str) -> String {
    let os_norm = match os {
        "macos" | "darwin" => "macos",
        "windows" => "windows",
        other => other,
    };
    let arch_norm = match arch {
        "aarch64" | "arm64" => "aarch64",
        "x86_64" | "amd64" | "x64" => "x86_64",
        other => other,
    };
    format!("{os_norm}-{arch_norm}")
}

/// Validate that a checksum string is a canonical 64-character hexadecimal SHA256 digest.
pub fn is_valid_sha256_hex(s: &str) -> bool {
    let trimmed = s.trim();
    trimmed.len() == 64 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Normalize a digest string to `sha256:<64hex>` (accepts bare hex or `sha256:` prefix).
pub fn normalize_oci_digest(raw: &str) -> Result<String, RuntimeError> {
    let trimmed = raw.trim();
    let hex = trimmed
        .strip_prefix("sha256:")
        .unwrap_or(trimmed)
        .trim();
    if !is_valid_sha256_hex(hex) {
        return Err(RuntimeError::InvalidParam(format!(
            "无效的 OCI digest（需要 sha256: + 64 位十六进制）: {raw}"
        )));
    }
    Ok(format!("sha256:{}", hex.to_ascii_lowercase()))
}

/// Pin an OCI image reference to a trusted digest (`name@sha256:…`).
///
/// - Strips any existing tag after the last `:` that is not part of a digest ref
/// - If the image already contains `@sha256:`, it must match `digest` or fail closed
pub fn pin_oci_image_digest(image: &str, digest: &str) -> Result<String, RuntimeError> {
    let image = image.trim();
    if image.is_empty() {
        return Err(RuntimeError::InvalidParam("镜像引用不能为空".into()));
    }
    let want = normalize_oci_digest(digest)?;
    if let Some((name, existing)) = image.split_once('@') {
        let have = normalize_oci_digest(existing)?;
        if have != want {
            return Err(RuntimeError::InvalidParam(format!(
                "镜像 `{image}` 已钉扎 digest 与可信摘要不一致（have={have}, want={want}）"
            )));
        }
        return Ok(format!("{name}@{want}"));
    }
    // Drop tag if present: `repo:tag` → `repo`, but keep registry ports like `localhost:5000/foo`.
    let name = strip_oci_image_tag(image);
    Ok(format!("{name}@{want}"))
}

fn strip_oci_image_tag(image: &str) -> &str {
    // Digest refs (`name@sha256:…`): never treat the digest colon as a tag separator.
    if let Some(at) = image.find('@') {
        return &image[..at];
    }
    // If there is a `/` after the last `:`, the colon is a registry port, not a tag.
    match image.rfind(':') {
        Some(idx) => {
            let after = &image[idx + 1..];
            if after.contains('/') {
                image
            } else {
                &image[..idx]
            }
        }
        None => image,
    }
}

/// H06 / T03: how strictly image refs must resolve to `@sha256:…`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum DigestPinPolicy {
    /// Pin known images; unknown refs pass through (historical T03 soft gate).
    #[default]
    Soft,
    /// Every image must already be digest-pinned or match a trusted digest entry.
    DenyUnpinned,
}

impl DigestPinPolicy {
    /// Parse lock-file `policy` strings (`deny_unpinned` / `require_digest`).
    pub fn parse_lock_value(raw: Option<&str>) -> Self {
        match raw.map(str::trim).unwrap_or("").to_ascii_lowercase().as_str() {
            "deny_unpinned" | "require_digest" | "require_pinned" => Self::DenyUnpinned,
            _ => Self::Soft,
        }
    }
}

/// True when `image` already carries a `@sha256:<64hex>` suffix.
pub fn image_ref_has_digest(image: &str) -> bool {
    let Some((_, digest)) = image.trim().rsplit_once('@') else {
        return false;
    };
    normalize_oci_digest(digest).is_ok()
}

fn lookup_trusted_digest<'a>(
    key: &str,
    digests_by_image: &'a BTreeMap<String, String>,
) -> Option<&'a String> {
    // MIR-01: match the full image ref (including tag). Never reuse a digest keyed for
    // `nginx:1.27` when pinning `nginx:latest` / another tag.
    digests_by_image.get(key)
}

/// Apply trusted digests to declared image refs. Unknown images pass through unchanged
/// unless [`DigestPinPolicy::DenyUnpinned`] is selected.
pub fn apply_trusted_image_digests(
    images: &[String],
    digests_by_image: &BTreeMap<String, String>,
) -> Result<Vec<String>, RuntimeError> {
    apply_trusted_image_digests_with_policy(images, digests_by_image, DigestPinPolicy::Soft)
}

/// H06 first slice: same as [`apply_trusted_image_digests`] with an explicit pin policy.
pub fn apply_trusted_image_digests_with_policy(
    images: &[String],
    digests_by_image: &BTreeMap<String, String>,
    policy: DigestPinPolicy,
) -> Result<Vec<String>, RuntimeError> {
    if digests_by_image.is_empty() && policy == DigestPinPolicy::Soft {
        return Ok(images.to_vec());
    }
    let mut out = Vec::with_capacity(images.len());
    for img in images {
        let key = img.trim();
        if key.is_empty() {
            return Err(RuntimeError::InvalidParam("镜像引用不能为空".into()));
        }
        if let Some(d) = lookup_trusted_digest(key, digests_by_image) {
            out.push(pin_oci_image_digest(key, d)?);
            continue;
        }
        if image_ref_has_digest(key) {
            // Already pinned; keep normalized form.
            let (name, digest) = key.split_once('@').expect("checked has digest");
            let want = normalize_oci_digest(digest)?;
            out.push(format!("{name}@{want}"));
            continue;
        }
        match policy {
            DigestPinPolicy::Soft => out.push(key.to_string()),
            DigestPinPolicy::DenyUnpinned => {
                return Err(RuntimeError::InvalidParam(format!(
                    "镜像供应链策略拒绝未钉扎引用 `{key}`（需要 image@sha256:… 或可信摘要表条目）"
                )));
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ContainerRegistryMirrors {
    #[serde(default)]
    pub registries_cn: Vec<String>,
    #[serde(default)]
    pub registries_official: Vec<String>,
    #[serde(default)]
    pub prefix_mirrors_cn: BTreeMap<String, String>,
    #[serde(default)]
    pub apt_mirror_cn: Option<String>,
    #[serde(default)]
    pub alpine_mirror_cn: Option<String>,
    #[serde(default)]
    pub prefix_mirror_candidates_cn: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub apt_mirrors_cn: Vec<String>,
    #[serde(default)]
    pub ubuntu_mirrors_cn: Vec<String>,
    #[serde(default)]
    pub ubuntu_ports_mirrors_cn: Vec<String>,
    #[serde(default)]
    pub alpine_mirrors_cn: Vec<String>,
    #[serde(default)]
    pub rocky_mirrors_cn: Vec<String>,
    #[serde(default)]
    pub fedora_mirrors_cn: Vec<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MirrorLayers {
    pub binaries: BTreeMap<String, BinaryMirrorSet>,
    #[serde(default)]
    pub containers: ContainerRegistryMirrors,
    pub package_managers: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub package_manager_candidates: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub pytorch_wheels: BTreeMap<String, BTreeMap<String, Vec<String>>>,
    #[serde(default)]
    pub models: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    pub ollama_cn_aliases: BTreeMap<String, String>,
}

/// Alias matching runtime tool specification terminology.
pub type RuntimeToolSpec = CatalogRuntimeEntry;

#[derive(Debug, Clone, Deserialize)]
pub struct BinaryMirrorSet {
    pub official: String,
    pub cn_mirror: String,
    #[serde(default)]
    pub cn_mirrors: Vec<String>,
}

/// Process-local escape for integration harnesses that plant unsigned `mirrors.json`
/// (e.g. env-providers unit tests). Production code must not call this.
static ALLOW_UNSIGNED_MIRRORS_FOR_TESTS: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

/// Enable unsigned mirrors overrides for the current process (test harnesses only).
pub fn allow_unsigned_mirrors_override_for_tests() {
    ALLOW_UNSIGNED_MIRRORS_FOR_TESTS.store(true, std::sync::atomic::Ordering::Relaxed);
}

/// Whether unsigned / unverified `mirrors.json` overrides may be loaded (MIR-05 escape hatch).
///
/// Production default is fail-closed. Set `WPMMCC_ALLOW_UNSIGNED_MIRRORS_OVERRIDE=1` for
/// lab fixtures. Within this crate's own unit tests, unsigned overrides are permitted so
/// existing mirror harnesses keep working. Downstream crates should call
/// [`allow_unsigned_mirrors_override_for_tests`] instead of mutating process env.
fn unsigned_mirrors_override_permitted() -> bool {
    if cfg!(test)
        || ALLOW_UNSIGNED_MIRRORS_FOR_TESTS.load(std::sync::atomic::Ordering::Relaxed)
    {
        return true;
    }
    matches!(
        std::env::var("WPMMCC_ALLOW_UNSIGNED_MIRRORS_OVERRIDE").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes") | Ok("YES")
    )
}

/// Load `registry/mirrors.json` from an optional override path, falling back to embedded defaults.
///
/// MIR-05: when an override file exists it must re-verify against its `.signed.json` sidecar
/// (or be explicitly allowed via `WPMMCC_ALLOW_UNSIGNED_MIRRORS_OVERRIDE`). Tampered/unsigned
/// overrides are refused and the embedded catalog is used instead (fail-closed).
pub fn load_mirrors_manifest(override_path: Option<&Path>) -> Result<MirrorsManifest, RuntimeError> {
    let raw = match override_path {
        Some(p) if p.is_file() => match signed_registry::load_verified_mirrors_override(p) {
            Ok(verified) => verified,
            Err(_verify_err) if unsigned_mirrors_override_permitted() => fs::read_to_string(p)?,
            Err(_verify_err) => {
                // Refuse unsigned/tampered override; fall back to embedded (fail-closed).
                EMBEDDED_MIRRORS_JSON.to_string()
            }
        },
        _ => EMBEDDED_MIRRORS_JSON.to_string(),
    };
    serde_json::from_str(&raw).map_err(|e| RuntimeError::Manifest(e.to_string()))
}

/// Test/helper: load mirrors with an explicit unsigned-override policy (does not consult env).
pub fn load_mirrors_manifest_with_unsigned_policy(
    override_path: Option<&Path>,
    allow_unsigned: bool,
) -> Result<MirrorsManifest, RuntimeError> {
    let raw = match override_path {
        Some(p) if p.is_file() => match signed_registry::load_verified_mirrors_override(p) {
            Ok(verified) => verified,
            Err(_) if allow_unsigned => fs::read_to_string(p)?,
            Err(_) => EMBEDDED_MIRRORS_JSON.to_string(),
        },
        _ => EMBEDDED_MIRRORS_JSON.to_string(),
    };
    serde_json::from_str(&raw).map_err(|e| RuntimeError::Manifest(e.to_string()))
}

pub const CANONICAL_MIRROR_REGIONS: &[&str] =
    &["china_mainland", "ap_east", "eu_west", "na_global"];
pub const MIRROR_CIRCUIT_TRIP_THRESHOLD: u32 = 2;
const MIRROR_COOLDOWN_BASE_SECS: u64 = 60;
const MIRROR_COOLDOWN_MAX_SECS: u64 = 480;
const AUTO_REGION_TTL_SECS: u64 = 900;

static MIRROR_HEALTH_IO_LOCK: OnceLock<StdMutex<()>> = OnceLock::new();

fn mirror_health_lock() -> &'static StdMutex<()> {
    MIRROR_HEALTH_IO_LOCK.get_or_init(|| StdMutex::new(()))
}

/// Persistent EWMA latency and circuit-breaker telemetry for an individual mirror URL/host.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorEndpointHealth {
    #[serde(default)]
    pub layer: String,
    #[serde(default)]
    pub region: String,
    #[serde(default)]
    pub ewma_latency_ms: Option<u32>,
    #[serde(default)]
    pub consecutive_failures: u32,
    #[serde(default)]
    pub cooldown_until_unix: Option<u64>,
    #[serde(default)]
    pub last_error: Option<String>,
    #[serde(default)]
    pub updated_at_unix: u64,
}

/// Persisted regional detection and per-endpoint health state (`mirror-health.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorHealthState {
    #[serde(default)]
    pub schema_version: String,
    #[serde(default)]
    pub auto_detected_region: Option<String>,
    #[serde(default)]
    pub auto_detected_at_unix: Option<u64>,
    #[serde(default)]
    pub region_scores_ms: BTreeMap<String, u32>,
    #[serde(default)]
    pub endpoints: BTreeMap<String, MirrorEndpointHealth>,
}

fn current_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Resolve `<data_dir>/registry/mirror-health.json` adjacent to a `mirrors.json` override path.
pub fn mirror_health_path_from_override(override_path: Option<&Path>) -> Option<PathBuf> {
    override_path.and_then(|p| p.parent().map(|dir| dir.join("mirror-health.json")))
}

/// Strip wrapper prefixes (`sparse+`, `,direct`, trailing `/v2/`, trailing `/`) and canonicalize scheme/host
/// so HTTP probes, env selectors, and container pull failover share the exact same circuit-breaker key.
pub fn canonical_mirror_health_key(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("sparse+") {
        s = rest.trim();
    }
    if let Some((head, _)) = s.split_once(",direct") {
        s = head.trim();
    }
    s = s.trim_end_matches('/');
    for probe_suffix in [
        "/org/apache/maven/maven-core/maven-metadata.xml",
        "/release-stable.toml",
        "/-/ping",
        "/v2",
    ] {
        if let Some(stripped) = s.strip_suffix(probe_suffix) {
            s = stripped.trim_end_matches('/');
        }
    }
    if s.is_empty() {
        return String::new();
    }
    let with_scheme = if s.contains("://") {
        s.to_string()
    } else if s.contains('.') && !s.contains(' ') {
        format!("https://{s}")
    } else {
        return s.to_ascii_lowercase();
    };
    if let Some((scheme, rest)) = with_scheme.split_once("://") {
        let scheme_l = scheme.to_ascii_lowercase();
        let (host, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let host_l = host.to_ascii_lowercase();
        let canon_host = if host_l == "registry-1.docker.io" {
            "docker.io"
        } else {
            host_l.as_str()
        };
        format!("{scheme_l}://{canon_host}{path}")
    } else {
        with_scheme
    }
}

/// Strip `sparse+` / `,direct` wrappers before issuing an HTTP health probe.
pub fn canonical_probe_url(raw: &str) -> String {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("sparse+") {
        s = rest.trim();
    }
    if let Some((head, _)) = s.split_once(",direct") {
        s = head.trim();
    }
    s.to_string()
}

/// Read persisted `mirror-health.json`, safely returning empty defaults when missing, corrupt, or symlinked.
pub fn load_mirror_health(health_path: Option<&Path>) -> MirrorHealthState {
    let Some(path) = health_path else {
        return MirrorHealthState::default();
    };
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_file() {
            return MirrorHealthState::default();
        }
    } else {
        return MirrorHealthState::default();
    }
    fs::read_to_string(path)
        .ok()
        .and_then(|raw| serde_json::from_str::<MirrorHealthState>(&raw).ok())
        .unwrap_or_default()
}

/// Atomically persist `mirror-health.json`, refusing symlinks.
pub fn save_mirror_health(health_path: &Path, state: &MirrorHealthState) -> Result<(), RuntimeError> {
    if let Ok(meta) = fs::symlink_metadata(health_path)
        && meta.file_type().is_symlink()
    {
        return Err(RuntimeError::Manifest(
            "拒绝写入符号链接 mirror-health.json".to_string(),
        ));
    }
    let body = serde_json::to_string_pretty(state)
        .map_err(|e| RuntimeError::Manifest(format!("序列化 mirror-health.json 失败: {e}")))?;
    write_file_atomic(health_path, format!("{body}\n").as_bytes())
}

/// Observation recorded into `mirror-health.json` by probes, installers, or container pulls.
#[derive(Debug, Clone, Copy)]
pub struct MirrorOutcome<'a> {
    pub url: &'a str,
    pub layer: &'a str,
    pub region: &'a str,
    pub ok: bool,
    pub latency_ms: u32,
    pub error: Option<&'a str>,
}

/// Pure EWMA & circuit-breaker state transition for a single endpoint observation.
pub fn apply_mirror_outcome_to_state(
    state: &mut MirrorHealthState,
    outcome: &MirrorOutcome<'_>,
    now_unix: u64,
) {
    let key = canonical_mirror_health_key(outcome.url);
    if key.is_empty() {
        return;
    }
    if state.schema_version.is_empty() {
        state.schema_version = "1.0".to_string();
    }
    let entry = state.endpoints.entry(key).or_default();
    if !outcome.layer.trim().is_empty() {
        entry.layer = outcome.layer.trim().to_string();
    }
    if !outcome.region.trim().is_empty() {
        entry.region = outcome.region.trim().to_string();
    }
    entry.updated_at_unix = now_unix;

    if outcome.ok {
        let clamped = outcome.latency_ms.max(1);
        entry.ewma_latency_ms = Some(match entry.ewma_latency_ms {
            Some(prev) => ((prev as u64 * 7 + clamped as u64 * 3) / 10).max(1) as u32,
            None => clamped,
        });
        entry.consecutive_failures = 0;
        entry.cooldown_until_unix = None;
        entry.last_error = None;
    } else {
        entry.consecutive_failures = entry.consecutive_failures.saturating_add(1);
        entry.last_error = outcome
            .error
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToOwned::to_owned);
        if entry.consecutive_failures >= MIRROR_CIRCUIT_TRIP_THRESHOLD {
            let exp = (entry.consecutive_failures - MIRROR_CIRCUIT_TRIP_THRESHOLD).min(3);
            let cooldown_secs = (MIRROR_COOLDOWN_BASE_SECS << exp).min(MIRROR_COOLDOWN_MAX_SECS);
            entry.cooldown_until_unix = Some(now_unix.saturating_add(cooldown_secs));
        }
    }
}

/// Thread-safe persistent outcome recording for runtime installers, HTTP probes, and compose image pulls.
pub fn record_mirror_outcome(health_path: Option<&Path>, outcome: &MirrorOutcome<'_>) {
    let Some(path) = health_path else {
        return;
    };
    let _guard = mirror_health_lock().lock().unwrap_or_else(|e| e.into_inner());
    let mut state = load_mirror_health(Some(path));
    apply_mirror_outcome_to_state(&mut state, outcome, current_unix_secs());
    let _ = save_mirror_health(path, &state);
}

/// Return true when an endpoint's circuit breaker is actively open at `now_unix`.
pub fn is_mirror_tripped(health: &MirrorHealthState, raw: &str, now_unix: u64) -> bool {
    let key = canonical_mirror_health_key(raw);
    health
        .endpoints
        .get(&key)
        .and_then(|e| e.cooldown_until_unix)
        .is_some_and(|until| until > now_unix)
}

/// Order candidates by circuit-breaker state and EWMA latency while preserving manifest order as tiebreaker.
/// Tier 0: healthy/untripped (<1000ms EWMA sorted fastest-first, unprobed preserved in manifest order, >=1000ms next)
/// Tier 1: degraded (`consecutive_failures > 0` without active cooldown)
/// Tier 2: actively tripped (`cooldown_until_unix > now_unix`), placed last as emergency fallback.
pub fn order_candidates_by_health(
    candidates: &[String],
    health: &MirrorHealthState,
    now_unix: u64,
) -> Vec<String> {
    let mut seen = Vec::with_capacity(candidates.len());
    for raw in candidates {
        let trimmed = raw.trim();
        if !trimmed.is_empty() && !seen.iter().any(|s: &String| s == trimmed) {
            seen.push(trimmed.to_string());
        }
    }

    let mut scored: Vec<(u8, u64, usize, String)> = seen
        .into_iter()
        .enumerate()
        .map(|(idx, cand)| {
            let key = canonical_mirror_health_key(&cand);
            let score = match health.endpoints.get(&key) {
                Some(ep) => {
                    if let Some(until) = ep.cooldown_until_unix
                        && until > now_unix
                    {
                        (2, until, idx)
                    } else if ep.consecutive_failures > 0 {
                        (
                            1,
                            (ep.consecutive_failures as u64) * 10_000
                                + ep.ewma_latency_ms.unwrap_or(5_000) as u64,
                            idx,
                        )
                    } else if let Some(ewma) = ep.ewma_latency_ms {
                        if ewma < 1000 {
                            (0, ewma as u64, idx)
                        } else {
                            (0, 5_000 + ewma as u64, idx)
                        }
                    } else {
                        (0, 1_000 + idx as u64, idx)
                    }
                }
                None => (0, 1_000 + idx as u64, idx),
            };
            (score.0, score.1, score.2, cand)
        })
        .collect();

    scored.sort_by_key(|item| (item.0, item.1, item.2));
    scored.into_iter().map(|item| item.3).collect()
}

/// Select the top healthy candidate (prefers non-tripped endpoints in EWMA/manifest order).
pub fn select_best_healthy_candidate(
    candidates: &[String],
    health: &MirrorHealthState,
    now_unix: u64,
) -> Option<String> {
    order_candidates_by_health(candidates, health, now_unix)
        .into_iter()
        .next()
}

/// Evaluate the fastest reachable global region from probed anchor observations `(ok, latency_ms)`.
pub fn evaluate_best_region_from_probes(
    manifest: &MirrorsManifest,
    region_probes: &BTreeMap<String, Vec<(bool, u32)>>,
    host_is_cn: bool,
) -> Option<(String, BTreeMap<String, u32>)> {
    let mut scores: BTreeMap<String, u32> = BTreeMap::new();
    for (region, probes) in region_probes {
        if !manifest.regions.contains_key(region) && !CANONICAL_MIRROR_REGIONS.contains(&region.as_str()) {
            continue;
        }
        let mut ok_latencies: Vec<u32> = probes
            .iter()
            .filter(|(ok, _)| *ok)
            .map(|(_, ms)| (*ms).max(1))
            .collect();
        if ok_latencies.is_empty() {
            continue;
        }
        ok_latencies.sort_unstable();
        let median_ms = ok_latencies[ok_latencies.len() / 2];
        let penalty = if ok_latencies.len() * 2 < probes.len() {
            400
        } else {
            0
        };
        scores.insert(region.clone(), median_ms.saturating_add(penalty));
    }

    if scores.is_empty() {
        return None;
    }

    let min_score = *scores.values().min()?;
    if host_is_cn
        && let Some(&cn_score) = scores.get("china_mainland")
        && cn_score <= min_score.saturating_add(30)
    {
        return Some(("china_mainland".to_string(), scores));
    }

    let best = scores
        .iter()
        .min_by_key(|(region, score)| {
            let tie = CANONICAL_MIRROR_REGIONS
                .iter()
                .position(|r| r == &region.as_str())
                .unwrap_or(99);
            (**score, tie)
        })
        .map(|(region, _)| region.clone())?;

    Some((best, scores))
}

fn is_mirror_status_healthy(url: &str, status: reqwest::StatusCode) -> bool {
    let trimmed = url.trim_end_matches('/');
    let is_registry_v2 = trimmed.ends_with("/v2") || url.contains("/v2/");
    status.is_success()
        || status.is_redirection()
        || (is_registry_v2 && status == reqwest::StatusCode::UNAUTHORIZED)
}

async fn race_layered_mirrors(
    preset: &str,
    candidates: &[(String, String, Option<String>)],
    timeout_ms: u64,
) -> MirrorRaceResult {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(200)))
        .build()
        .unwrap_or_default();

    let mut set = JoinSet::new();
    for (name, url, layer) in candidates {
        let client = client.clone();
        let name = name.clone();
        let url = url.clone();
        let layer = layer.clone();
        set.spawn(async move {
            let started = Instant::now();
            let resp_res = match client.head(&url).send().await {
                Ok(resp) if resp.status() == reqwest::StatusCode::METHOD_NOT_ALLOWED => {
                    client.get(&url).send().await
                }
                other => other,
            };
            match resp_res {
                Ok(resp) => {
                    let latency = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    let status = resp.status();
                    let ok = is_mirror_status_healthy(&url, status);
                    MirrorProbe {
                        name,
                        url,
                        ok,
                        latency_ms: latency,
                        error: (!ok).then(|| format!("HTTP {}", status.as_u16())),
                        layer,
                    }
                }
                Err(err) => MirrorProbe {
                    name,
                    url,
                    ok: false,
                    latency_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                    error: Some(err.to_string()),
                    layer,
                },
            }
        });
    }

    let mut tested = Vec::new();
    while let Some(res) = set.join_next().await {
        if let Ok(probe) = res {
            tested.push(probe);
        }
    }

    tested.sort_by_key(|p| (!p.ok, p.latency_ms));
    let mut layer_summary: BTreeMap<String, bool> = BTreeMap::new();
    for probe in &tested {
        if let Some(ref layer) = probe.layer {
            let entry = layer_summary.entry(layer.clone()).or_insert(false);
            if probe.ok {
                *entry = true;
            }
        }
    }
    let winner = tested.iter().find(|p| p.ok);

    MirrorRaceResult {
        preset: preset.to_string(),
        winner_url: winner.map(|p| p.url.clone()),
        latency_ms: winner.map(|p| p.latency_ms).unwrap_or(0),
        tested,
        layer_summary,
        effective_region: None,
    }
}

/// Race candidate mirrors concurrently using HTTP HEAD within `timeout_ms` (default 2000ms).
pub async fn race_mirrors(
    preset: &str,
    candidates: &[(String, String)],
    timeout_ms: u64,
) -> MirrorRaceResult {
    let layered: Vec<(String, String, Option<String>)> = candidates
        .iter()
        .map(|(n, u)| (n.clone(), u.clone(), None))
        .collect();
    race_layered_mirrors(preset, &layered, timeout_ms).await
}

fn push_unique_probe(
    out: &mut Vec<(String, String, Option<String>)>,
    name: impl Into<String>,
    url: impl Into<String>,
    layer: &str,
) {
    let url_s = url.into();
    if url_s.trim().is_empty() {
        return;
    }
    if out.iter().any(|(_, existing, _)| existing == &url_s) {
        return;
    }
    out.push((name.into(), url_s, Some(layer.to_string())));
}

fn container_probe_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed == "docker.io" || trimmed == "https://docker.io" {
        "https://registry-1.docker.io/v2/".to_string()
    } else if trimmed.starts_with("http://") || trimmed.starts_with("https://") {
        format!("{trimmed}/v2/")
    } else {
        format!("https://{trimmed}/v2/")
    }
}

fn binary_probe_url(raw: &str) -> String {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.starts_with("https://github.com/") && trimmed.ends_with("/releases/download") {
        trimmed.trim_end_matches("/download").to_string()
    } else {
        raw.to_string()
    }
}

fn pm_probe_target(env_key: &str, raw: &str) -> String {
    let clean = canonical_probe_url(raw);
    if clean.contains("://127.0.0.1") || clean.contains("://localhost") {
        return clean;
    }
    let base = clean.trim_end_matches('/');
    match env_key {
        "NPM_CONFIG_REGISTRY"
        | "YARN_REGISTRY"
        | "YARN_NPM_REGISTRY_SERVER"
        | "BUN_CONFIG_REGISTRY" => format!("{base}/-/ping"),
        "MAVEN_MIRROR_URL" | "GRADLE_MIRROR_URL" => {
            format!("{base}/org/apache/maven/maven-core/maven-metadata.xml")
        }
        "RUSTUP_UPDATE_ROOT" => format!("{base}/release-stable.toml"),
        "FLUTTER_STORAGE_BASE_URL" => {
            format!("{base}/flutter_infra_release/releases/releases_macos.json")
        }
        _ => clean,
    }
}

fn push_pm_layer_probes(
    candidates: &mut Vec<(String, String, Option<String>)>,
    manifest: &MirrorsManifest,
    layer_key: &str,
    suffix: &str,
) {
    if let Some(pm) = manifest.layers.package_managers.get(layer_key) {
        if let Some(npm) = pm.get("NPM_CONFIG_REGISTRY") {
            push_unique_probe(
                candidates,
                format!("npm_{suffix}"),
                pm_probe_target("NPM_CONFIG_REGISTRY", npm),
                "package_managers",
            );
        }
        if let Some(pypi) = pm.get("PIP_INDEX_URL").or_else(|| pm.get("UV_INDEX_URL")) {
            push_unique_probe(
                candidates,
                format!("pypi_{suffix}"),
                canonical_probe_url(pypi),
                "package_managers",
            );
        }
        if let Some(goproxy) = pm.get("GOPROXY").and_then(|v| v.split(',').next()) {
            push_unique_probe(
                candidates,
                format!("goproxy_{suffix}"),
                canonical_probe_url(goproxy),
                "package_managers",
            );
        }
        if let Some(cargo) = pm.get("CARGO_REGISTRIES_CRATES_IO_INDEX") {
            push_unique_probe(
                candidates,
                format!("cargo_{suffix}"),
                canonical_probe_url(cargo),
                "package_managers",
            );
        }
    }
    if let Some(pm_cands) = manifest.layers.package_manager_candidates.get(layer_key) {
        for (env_key, urls) in pm_cands {
            for (idx, raw) in urls.iter().take(3).enumerate() {
                let probe_url = pm_probe_target(env_key, raw);
                if is_safe_mirror_url(&probe_url) {
                    push_unique_probe(
                        candidates,
                        format!("pm_{}_{}_{}", suffix, env_key.to_ascii_lowercase(), idx),
                        probe_url,
                        "package_managers",
                    );
                }
            }
        }
    }
}

/// Race default mirror candidates across global regions, binaries, containers, OS mirrors, PMs, and models.
/// When `override_path` resolves to a writable profile directory, persists EWMA health & auto-detected region
/// into `mirror-health.json`.
pub async fn race_default_mirrors(preset: &str, override_path: Option<&Path>) -> MirrorRaceResult {
    let Ok(manifest) = load_mirrors_manifest(override_path) else {
        return MirrorRaceResult {
            preset: preset.to_string(),
            winner_url: None,
            latency_ms: 0,
            tested: vec![],
            layer_summary: BTreeMap::new(),
            effective_region: None,
        };
    };

    let norm_preset = normalize_mirror_preset(preset);
    let mut candidates: Vec<(String, String, Option<String>)> = Vec::new();
    let mut anchor_regions_by_key: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if norm_preset == "auto" && !manifest.regions.is_empty() {
        for (reg, profile) in &manifest.regions {
            for (idx, raw) in profile.probe_anchors.iter().take(3).enumerate() {
                let probe_url = canonical_probe_url(raw);
                let health_key = canonical_mirror_health_key(&probe_url);
                anchor_regions_by_key
                    .entry(health_key)
                    .or_default()
                    .push(reg.clone());
                push_unique_probe(
                    &mut candidates,
                    format!("anchor_{reg}_{idx}"),
                    probe_url,
                    &format!("region:{reg}"),
                );
            }
        }
    }

    let (initial_region, _) = resolve_effective_region_with_source(preset, override_path);
    let include_cn = norm_preset == "auto" || norm_preset == "china_mainland";
    let include_official = norm_preset != "china_mainland";

    // 1. Binary mirrors (keep exact caddy probe keys for backwards-compatible mock tests)
    if let Some(caddy) = manifest.layers.binaries.get("caddy") {
        if include_cn {
            push_unique_probe(
                &mut candidates,
                "cn_mirror",
                binary_probe_url(&caddy.cn_mirror),
                "binaries",
            );
        }
        if include_official {
            push_unique_probe(
                &mut candidates,
                "official",
                binary_probe_url(&caddy.official),
                "binaries",
            );
        }
    }

    // 2. Package manager mirrors & multi-candidate pools (npm, pypi, go, cargo, maven, flutter, nuget)
    if include_cn {
        push_pm_layer_probes(&mut candidates, &manifest, "cn", "cn");
    }
    if include_official {
        push_pm_layer_probes(&mut candidates, &manifest, "official", "official");
    }

    // 3. Container registries, prefix mirrors, GitHub proxies & APT/Alpine OS mirrors
    if include_cn {
        for raw in &manifest.layers.containers.registries_cn {
            if let Some(host) = normalize_registry_host(raw) {
                push_unique_probe(
                    &mut candidates,
                    format!("container_{host}"),
                    container_probe_url(raw),
                    "containers",
                );
            }
        }
        for (orig, proxy) in &manifest.layers.containers.prefix_mirrors_cn {
            if normalize_registry_host(proxy).is_some() {
                push_unique_probe(
                    &mut candidates,
                    format!("prefix_{orig}"),
                    container_probe_url(proxy),
                    "containers",
                );
            }
        }
        for (orig, proxies) in &manifest.layers.containers.prefix_mirror_candidates_cn {
            for (idx, proxy) in proxies.iter().enumerate() {
                if normalize_registry_host(proxy).is_some() {
                    push_unique_probe(
                        &mut candidates,
                        format!("prefix_{orig}_{idx}"),
                        container_probe_url(proxy),
                        "containers",
                    );
                }
            }
        }
    }
    if include_official {
        for raw in &manifest.layers.containers.registries_official {
            if let Some(host) = normalize_registry_host(raw) {
                push_unique_probe(
                    &mut candidates,
                    format!("registry_{host}"),
                    container_probe_url(raw),
                    "containers",
                );
            }
        }
    }
    if let Some(reg_profile) = manifest.regions.get(&initial_region) {
        for (idx, raw) in reg_profile.apt_mirrors.iter().take(3).enumerate() {
            if is_safe_mirror_url(raw) {
                push_unique_probe(
                    &mut candidates,
                    format!("apt_{initial_region}_{idx}"),
                    canonical_probe_url(raw),
                    "os_mirrors",
                );
            }
        }
        for (idx, raw) in reg_profile.alpine_mirrors.iter().take(2).enumerate() {
            if is_safe_mirror_url(raw) {
                push_unique_probe(
                    &mut candidates,
                    format!("alpine_{initial_region}_{idx}"),
                    canonical_probe_url(raw),
                    "os_mirrors",
                );
            }
        }
        for (idx, raw) in reg_profile.github_release_proxies.iter().enumerate() {
            if is_safe_mirror_url(raw) {
                push_unique_probe(
                    &mut candidates,
                    format!("ghproxy_{idx}"),
                    canonical_probe_url(raw),
                    "binaries",
                );
            }
        }
    }

    // 4. AI Model hubs (HuggingFace / ModelScope)
    if let Some(models_cn) = manifest.layers.models.get("cn")
        && include_cn
    {
        if let Some(hf) = models_cn.get("HF_ENDPOINT") {
            push_unique_probe(&mut candidates, "hf_cn", hf.clone(), "models");
        }
        if let Some(ms) = models_cn.get("MODELSCOPE_MIRROR") {
            push_unique_probe(&mut candidates, "modelscope_cn", ms.clone(), "models");
        }
    }
    if let Some(models_off) = manifest.layers.models.get("official")
        && include_official
        && let Some(hf) = models_off.get("HF_ENDPOINT")
    {
        push_unique_probe(&mut candidates, "hf_official", hf.clone(), "models");
    }

    let mut result = race_layered_mirrors(preset, &candidates, 2500).await;

    let mut region_probes: BTreeMap<String, Vec<(bool, u32)>> = BTreeMap::new();
    for probe in &result.tested {
        let hkey = canonical_mirror_health_key(&probe.url);
        if let Some(regs) = anchor_regions_by_key.get(&hkey) {
            for r in regs {
                region_probes
                    .entry(r.clone())
                    .or_default()
                    .push((probe.ok, probe.latency_ms));
            }
        }
    }

    let evaluated = evaluate_best_region_from_probes(
        &manifest,
        &region_probes,
        host_indicates_china_mainland(),
    );
    let final_region = if norm_preset == "auto" {
        evaluated
            .as_ref()
            .map(|(r, _)| r.clone())
            .unwrap_or(initial_region)
    } else {
        initial_region
    };

    if let Some(health_path) = mirror_health_path_from_override(override_path) {
        let now = current_unix_secs();
        let _guard = mirror_health_lock().lock().unwrap_or_else(|e| e.into_inner());
        let mut health = load_mirror_health(Some(&health_path));
        if norm_preset == "auto"
            && let Some((best_reg, scores)) = evaluated
        {
            health.auto_detected_region = Some(best_reg);
            health.auto_detected_at_unix = Some(now);
            health.region_scores_ms = scores;
        }
        for probe in &result.tested {
            let layer_name = probe.layer.as_deref().unwrap_or("probe");
            let ep_region = if let Some(rest) = layer_name.strip_prefix("region:") {
                rest
            } else {
                final_region.as_str()
            };
            apply_mirror_outcome_to_state(
                &mut health,
                &MirrorOutcome {
                    url: &probe.url,
                    layer: layer_name,
                    region: ep_region,
                    ok: probe.ok,
                    latency_ms: probe.latency_ms,
                    error: probe.error.as_deref(),
                },
                now,
            );
        }
        let _ = save_mirror_health(&health_path, &health);
    }

    result.effective_region = Some(final_region);
    result
}

/// Download `url` into `dest` using `<dest>.part`, HTTP Range resume, and strict SHA256 verification.
/// Uses connect + per-chunk stall timeouts (no fixed total transfer cap), preserves `.part` across
/// transient network drops/truncations for Range resumption, and only deletes `.part` on HTTP 416
/// or full-download SHA256 mismatch.
pub async fn download_verified_resumable(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
) -> Result<PathBuf, RuntimeError> {
    let clean_sha = expected_sha256.trim();
    if !is_valid_sha256_hex(clean_sha) {
        return Err(RuntimeError::Manifest(
            "缺少可信 SHA256 校验值，拒绝无校验下载".to_string(),
        ));
    }

    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let part_path = PathBuf::from(format!("{}.part", dest.display()));
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .build()?;

    for attempt in 0..2u8 {
        let existing_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);
        let mut req = client.get(url);
        if existing_len > 0 {
            let range_val = format!("bytes={existing_len}-");
            if let Ok(hv) = HeaderValue::from_str(&range_val) {
                req = req.header(RANGE, hv);
            }
        }

        let resp = match tokio::time::timeout(Duration::from_secs(30), req.send()).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                if attempt == 0 {
                    continue;
                }
                return Err(RuntimeError::Http(e));
            }
            Err(_) => {
                if attempt == 0 {
                    continue;
                }
                return Err(RuntimeError::Manifest(format!(
                    "下载中断（等待响应头超时，已保留 .part 断点文件共 {existing_len} 字节可供下次续传）"
                )));
            }
        };
        let status = resp.status();

        // Range Not Satisfiable (416): discard stale/oversized partial file and restart from byte 0.
        if status.as_u16() == 416 {
            let _ = fs::remove_file(&part_path);
            if existing_len > 0 && attempt == 0 {
                continue;
            }
            return Err(RuntimeError::BadStatus(416));
        }
        if !status.is_success() {
            return Err(RuntimeError::BadStatus(status.as_u16()));
        }

        // Only append when server honors partial content (206); otherwise restart cleanly.
        let resumed = existing_len > 0 && status.as_u16() == 206;
        let expected_total_bytes = if resumed {
            parse_content_range_total(resp.headers())
                .or_else(|| resp.content_length().map(|cl| existing_len.saturating_add(cl)))
        } else {
            resp.content_length()
        };

        let mut file: Option<File> = if resumed {
            Some(OpenOptions::new().append(true).open(&part_path)?)
        } else if existing_len == 0 {
            Some(File::create(&part_path)?)
        } else {
            None
        };

        let mut written_total: u64 = if resumed { existing_len } else { 0 };
        let mut stream = resp.bytes_stream();
        let mut stream_err: Option<RuntimeError> = None;

        loop {
            match tokio::time::timeout(Duration::from_secs(30), stream.next()).await {
                Ok(Some(Ok(bytes))) => {
                    if bytes.is_empty() {
                        continue;
                    }
                    let f = match file.as_mut() {
                        Some(f) => f,
                        None => file.insert(File::create(&part_path)?),
                    };
                    f.write_all(&bytes)?;
                    written_total = written_total.saturating_add(bytes.len() as u64);
                }
                Ok(Some(Err(e))) => {
                    stream_err = Some(RuntimeError::Http(e));
                    break;
                }
                Ok(None) => break,
                Err(_) => {
                    stream_err = Some(RuntimeError::Manifest(format!(
                        "下载中断（流读取 30s 无响应，已保留 .part 断点文件共 {written_total} 字节可供下次续传）"
                    )));
                    break;
                }
            }
        }

        if let Some(f) = file.take() {
            f.sync_all()?;
            drop(f);
        } else if stream_err.is_none() && expected_total_bytes.is_none_or(|exp| exp == 0) {
            let f = File::create(&part_path)?;
            f.sync_all()?;
            drop(f);
        }

        if let Some(err) = stream_err {
            if attempt == 0 {
                continue;
            }
            return Err(err);
        }

        if let Some(exp) = expected_total_bytes
            && written_total < exp
        {
            if attempt == 0 {
                continue;
            }
            return Err(RuntimeError::Manifest(format!(
                "下载中断（已保留 .part 断点文件可供下次续传：已接收 {written_total}/{exp} 字节）"
            )));
        }

        let actual = sha256_file(&part_path)?;
        if actual.eq_ignore_ascii_case(clean_sha) {
            #[cfg(windows)]
            if dest.exists() {
                let _ = fs::remove_file(dest);
            }
            fs::rename(&part_path, dest)?;
            return Ok(dest.to_path_buf());
        }

        // Always discard corrupted/tampered partial bytes after a complete download. If we resumed
        // a stale `.part` file, retry once from byte 0 before declaring checksum mismatch.
        let _ = fs::remove_file(&part_path);
        if resumed && attempt == 0 {
            continue;
        }
        return Err(RuntimeError::ChecksumMismatch {
            expected: clean_sha.to_ascii_lowercase(),
            actual,
        });
    }

    Err(RuntimeError::Manifest("下载校验重试耗尽".to_string()))
}

fn parse_content_range_total(headers: &reqwest::header::HeaderMap) -> Option<u64> {
    let val = headers
        .get(reqwest::header::CONTENT_RANGE)?
        .to_str()
        .ok()?
        .trim();
    let (_, total_str) = val.rsplit_once('/')?;
    total_str.trim().parse::<u64>().ok()
}

/// Safely unpack an offline `.tar.gz` runtime archive with optional SHA256 check and Zip-Slip defense.
pub fn import_offline_tar_gz(
    archive_path: &Path,
    dest_dir: &Path,
    expected_sha256: Option<&str>,
) -> Result<Vec<String>, RuntimeError> {
    if let Some(expected) = expected_sha256 {
        let actual = sha256_file(archive_path)?;
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(RuntimeError::ChecksumMismatch {
                expected: expected.to_lowercase(),
                actual,
            });
        }
    }

    fs::create_dir_all(dest_dir)?;
    let canon_dest = fs::canonicalize(dest_dir)?;
    let gz = GzDecoder::new(File::open(archive_path)?);
    let mut archive = Archive::new(gz);
    let mut unpacked = Vec::new();

    for entry in archive.entries()? {
        let mut entry = entry?;
        if entry.header().entry_type().is_symlink() || entry.header().entry_type().is_hard_link() {
            return Err(RuntimeError::UnsafeArchiveEntry(
                "压缩包包含禁止的符号链接/硬链接条目".to_string(),
            ));
        }
        let rel = entry.path()?.into_owned();
        if rel.is_absolute()
            || rel
                .components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return Err(RuntimeError::UnsafeArchiveEntry(format!(
                "检测到路径穿越条目: {}",
                rel.display()
            )));
        }

        let target = canon_dest.join(&rel);
        if entry.header().entry_type().is_dir() {
            fs::create_dir_all(&target)?;
        } else {
            if let Some(parent) = target.parent() {
                fs::create_dir_all(parent)?;
            }
            entry.unpack(&target)?;
            unpacked.push(rel.to_string_lossy().to_string());
        }
    }

    Ok(unpacked)
}

const MAX_ZIP_UNPACK_BYTES: u64 = 512 * 1024 * 1024;
const ZIP_EOCD_SIG: [u8; 4] = [0x50, 0x4b, 0x05, 0x06];
const ZIP_CD_SIG: [u8; 4] = [0x50, 0x4b, 0x01, 0x02];
const ZIP_LOCAL_SIG: [u8; 4] = [0x50, 0x4b, 0x03, 0x04];

/// Safely unpack an offline `.zip` runtime archive (Stored + Deflate) with SHA256 verification and Zip-Slip defense.
pub fn import_offline_zip(
    archive_path: &Path,
    dest_dir: &Path,
    expected_sha256: Option<&str>,
) -> Result<Vec<String>, RuntimeError> {
    if let Some(expected) = expected_sha256 {
        let actual = sha256_file(archive_path)?;
        if !actual.eq_ignore_ascii_case(expected.trim()) {
            return Err(RuntimeError::ChecksumMismatch {
                expected: expected.to_lowercase(),
                actual,
            });
        }
    }

    fs::create_dir_all(dest_dir)?;
    let canon_dest = fs::canonicalize(dest_dir)?;
    let mut file = File::open(archive_path)?;
    let file_len = file.metadata()?.len();
    if file_len < 22 {
        return Err(RuntimeError::Manifest("ZIP 文件头过短".to_string()));
    }

    let tail_len = file_len.min(65_557) as usize;
    let tail_start = file_len - tail_len as u64;
    file.seek(SeekFrom::Start(tail_start))?;
    let mut tail = vec![0u8; tail_len];
    file.read_exact(&mut tail)?;

    let eocd_rel = (0..=tail_len - 22)
        .rev()
        .find(|&pos| {
            if tail[pos..pos + 4] != ZIP_EOCD_SIG {
                return false;
            }
            let comment_len = u16::from_le_bytes([tail[pos + 20], tail[pos + 21]]) as usize;
            pos + 22 + comment_len == tail_len
        })
        .ok_or_else(|| RuntimeError::Manifest("无效的 ZIP 目录尾 (EOCD)".to_string()))?;

    let eocd = &tail[eocd_rel..];
    let total_entries = u16::from_le_bytes([eocd[10], eocd[11]]);
    if total_entries == u16::MAX {
        return Err(RuntimeError::Manifest("暂不支持 ZIP64 扩展条目数".to_string()));
    }
    let cd_size = u32::from_le_bytes([eocd[12], eocd[13], eocd[14], eocd[15]]) as u64;
    let cd_offset = u32::from_le_bytes([eocd[16], eocd[17], eocd[18], eocd[19]]) as u64;
    if cd_offset.saturating_add(cd_size) > tail_start + eocd_rel as u64 {
        return Err(RuntimeError::Manifest("ZIP 中央目录偏移越界".to_string()));
    }

    file.seek(SeekFrom::Start(cd_offset))?;
    let mut cd_buf = vec![0u8; cd_size as usize];
    file.read_exact(&mut cd_buf)?;

    struct ZipEntryMeta {
        rel_name: String,
        is_dir: bool,
        executable: bool,
        method: u16,
        compressed_size: u64,
        local_header_offset: u64,
    }

    let mut entries = Vec::with_capacity(total_entries as usize);
    let mut cursor = 0usize;
    for _ in 0..total_entries {
        if cursor + 46 > cd_buf.len() || cd_buf[cursor..cursor + 4] != ZIP_CD_SIG {
            return Err(RuntimeError::Manifest("ZIP 中央目录条目损坏".to_string()));
        }
        let h = &cd_buf[cursor..cursor + 46];
        let flags = u16::from_le_bytes([h[8], h[9]]);
        let method = u16::from_le_bytes([h[10], h[11]]);
        let compressed_size = u32::from_le_bytes([h[20], h[21], h[22], h[23]]) as u64;
        let uncompressed_size = u32::from_le_bytes([h[24], h[25], h[26], h[27]]) as u64;
        let fname_len = u16::from_le_bytes([h[28], h[29]]) as usize;
        let extra_len = u16::from_le_bytes([h[30], h[31]]) as usize;
        let comment_len = u16::from_le_bytes([h[32], h[33]]) as usize;
        let external_attr = u32::from_le_bytes([h[38], h[39], h[40], h[41]]);
        let local_header_offset = u32::from_le_bytes([h[42], h[43], h[44], h[45]]) as u64;
        cursor += 46;

        if cursor + fname_len + extra_len + comment_len > cd_buf.len() {
            return Err(RuntimeError::Manifest("ZIP 条目长度超出中央目录边界".to_string()));
        }
        let raw_name = String::from_utf8_lossy(&cd_buf[cursor..cursor + fname_len]).into_owned();
        cursor += fname_len + extra_len + comment_len;

        if flags & 0x0001 != 0 {
            return Err(RuntimeError::Manifest(format!("不支持加密 ZIP 条目: {raw_name}")));
        }
        let unix_mode = (external_attr >> 16) & 0o170000;
        if unix_mode == 0o120000 {
            return Err(RuntimeError::UnsafeArchiveEntry(
                "ZIP 压缩包包含禁止的符号链接条目".to_string(),
            ));
        }
        if uncompressed_size > MAX_ZIP_UNPACK_BYTES {
            return Err(RuntimeError::UnsafeArchiveEntry(format!(
                "ZIP 条目 `{raw_name}` 解压体积超过安全上限"
            )));
        }

        let norm_name = raw_name.replace('\\', "/");
        if norm_name.contains('\0') {
            return Err(RuntimeError::UnsafeArchiveEntry(
                "ZIP 条目名包含非法空字节".to_string(),
            ));
        }
        let trimmed_rel = norm_name.trim_end_matches('/');
        let rel_path = Path::new(trimmed_rel);
        if trimmed_rel.is_empty() && !raw_name.ends_with('/') {
            continue;
        }
        if norm_name.starts_with('/')
            || rel_path.is_absolute()
            || rel_path.components().any(|c| {
                matches!(
                    c,
                    Component::ParentDir | Component::RootDir | Component::Prefix(_)
                )
            })
        {
            return Err(RuntimeError::UnsafeArchiveEntry(format!(
                "检测到 ZIP 路径穿越条目: {raw_name}"
            )));
        }

        let executable = (external_attr >> 16) & 0o111 != 0;
        entries.push(ZipEntryMeta {
            rel_name: trimmed_rel.to_string(),
            is_dir: raw_name.ends_with('/'),
            executable,
            method,
            compressed_size,
            local_header_offset,
        });
    }

    let mut unpacked = Vec::new();
    let mut total_written: u64 = 0;

    for meta in entries {
        if meta.rel_name.is_empty() {
            continue;
        }
        let target = canon_dest.join(&meta.rel_name);
        if meta.is_dir {
            fs::create_dir_all(&target)?;
            continue;
        }

        file.seek(SeekFrom::Start(meta.local_header_offset))?;
        let mut lf = [0u8; 30];
        file.read_exact(&mut lf)?;
        if lf[..4] != ZIP_LOCAL_SIG {
            return Err(RuntimeError::Manifest(format!(
                "ZIP 本地文件头损坏: {}",
                meta.rel_name
            )));
        }
        let lf_name_len = u16::from_le_bytes([lf[26], lf[27]]) as u64;
        let lf_extra_len = u16::from_le_bytes([lf[28], lf[29]]) as u64;
        file.seek(SeekFrom::Start(
            meta.local_header_offset + 30 + lf_name_len + lf_extra_len,
        ))?;

        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent)?;
        }
        let mut out_file = File::create(&target)?;
        let budget = MAX_ZIP_UNPACK_BYTES.saturating_sub(total_written);
        let written = {
            let compressed_reader = (&mut file).take(meta.compressed_size);
            match meta.method {
                0 => {
                    let mut limited = compressed_reader.take(budget + 1);
                    std::io::copy(&mut limited, &mut out_file)?
                }
                8 => {
                    let decoder = DeflateDecoder::new(compressed_reader);
                    let mut limited = decoder.take(budget + 1);
                    std::io::copy(&mut limited, &mut out_file)?
                }
                other => {
                    return Err(RuntimeError::Manifest(format!(
                        "不支持的 ZIP 压缩算法 ({other}): {}",
                        meta.rel_name
                    )));
                }
            }
        };

        total_written = total_written.saturating_add(written);
        if total_written > MAX_ZIP_UNPACK_BYTES {
            let _ = fs::remove_file(&target);
            return Err(RuntimeError::UnsafeArchiveEntry(
                "ZIP 累计解压体积超过安全上限".to_string(),
            ));
        }
        if meta.executable {
            ensure_executable_perms(&target)?;
        }
        unpacked.push(meta.rel_name);
    }

    Ok(unpacked)
}

/// Compute lowercase hex SHA256 of a local file.
pub fn sha256_file(path: &Path) -> Result<String, RuntimeError> {
    let mut f = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(digest.iter().map(|b| format!("{b:02x}")).collect())
}

fn normalize_registry_host(raw: &str) -> Option<String> {
    let trimmed = raw
        .trim()
        .trim_start_matches("https://")
        .trim_start_matches("http://")
        .trim_end_matches('/');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn toml_quote_str(s: &str) -> String {
    let escaped = s.replace('\\', "\\\\").replace('"', "\\\"");
    format!("\"{escaped}\"")
}

const MANAGED_REGISTRIES_MARKER: &str = "# managed-by: wpmmcc-dev";

/// T03 / MIR-02: public mirror endpoints must be HTTPS.
/// Loopback HTTP remains allowed only via [`is_loopback_or_https_mirror`] / resolver helpers.
pub(crate) fn is_safe_mirror_url(raw: &str) -> bool {
    let s = raw.trim();
    s.starts_with("https://")
        && !s.chars().any(|c| {
            c.is_control()
                || matches!(c, ' ' | '\t' | '<' | '>' | '"' | '\'' | '\\' | ';' | '$')
        })
}

/// MIR-02: `http://` is allowed only when the *parsed* hostname is loopback.
/// Prefix checks like `starts_with("http://127.0.0.1")` incorrectly accept
/// `http://127.0.0.1.evil.com/...`.
fn http_url_host_is_loopback(url: &str) -> bool {
    let Ok(parsed) = reqwest::Url::parse(url.trim()) else {
        return false;
    };
    if parsed.scheme() != "http" {
        return false;
    }
    let Some(host) = parsed.host_str() else {
        return false;
    };
    let bare = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host);
    if bare.eq_ignore_ascii_case("localhost") {
        return true;
    }
    bare.parse::<std::net::IpAddr>()
        .map(|ip| ip.is_loopback())
        .unwrap_or(false)
}

/// MIR-02: HTTPS public mirrors, or HTTP only to a parsed loopback host.
pub(crate) fn is_loopback_or_https_mirror(url: &str) -> bool {
    http_url_host_is_loopback(url) || is_safe_mirror_url(url)
}

fn sync_managed_text_file(path: &Path, marker: &str, desired: Option<&str>) -> bool {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() {
            return false;
        }
        if meta.is_file() {
            let existing = fs::read_to_string(path).unwrap_or_default();
            if !existing.contains(marker) {
                return false;
            }
            match desired {
                Some(body) if existing == body => return true,
                None => {
                    let _ = fs::remove_file(path);
                    return false;
                }
                _ => {}
            }
        }
    }
    match desired {
        Some(body) => write_file_atomic(path, body.as_bytes()).is_ok(),
        None => false,
    }
}

/// Resolve an official Ollama model reference (e.g. `qwen2.5:7b-instruct-q4_K_M`) to a CN
/// ModelScope GGUF pull target when the active mirror preset selects China mainland mirrors.
pub fn resolve_ollama_cn_pull_model(
    model: &str,
    region_preset: &str,
    override_path: Option<&Path>,
) -> Option<String> {
    if !effective_is_china_mainland_with_override(region_preset, override_path) {
        return None;
    }
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return None;
    }
    let manifest = load_mirrors_manifest(override_path).ok()?;
    let lower = trimmed.to_ascii_lowercase();
    for (k, v) in &manifest.layers.ollama_cn_aliases {
        if k.trim().eq_ignore_ascii_case(&lower) && !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    let without_latest = lower.strip_suffix(":latest").unwrap_or(&lower);
    for (k, v) in &manifest.layers.ollama_cn_aliases {
        if k.trim().eq_ignore_ascii_case(without_latest) && !v.trim().is_empty() {
            return Some(v.trim().to_string());
        }
    }
    None
}

/// Select the healthiest OS package mirrors `(apt_mirror_url, alpine_mirror_url)` for the active
/// global region (`china_mainland`, `ap_east`, `eu_west`, `na_global`), skipping `"global"` overrides.
pub fn select_os_build_mirrors(
    manifest: &MirrorsManifest,
    effective_region: &str,
    preset: &str,
    health: &MirrorHealthState,
) -> Option<(String, String)> {
    if normalize_mirror_preset(preset) == "global" {
        return None;
    }
    let now = current_unix_secs();
    let region_prof = manifest.regions.get(effective_region);

    let mut apt_pool: Vec<String> = region_prof
        .map(|r| r.apt_mirrors.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|s| is_safe_mirror_url(s.trim()))
        .collect();
    if apt_pool.is_empty() && effective_region == "china_mainland" {
        for raw in &manifest.layers.containers.apt_mirrors_cn {
            if is_safe_mirror_url(raw.trim()) {
                apt_pool.push(raw.trim().to_string());
            }
        }
        if apt_pool.is_empty()
            && let Some(single) = manifest.layers.containers.apt_mirror_cn.as_deref()
            && is_safe_mirror_url(single.trim())
        {
            apt_pool.push(single.trim().to_string());
        }
        if apt_pool.is_empty() {
            apt_pool.push("https://mirrors.tuna.tsinghua.edu.cn/debian".to_string());
        }
    }

    let mut alpine_pool: Vec<String> = region_prof
        .map(|r| r.alpine_mirrors.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|s| is_safe_mirror_url(s.trim()))
        .collect();
    if alpine_pool.is_empty() && effective_region == "china_mainland" {
        for raw in &manifest.layers.containers.alpine_mirrors_cn {
            if is_safe_mirror_url(raw.trim()) {
                alpine_pool.push(raw.trim().to_string());
            }
        }
        if alpine_pool.is_empty()
            && let Some(single) = manifest.layers.containers.alpine_mirror_cn.as_deref()
            && is_safe_mirror_url(single.trim())
        {
            alpine_pool.push(single.trim().to_string());
        }
        if alpine_pool.is_empty() {
            alpine_pool.push("https://mirrors.tuna.tsinghua.edu.cn/alpine".to_string());
        }
    }

    let apt = select_best_healthy_candidate(&apt_pool, health, now)?;
    let alpine = select_best_healthy_candidate(&alpine_pool, health, now)?;
    Some((apt, alpine))
}

/// Return `(apt_mirror_url, alpine_mirror_url)` when regional OS mirrors apply.
pub fn container_build_mirrors(
    region_preset: &str,
    override_path: Option<&Path>,
) -> Option<(String, String)> {
    let (effective_region, _) = resolve_effective_region_with_source(region_preset, override_path);
    let manifest = load_mirrors_manifest(override_path).ok()?;
    let health = load_mirror_health(mirror_health_path_from_override(override_path).as_deref());
    select_os_build_mirrors(&manifest, &effective_region, region_preset, &health)
}

fn collect_prefix_candidates(manifest: &MirrorsManifest) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for (orig, proxies) in &manifest.layers.containers.prefix_mirror_candidates_cn {
        if let Some(clean_orig) = normalize_registry_host(orig) {
            let entry = out.entry(clean_orig).or_default();
            for proxy in proxies {
                if let Some(clean_proxy) = normalize_registry_host(proxy)
                    && !entry.contains(&clean_proxy)
                {
                    entry.push(clean_proxy);
                }
            }
        }
    }
    for (orig, proxy) in &manifest.layers.containers.prefix_mirrors_cn {
        if let (Some(clean_orig), Some(clean_proxy)) =
            (normalize_registry_host(orig), normalize_registry_host(proxy))
        {
            let entry = out.entry(clean_orig).or_default();
            if !entry.contains(&clean_proxy) {
                entry.push(clean_proxy);
            }
        }
    }
    out
}

/// Rewrite non-DockerHub container image references (`ghcr.io/...`, `mcr.microsoft.com/...`, etc.)
/// using healthy CN prefix proxy candidates when `effective_region == "china_mainland"`.
/// Returns `(rewritten_image, Option<(orig_registry, chosen_proxy_host)>)`.
pub fn rewrite_container_image_for_region_with_health(
    image: &str,
    effective_region: &str,
    manifest: &MirrorsManifest,
    health: Option<&MirrorHealthState>,
    exclude_hosts: &[String],
) -> (String, Option<(String, String)>) {
    let trimmed = image.trim();
    if effective_region != "china_mainland" {
        return (trimmed.to_string(), None);
    }

    let now = current_unix_secs();
    let candidates_map = collect_prefix_candidates(manifest);
    for (clean_orig, all_proxies) in &candidates_map {
        let prefix = format!("{clean_orig}/");
        if let Some(rest) = trimmed.strip_prefix(&prefix) {
            let filtered: Vec<String> = all_proxies
                .iter()
                .filter(|host| {
                    !exclude_hosts
                        .iter()
                        .any(|ex| ex.eq_ignore_ascii_case(host.as_str()))
                })
                .cloned()
                .collect();
            let ordered = if let Some(h) = health {
                order_candidates_by_health(&filtered, h, now)
            } else {
                filtered
            };
            // Skip proxies whose circuit breaker is actively open if health was provided;
            // if every proxy is tripped or excluded, fall back to direct upstream image.
            let chosen = ordered.into_iter().find(|host| {
                health.is_none_or(|h| !is_mirror_tripped(h, host, now))
            });
            if let Some(proxy_host) = chosen {
                return (
                    format!("{proxy_host}/{rest}"),
                    Some((clean_orig.clone(), proxy_host)),
                );
            }
            return (trimmed.to_string(), None);
        }
    }
    (trimmed.to_string(), None)
}

/// Rewrite non-DockerHub container image references (`ghcr.io/...`, `mcr.microsoft.com/...`, etc.)
/// to CN prefix proxies when defined in `manifest.layers.containers`.
pub fn rewrite_container_image_for_cn(image: &str, manifest: &MirrorsManifest) -> String {
    rewrite_container_image_for_region_with_health(image, "china_mainland", manifest, None, &[]).0
}

/// Render a Podman-compatible `registries.conf` (v2 TOML) ordered by optional health telemetry.
pub fn render_podman_registries_conf_with_health(
    manifest: &MirrorsManifest,
    health: Option<&MirrorHealthState>,
) -> String {
    let now = current_unix_secs();
    let mut cn_mirrors_raw: Vec<String> = Vec::new();
    for raw in &manifest.layers.containers.registries_cn {
        if let Some(host) = normalize_registry_host(raw)
            && !cn_mirrors_raw.contains(&host)
        {
            cn_mirrors_raw.push(host);
        }
    }
    let cn_mirrors = if let Some(h) = health {
        order_candidates_by_health(&cn_mirrors_raw, h, now)
    } else {
        cn_mirrors_raw
    };

    let mut prefix_mirrors: BTreeMap<String, Vec<String>> = collect_prefix_candidates(manifest);
    if let Some(h) = health {
        for mirrors in prefix_mirrors.values_mut() {
            *mirrors = order_candidates_by_health(mirrors, h, now);
        }
    }
    if cn_mirrors.is_empty() && prefix_mirrors.is_empty() {
        return String::new();
    }

    let mut officials: Vec<String> = Vec::new();
    for raw in &manifest.layers.containers.registries_official {
        if let Some(host) = normalize_registry_host(raw)
            && !officials.contains(&host)
        {
            officials.push(host);
        }
    }
    if officials.is_empty() {
        officials.push("docker.io".to_string());
    }

    let search_list = officials
        .iter()
        .map(|h| toml_quote_str(h))
        .collect::<Vec<_>>()
        .join(", ");

    let mut out = String::new();
    out.push_str(MANAGED_REGISTRIES_MARKER);
    out.push('\n');
    out.push_str("# Auto-generated by wpmmcc-dev from registry/mirrors.json\n");
    out.push_str(&format!("unqualified-search-registries = [{search_list}]\n"));

    let mut emitted: Vec<String> = Vec::new();
    let emit_registry = |buf: &mut String, reg: &str, mirrors: &[String]| {
        if mirrors.is_empty() {
            return;
        }
        let quoted_reg = toml_quote_str(reg);
        buf.push_str(&format!(
            "\n[[registry]]\nprefix = {quoted_reg}\nlocation = {quoted_reg}\n"
        ));
        for mirror in mirrors {
            let quoted_mirror = toml_quote_str(mirror);
            buf.push_str(&format!(
                "\n[[registry.mirror]]\nlocation = {quoted_mirror}\n"
            ));
        }
    };

    for reg in &officials {
        let mirrors: Vec<String> = if reg == "docker.io" {
            cn_mirrors.clone()
        } else if let Some(proxies) = prefix_mirrors.get(reg) {
            proxies.clone()
        } else {
            continue;
        };
        emit_registry(&mut out, reg, &mirrors);
        emitted.push(reg.clone());
    }
    for (orig, proxies) in &prefix_mirrors {
        if !emitted.contains(orig) {
            emit_registry(&mut out, orig, proxies);
        }
    }

    out
}

/// Render a Podman-compatible `registries.conf` (v2 TOML) from `manifest.layers.containers`.
/// Returns an empty string if no container registry mirrors are configured.
pub fn render_podman_registries_conf(manifest: &MirrorsManifest) -> String {
    render_podman_registries_conf_with_health(manifest, None)
}

fn host_indicates_china_mainland_from(
    lang: Option<&str>,
    lc_all: Option<&str>,
    tz: Option<&str>,
) -> bool {
    let is_zh_cn = |v: Option<&str>| {
        v.map(str::trim)
            .is_some_and(|s| s.to_ascii_lowercase().starts_with("zh_cn"))
    };
    let is_shanghai = tz
        .map(str::trim)
        .is_some_and(|s| s.eq_ignore_ascii_case("Asia/Shanghai"));
    is_zh_cn(lang) || is_zh_cn(lc_all) || is_shanghai
}

fn host_indicates_china_mainland() -> bool {
    host_indicates_china_mainland_from(
        std::env::var("LANG").ok().as_deref(),
        std::env::var("LC_ALL").ok().as_deref(),
        std::env::var("TZ").ok().as_deref(),
    )
}

/// Normalize mirror region preset string into canonical `"auto" | "china_mainland" | "ap_east" | "eu_west" | "na_global" | "global"`.
pub fn normalize_mirror_preset(raw: &str) -> &'static str {
    match raw.trim().to_ascii_lowercase().as_str() {
        "china_mainland" | "cn" => "china_mainland",
        "ap_east" | "asia" | "apac" => "ap_east",
        "eu_west" | "eu" | "europe" => "eu_west",
        "na_global" | "na" | "us" | "north_america" => "na_global",
        "global" | "official" => "global",
        _ => "auto",
    }
}

/// Resolve the active canonical region (`china_mainland | ap_east | eu_west | na_global`) and
/// detection source (`manual_preset | network_probe | locale_timezone`) using persisted health telemetry.
pub fn resolve_effective_region_with_source(
    region_preset: &str,
    override_path: Option<&Path>,
) -> (String, &'static str) {
    match normalize_mirror_preset(region_preset) {
        "china_mainland" => ("china_mainland".to_string(), "manual_preset"),
        "ap_east" => ("ap_east".to_string(), "manual_preset"),
        "eu_west" => ("eu_west".to_string(), "manual_preset"),
        "na_global" | "global" => ("na_global".to_string(), "manual_preset"),
        _ => {
            let health_path = mirror_health_path_from_override(override_path);
            let health = load_mirror_health(health_path.as_deref());
            let now = current_unix_secs();
            if let (Some(region), Some(at)) = (
                health.auto_detected_region.as_deref(),
                health.auto_detected_at_unix,
            ) && CANONICAL_MIRROR_REGIONS.contains(&region)
                && now.saturating_sub(at) <= AUTO_REGION_TTL_SECS
            {
                return (region.to_string(), "network_probe");
            }
            if host_indicates_china_mainland() {
                ("china_mainland".to_string(), "locale_timezone")
            } else {
                ("na_global".to_string(), "locale_timezone")
            }
        }
    }
}

/// Evaluate whether `region_preset` activates China Mainland mirror rules, factoring in `mirror-health.json`.
pub fn effective_is_china_mainland_with_override(
    region_preset: &str,
    override_path: Option<&Path>,
) -> bool {
    normalize_mirror_preset(region_preset) != "global"
        && resolve_effective_region_with_source(region_preset, override_path).0 == "china_mainland"
}

/// Evaluate whether `region_preset` activates China Mainland mirror rules on the current host.
pub fn effective_is_china_mainland(region_preset: &str) -> bool {
    effective_is_china_mainland_with_override(region_preset, None)
}

/// Build the full global routing matrix & circuit-breaker telemetry snapshot for CLI/Desktop/API.
pub fn build_mirror_route_status_report(
    region_preset: &str,
    override_path: Option<&Path>,
    probed: bool,
) -> MirrorRouteStatusReport {
    let norm_preset = normalize_mirror_preset(region_preset);
    let (effective_region, detection_source) =
        resolve_effective_region_with_source(norm_preset, override_path);
    let effective_cn = effective_region == "china_mainland" && norm_preset != "global";
    let health_path = mirror_health_path_from_override(override_path);
    let health = load_mirror_health(health_path.as_deref());
    let manifest = load_mirrors_manifest(override_path).ok();
    let now = current_unix_secs();

    let mut active_endpoints: BTreeMap<String, String> = BTreeMap::new();
    let mut candidate_pools: BTreeMap<String, Vec<String>> = BTreeMap::new();

    if let Some(ref mf) = manifest {
        let layer_key = if effective_cn { "cn" } else { "official" };
        if let Some(vars) = mf.layers.package_managers.get(layer_key) {
            for (env_key, url) in vars {
                if env_key.ends_with("_PROTOCOL") {
                    continue;
                }
                let pool = mf
                    .layers
                    .package_manager_candidates
                    .get(layer_key)
                    .and_then(|c| c.get(env_key))
                    .filter(|list| !list.is_empty())
                    .cloned()
                    .unwrap_or_else(|| vec![url.clone()]);
                let ordered = order_candidates_by_health(&pool, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert(format!("pm.{env_key}"), first.clone());
                }
                candidate_pools.insert(format!("pm.{env_key}"), ordered);
            }
        }
        if let Some(pm_cands) = mf.layers.package_manager_candidates.get(layer_key) {
            for (env_key, list) in pm_cands {
                let key = format!("pm.{env_key}");
                if !candidate_pools.contains_key(&key) && !list.is_empty() {
                    let ordered = order_candidates_by_health(list, &health, now);
                    if let Some(first) = ordered.first() {
                        active_endpoints.insert(key.clone(), first.clone());
                    }
                    candidate_pools.insert(key, ordered);
                }
            }
        }

        if let Some(models) = mf.layers.models.get(layer_key) {
            for (env_key, url) in models {
                active_endpoints.insert(format!("models.{env_key}"), url.clone());
                candidate_pools.insert(format!("models.{env_key}"), vec![url.clone()]);
            }
        }

        if let Some(reg_prof) = mf.regions.get(&effective_region) {
            if !reg_prof.apt_mirrors.is_empty() {
                let ordered = order_candidates_by_health(&reg_prof.apt_mirrors, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert("os.apt".to_string(), first.clone());
                }
                candidate_pools.insert("os.apt".to_string(), ordered);
            }
            if !reg_prof.alpine_mirrors.is_empty() {
                let ordered = order_candidates_by_health(&reg_prof.alpine_mirrors, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert("os.alpine".to_string(), first.clone());
                }
                candidate_pools.insert("os.alpine".to_string(), ordered);
            }
            if !reg_prof.container_registries.is_empty() {
                let ordered =
                    order_candidates_by_health(&reg_prof.container_registries, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert("containers.registry".to_string(), first.clone());
                }
                candidate_pools.insert("containers.registry".to_string(), ordered);
            }
            if !reg_prof.github_release_proxies.is_empty() {
                let ordered =
                    order_candidates_by_health(&reg_prof.github_release_proxies, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert("binaries.gh_proxy".to_string(), first.clone());
                }
                candidate_pools.insert("binaries.gh_proxy".to_string(), ordered);
            }
        }
        if effective_cn {
            for (orig, proxies) in collect_prefix_candidates(mf) {
                let ordered = order_candidates_by_health(&proxies, &health, now);
                if let Some(first) = ordered.first() {
                    active_endpoints.insert(format!("containers.prefix.{orig}"), first.clone());
                }
                candidate_pools.insert(format!("containers.prefix.{orig}"), ordered);
            }
        }
    }

    let endpoint_health: Vec<MirrorEndpointHealthDto> = health
        .endpoints
        .iter()
        .map(|(url, ep)| {
            let remaining = ep
                .cooldown_until_unix
                .filter(|&until| until > now)
                .map(|until| (until - now) as u32);
            let status = if remaining.is_some() {
                "tripped"
            } else if ep.consecutive_failures > 0 {
                "degraded"
            } else if ep.ewma_latency_ms.is_some() {
                "healthy"
            } else {
                "unknown"
            };
            MirrorEndpointHealthDto {
                url: url.clone(),
                layer: ep.layer.clone(),
                region: ep.region.clone(),
                status: status.to_string(),
                ewma_latency_ms: ep.ewma_latency_ms,
                consecutive_failures: ep.consecutive_failures,
                cooldown_remaining_secs: remaining,
                last_error: ep.last_error.clone(),
                updated_at: (ep.updated_at_unix > 0).then(|| ep.updated_at_unix.to_string()),
            }
        })
        .collect();

    let mut available_regions: Vec<String> = manifest
        .as_ref()
        .map(|m| m.regions.keys().cloned().collect())
        .unwrap_or_default();
    if available_regions.is_empty() {
        available_regions = CANONICAL_MIRROR_REGIONS
            .iter()
            .map(|r| (*r).to_string())
            .collect();
    }

    let providers = manifest
        .as_ref()
        .map(|mf| smart_resolver::summarize_providers(mf, &health, now))
        .unwrap_or_default();

    MirrorRouteStatusReport {
        preset: norm_preset.to_string(),
        effective_region,
        detection_source: detection_source.to_string(),
        effective_china_mainland: effective_cn,
        active_endpoints,
        candidate_pools,
        endpoint_health,
        available_regions,
        providers,
        probed,
        updated_at: health.auto_detected_at_unix.map(|ts| ts.to_string()),
    }
}

fn user_home_dir() -> Option<PathBuf> {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
}

#[cfg(test)]
fn ensure_podman_registries_conf_with_context(
    runtimes_dir: &Path,
    region_preset: &str,
    host_is_cn: bool,
    env_override: Option<&OsStr>,
    home_dir: Option<&Path>,
) -> Option<PathBuf> {
    ensure_podman_registries_conf_with_context_and_override(
        runtimes_dir,
        region_preset,
        host_is_cn,
        env_override,
        home_dir,
        None,
    )
}

fn ensure_podman_registries_conf_with_context_and_override(
    runtimes_dir: &Path,
    region_preset: &str,
    host_is_cn: bool,
    env_override: Option<&OsStr>,
    home_dir: Option<&Path>,
    override_path: Option<&Path>,
) -> Option<PathBuf> {
    let conf_path = runtimes_dir.join("containers").join("registries.conf");
    let health_path = mirror_health_path_from_override(override_path);
    let health = load_mirror_health(health_path.as_deref());
    let now = current_unix_secs();

    match normalize_mirror_preset(region_preset) {
        "china_mainland" => {}
        "auto" => {
            let effective_cn = if override_path.is_some()
                && let (Some(region), Some(at)) = (
                    health.auto_detected_region.as_deref(),
                    health.auto_detected_at_unix,
                )
                && CANONICAL_MIRROR_REGIONS.contains(&region)
                && now.saturating_sub(at) <= AUTO_REGION_TTL_SECS
            {
                region == "china_mainland"
            } else {
                host_is_cn
            };
            if !effective_cn {
                return None;
            }
            if env_override.is_some() {
                return None;
            }
            if home_dir
                .is_some_and(|h| h.join(".config").join("containers").join("registries.conf").is_file())
            {
                return None;
            }
            if conf_path.is_file() {
                let existing = fs::read_to_string(&conf_path).unwrap_or_default();
                if !existing.contains(MANAGED_REGISTRIES_MARKER) {
                    return None;
                }
            }
        }
        _ => return None,
    }

    let manifest = load_mirrors_manifest(override_path).ok()?;
    let rendered = render_podman_registries_conf_with_health(
        &manifest,
        health_path.as_ref().map(|_| &health),
    );
    if rendered.trim().is_empty() {
        return None;
    }

    if fs::read_to_string(&conf_path).ok().as_deref() != Some(rendered.as_str()) {
        write_file_atomic(&conf_path, rendered.as_bytes()).ok()?;
    }
    Some(conf_path)
}

/// Ensure `<runtimes_dir>/containers/registries.conf` exists for `"cn"` / `"china_mainland"`,
/// or `"auto"` only when host locale/timezone indicates China mainland (`zh_CN` or `Asia/Shanghai`)
/// and the user has not configured their own `CONTAINERS_REGISTRIES_CONF`,
/// `~/.config/containers/registries.conf`, or unmanaged custom `registries.conf`.
pub fn ensure_podman_registries_conf(runtimes_dir: &Path, region_preset: &str) -> Option<PathBuf> {
    ensure_podman_registries_conf_with_override(runtimes_dir, region_preset, None)
}

/// Same as `ensure_podman_registries_conf`, reading a hot-updated `registry/mirrors.json` override when present.
pub fn ensure_podman_registries_conf_with_override(
    runtimes_dir: &Path,
    region_preset: &str,
    override_path: Option<&Path>,
) -> Option<PathBuf> {
    let env_override = std::env::var_os("CONTAINERS_REGISTRIES_CONF");
    let home = user_home_dir();
    ensure_podman_registries_conf_with_context_and_override(
        runtimes_dir,
        region_preset,
        host_indicates_china_mainland(),
        env_override.as_deref(),
        home.as_deref(),
        override_path,
    )
}

/// Build non-polluting in-memory environment overrides (`PATH`, `NO_PROXY`, and package mirrors).
pub fn build_scoped_env(
    runtimes_dir: &Path,
    bin_dir: &Path,
    region_preset: &str,
) -> BTreeMap<String, String> {
    build_scoped_env_with_override(runtimes_dir, bin_dir, region_preset, None)
}

/// Build non-polluting in-memory environment overrides using an optional hot-updated `registry/mirrors.json` path.
pub fn build_scoped_env_with_override(
    runtimes_dir: &Path,
    bin_dir: &Path,
    region_preset: &str,
    override_path: Option<&Path>,
) -> BTreeMap<String, String> {
    build_scoped_env_with_hardware(runtimes_dir, bin_dir, region_preset, override_path, None)
}

/// Same as `build_scoped_env_with_override`, also applying optional host GPU/CUDA wheel variant hints
/// (`"cpu" | "cu118" | "cu121" | "cu124" | "cu126"`).
pub fn build_scoped_env_with_hardware(
    runtimes_dir: &Path,
    bin_dir: &Path,
    region_preset: &str,
    override_path: Option<&Path>,
    cuda_hint: Option<&str>,
) -> BTreeMap<String, String> {
    let mut env_map = BTreeMap::new();
    let mut path_entries: Vec<PathBuf> = vec![bin_dir.to_path_buf()];

    if let Ok(tools) = fs::read_dir(runtimes_dir) {
        for tool_entry in tools.flatten() {
            let t_path = tool_entry.path();
            if t_path.is_dir() {
                path_entries.push(t_path.clone());
                let sub_bin = t_path.join("bin");
                if sub_bin.is_dir() {
                    path_entries.push(sub_bin);
                }
                if let Ok(vers) = fs::read_dir(&t_path) {
                    for ver_entry in vers.flatten() {
                        let v_path = ver_entry.path();
                        if v_path.is_dir() {
                            let v_bin = v_path.join("bin");
                            if v_bin.is_dir() {
                                path_entries.push(v_bin);
                            } else {
                                path_entries.push(v_path);
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(existing) = std::env::var_os("PATH") {
        path_entries.extend(std::env::split_paths(&existing));
    }
    if let Ok(joined) = std::env::join_paths(path_entries) {
        env_map.insert("PATH".to_string(), joined.to_string_lossy().to_string());
    }

    env_map.insert(
        "NO_PROXY".to_string(),
        "127.0.0.1,localhost,*.localhost,host.docker.internal".to_string(),
    );
    env_map.insert(
        "no_proxy".to_string(),
        "127.0.0.1,localhost,*.localhost,host.docker.internal".to_string(),
    );
    env_map.insert(
        "WPMMCC_RUNTIMES_DIR".to_string(),
        runtimes_dir.to_string_lossy().to_string(),
    );
    env_map.insert(
        "WPMMCC_BIN_DIR".to_string(),
        bin_dir.to_string_lossy().to_string(),
    );
    env_map.insert(
        "UV_PYTHON_INSTALL_DIR".to_string(),
        runtimes_dir.join("uv-python").to_string_lossy().to_string(),
    );
    env_map.insert(
        "UV_CACHE_DIR".to_string(),
        runtimes_dir.join("uv-cache").to_string_lossy().to_string(),
    );
    env_map.insert(
        "MISE_DATA_DIR".to_string(),
        runtimes_dir.join("mise").to_string_lossy().to_string(),
    );
    let pixi_home = runtimes_dir.join("pixi");
    env_map.insert(
        "PIXI_HOME".to_string(),
        pixi_home.to_string_lossy().to_string(),
    );

    let normalized_preset = normalize_mirror_preset(region_preset);
    let (effective_region, _) = resolve_effective_region_with_source(normalized_preset, override_path);
    let health_path = mirror_health_path_from_override(override_path);
    let health = load_mirror_health(health_path.as_deref());
    let now = current_unix_secs();

    env_map.insert(
        "WPMMCC_MIRROR_PRESET".to_string(),
        normalized_preset.to_string(),
    );
    env_map.insert(
        "WPMMCC_EFFECTIVE_REGION".to_string(),
        effective_region.clone(),
    );
    if let Some(p) = override_path.filter(|p| p.is_file()) {
        env_map.insert(
            "WPMMCC_MIRRORS_MANIFEST_PATH".to_string(),
            p.to_string_lossy().to_string(),
        );
    }
    if let Some(ref hp) = health_path {
        env_map.insert(
            "WPMMCC_MIRROR_HEALTH_PATH".to_string(),
            hp.to_string_lossy().to_string(),
        );
    }

    let use_cn = effective_region == "china_mainland" && normalized_preset != "global";
    let layer_key = if use_cn { "cn" } else { "official" };
    let pixi_conf_path = pixi_home.join("config.toml");
    let conda_home = runtimes_dir.join("conda");
    let conda_conf_path = conda_home.join("condarc");
    let r_home = runtimes_dir.join("r");
    let r_profile_path = r_home.join("Rprofile.site");
    let composer_home = runtimes_dir.join("composer");
    let composer_conf_path = composer_home.join("config.json");
    let maven_settings_path = runtimes_dir.join("maven").join("settings.xml");
    let gradle_home = runtimes_dir.join("gradle");
    let gradle_init_path = gradle_home.join("init.d").join("wpmmcc-mirrors.gradle");
    let nuget_home = runtimes_dir.join("nuget");
    let nuget_conf_path = nuget_home.join("NuGet.Config");

    let mut pixi_conda_mirror: Option<String> = None;
    let mut pixi_pypi_mirror: Option<String> = None;
    let mut conda_main_mirror: Option<String> = None;
    let mut conda_forge_mirror: Option<String> = None;
    let mut conda_pytorch_mirror: Option<String> = None;
    let mut conda_bioconda_mirror: Option<String> = None;
    let mut cran_mirror: Option<String> = None;
    let mut bioconductor_mirror: Option<String> = None;
    let mut composer_mirror: Option<String> = None;
    let mut maven_mirror: Option<String> = None;
    let mut gradle_mirror: Option<String> = None;
    let mut android_google_mirror: Option<String> = None;
    let mut gradle_plugin_mirror: Option<String> = None;
    let mut nuget_mirror: Option<String> = None;

    if let Ok(manifest) = load_mirrors_manifest(override_path) {
        let mut merged_pm: BTreeMap<String, String> = manifest
            .layers
            .package_managers
            .get(layer_key)
            .cloned()
            .unwrap_or_default();
        if let Some(cands_map) = manifest.layers.package_manager_candidates.get(layer_key) {
            for (k, cands) in cands_map {
                if let Some(best) = select_best_healthy_candidate(cands, &health, now) {
                    merged_pm.insert(k.clone(), best);
                }
            }
        }
        for (k, v) in &merged_pm {
            match k.as_str() {
                "PIXI_CONDA_FORGE_MIRROR" => pixi_conda_mirror = Some(v.clone()),
                "PIXI_PYPI_MIRROR" => pixi_pypi_mirror = Some(v.clone()),
                "CONDA_MAIN_MIRROR" => conda_main_mirror = Some(v.clone()),
                "CONDA_FORGE_MIRROR" => conda_forge_mirror = Some(v.clone()),
                "CONDA_PYTORCH_MIRROR" => conda_pytorch_mirror = Some(v.clone()),
                "CONDA_BIOCONDA_MIRROR" => conda_bioconda_mirror = Some(v.clone()),
                _ => {
                    match k.as_str() {
                        "COMPOSER_MIRROR_URL" => composer_mirror = Some(v.clone()),
                        "MAVEN_MIRROR_URL" => maven_mirror = Some(v.clone()),
                        "GRADLE_MIRROR_URL" => gradle_mirror = Some(v.clone()),
                        "ANDROID_MAVEN_GOOGLE_URL" => android_google_mirror = Some(v.clone()),
                        "GRADLE_PLUGIN_MIRROR_URL" => gradle_plugin_mirror = Some(v.clone()),
                        "NUGET_MIRROR_URL" => nuget_mirror = Some(v.clone()),
                        "CRAN_MIRROR_URL" => cran_mirror = Some(v.clone()),
                        "BIOCONDUCTOR_MIRROR_URL" => bioconductor_mirror = Some(v.clone()),
                        _ => {}
                    }
                    env_map.insert(k.clone(), v.clone());
                }
            }
        }
        if let Some(tag) = cuda_hint.map(str::trim).filter(|s| !s.is_empty()) {
            let ordered_torch = smart_resolver::select_pytorch_wheel_candidates(
                &manifest,
                &effective_region,
                normalized_preset,
                tag,
                &health,
            );
            if let Some(best_torch) = ordered_torch.first() {
                env_map.insert("TORCH_CUDA_INDEX_URL".to_string(), best_torch.clone());
            }
        }
        if let Some(model_vars) = manifest.layers.models.get(layer_key) {
            for (k, v) in model_vars {
                env_map.insert(k.clone(), v.clone());
            }
        }
        if let Some((apt, alpine)) =
            select_os_build_mirrors(&manifest, &effective_region, normalized_preset, &health)
        {
            env_map.insert("WPMMCC_APT_MIRROR".to_string(), apt);
            env_map.insert("WPMMCC_ALPINE_MIRROR".to_string(), alpine);
        }
        let (ubuntu_url, _) = smart_resolver::select_os_distro_mirrors(
            &manifest,
            &effective_region,
            normalized_preset,
            &health,
        );
        if let Some(ubuntu) = ubuntu_url {
            env_map.insert("WPMMCC_UBUNTU_MIRROR".to_string(), ubuntu);
        }
    }

    // Materialize native tool config files under `<runtimes_dir>` for CN mode (guarded by
    // `MANAGED_REGISTRIES_MARKER`) and clean up managed files when switching back to `global`.
    let pixi_desired = if use_cn && (pixi_conda_mirror.is_some() || pixi_pypi_mirror.is_some()) {
        let mut toml_out = format!("{MANAGED_REGISTRIES_MARKER}\n");
        if let Some(conda_mirror) = pixi_conda_mirror.as_deref() {
            let q = toml_quote_str(conda_mirror);
            toml_out.push_str(&format!(
                "[mirrors]\n\"https://conda.anaconda.org/conda-forge\" = [{q}]\n"
            ));
        }
        if let Some(pypi_mirror) = pixi_pypi_mirror.as_deref() {
            let q = toml_quote_str(pypi_mirror);
            toml_out.push_str(&format!("\n[pypi-config]\nindex-url = {q}\n"));
        }
        Some(toml_out)
    } else {
        None
    };
    let _ = sync_managed_text_file(
        &pixi_conf_path,
        MANAGED_REGISTRIES_MARKER,
        pixi_desired.as_deref(),
    );

    let conda_desired = if use_cn
        && (conda_main_mirror.is_some()
            || conda_forge_mirror.is_some()
            || conda_pytorch_mirror.is_some())
    {
        let mut yaml_out = format!(
            "# {MANAGED_REGISTRIES_MARKER}\nshow_channel_urls: true\ndefault_channels:\n"
        );
        if let Some(m) = conda_main_mirror.as_deref().filter(|u| is_safe_mirror_url(u)) {
            yaml_out.push_str(&format!("  - {}\n", m.trim()));
        }
        yaml_out.push_str("custom_channels:\n");
        if let Some(cf) = conda_forge_mirror.as_deref().filter(|u| is_safe_mirror_url(u)) {
            let parent = cf.trim().trim_end_matches('/').rsplit_once('/').map(|(p, _)| p).unwrap_or(cf.trim());
            yaml_out.push_str(&format!("  conda-forge: {parent}\n"));
        }
        if let Some(pt) = conda_pytorch_mirror.as_deref().filter(|u| is_safe_mirror_url(u)) {
            let parent = pt.trim().trim_end_matches('/').rsplit_once('/').map(|(p, _)| p).unwrap_or(pt.trim());
            yaml_out.push_str(&format!("  pytorch: {parent}\n"));
        }
        if let Some(bc) = conda_bioconda_mirror.as_deref().filter(|u| is_safe_mirror_url(u)) {
            let parent = bc.trim().trim_end_matches('/').rsplit_once('/').map(|(p, _)| p).unwrap_or(bc.trim());
            yaml_out.push_str(&format!("  bioconda: {parent}\n"));
        }
        Some(yaml_out)
    } else {
        None
    };
    if sync_managed_text_file(
        &conda_conf_path,
        MANAGED_REGISTRIES_MARKER,
        conda_desired.as_deref(),
    ) {
        env_map.insert(
            "CONDARC".to_string(),
            conda_conf_path.to_string_lossy().to_string(),
        );
    }

    let r_desired = if use_cn
        && let Some(ref c_url) = cran_mirror
        && is_safe_mirror_url(c_url)
    {
        let mut r_out = format!(
            "# {MANAGED_REGISTRIES_MARKER}\noptions(repos = c(CRAN = \"{}\"))\n",
            c_url.trim()
        );
        if let Some(ref b_url) = bioconductor_mirror
            && is_safe_mirror_url(b_url)
        {
            r_out.push_str(&format!("options(BioC_mirror = \"{}\")\n", b_url.trim()));
        }
        Some(r_out)
    } else {
        None
    };
    if sync_managed_text_file(
        &r_profile_path,
        MANAGED_REGISTRIES_MARKER,
        r_desired.as_deref(),
    ) {
        env_map.insert(
            "R_PROFILE_USER".to_string(),
            r_profile_path.to_string_lossy().to_string(),
        );
    }

    let composer_desired = if use_cn
        && let Some(ref cm_url) = composer_mirror
        && is_safe_mirror_url(cm_url)
    {
        serde_json::to_string_pretty(&serde_json::json!({
            "_wpmmcc_managed": MANAGED_REGISTRIES_MARKER,
            "repositories": [
                { "packagist.org": false },
                { "type": "composer", "url": cm_url.trim() }
            ]
        }))
        .ok()
        .map(|s| format!("{s}\n"))
    } else {
        None
    };
    if sync_managed_text_file(
        &composer_conf_path,
        MANAGED_REGISTRIES_MARKER,
        composer_desired.as_deref(),
    ) {
        env_map.insert(
            "COMPOSER_HOME".to_string(),
            composer_home.to_string_lossy().to_string(),
        );
    }

    let maven_desired = if use_cn
        && let Some(ref mv_url) = maven_mirror
        && is_safe_mirror_url(mv_url)
    {
        Some(format!(
            "<!-- {MANAGED_REGISTRIES_MARKER} -->\n\
<settings xmlns=\"http://maven.apache.org/SETTINGS/1.0.0\"\n\
          xmlns:xsi=\"http://www.w3.org/2001/XMLSchema-instance\"\n\
          xsi:schemaLocation=\"http://maven.apache.org/SETTINGS/1.0.0 https://maven.apache.org/xsd/settings-1.0.0.xsd\">\n\
  <mirrors>\n\
    <mirror>\n\
      <id>wpmmcc-cn</id>\n\
      <mirrorOf>*</mirrorOf>\n\
      <name>wpmmcc-dev CN Mirror</name>\n\
      <url>{}</url>\n\
    </mirror>\n\
  </mirrors>\n\
</settings>\n",
            mv_url.trim()
        ))
    } else {
        None
    };
    if sync_managed_text_file(
        &maven_settings_path,
        MANAGED_REGISTRIES_MARKER,
        maven_desired.as_deref(),
    ) {
        let s_str = maven_settings_path.to_string_lossy();
        let arg = if s_str.contains(' ') {
            format!("-s \"{}\"", s_str.replace('"', "\\\""))
        } else {
            format!("-s {s_str}")
        };
        env_map.insert("MAVEN_ARGS".to_string(), arg);
    }

    let gradle_desired = if use_cn
        && let Some(ref gr_url) = gradle_mirror
        && is_safe_mirror_url(gr_url)
    {
        let clean = gr_url.trim();
        let g_plugin = gradle_plugin_mirror
            .as_deref()
            .map(str::trim)
            .filter(|s| is_safe_mirror_url(s))
            .unwrap_or("https://maven.aliyun.com/repository/gradle-plugin");
        let a_google = android_google_mirror
            .as_deref()
            .map(str::trim)
            .filter(|s| is_safe_mirror_url(s))
            .unwrap_or("https://maven.aliyun.com/repository/google");
        Some(format!(
            "// {MANAGED_REGISTRIES_MARKER}\n\
gradle.beforeSettings {{ settings ->\n\
    settings.pluginManagement.repositories {{\n\
        maven {{ url = '{clean}' }}\n\
        maven {{ url = '{g_plugin}' }}\n\
        maven {{ url = '{a_google}' }}\n\
    }}\n\
}}\n\
allprojects {{\n\
    buildscript {{\n\
        repositories {{\n\
            maven {{ url = '{clean}' }}\n\
            maven {{ url = '{a_google}' }}\n\
        }}\n\
    }}\n\
    repositories {{\n\
        maven {{ url = '{clean}' }}\n\
        maven {{ url = '{a_google}' }}\n\
    }}\n\
}}\n"
        ))
    } else {
        None
    };
    if sync_managed_text_file(
        &gradle_init_path,
        MANAGED_REGISTRIES_MARKER,
        gradle_desired.as_deref(),
    ) {
        env_map.insert(
            "GRADLE_USER_HOME".to_string(),
            gradle_home.to_string_lossy().to_string(),
        );
    }

    let nuget_desired = if use_cn
        && let Some(ref ng_url) = nuget_mirror
        && is_safe_mirror_url(ng_url)
    {
        Some(format!(
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
<!-- {MANAGED_REGISTRIES_MARKER} -->\n\
<configuration>\n\
  <packageSources>\n\
    <clear />\n\
    <add key=\"wpmmcc-cn\" value=\"{}\" />\n\
    <add key=\"nuget.org\" value=\"https://api.nuget.org/v3/index.json\" />\n\
  </packageSources>\n\
</configuration>\n",
            ng_url.trim()
        ))
    } else {
        None
    };
    if sync_managed_text_file(
        &nuget_conf_path,
        MANAGED_REGISTRIES_MARKER,
        nuget_desired.as_deref(),
    ) {
        env_map.insert(
            "NUGET_PACKAGES".to_string(),
            nuget_home
                .join("packages")
                .to_string_lossy()
                .to_string(),
        );
        env_map.insert(
            "WPMMCC_NUGET_CONFIG_FILE".to_string(),
            nuget_conf_path.to_string_lossy().to_string(),
        );
    }

    if let Some(conf_path) =
        ensure_podman_registries_conf_with_override(runtimes_dir, region_preset, override_path)
    {
        env_map.insert(
            "CONTAINERS_REGISTRIES_CONF".to_string(),
            conf_path.to_string_lossy().to_string(),
        );
    }
    let _ = ensure_docker_daemon_mirrors_hint_with_override(runtimes_dir, region_preset, override_path);

    env_map
}

/// Return HTTPS registry mirror URLs derived from `registry/mirrors.json -> layers.containers`,
/// ordered by optional EWMA & circuit-breaker telemetry.
pub fn docker_registry_mirrors_urls_with_health(
    manifest: &MirrorsManifest,
    health: Option<&MirrorHealthState>,
) -> Vec<String> {
    let mut hosts = Vec::new();
    for raw in &manifest.layers.containers.registries_cn {
        if let Some(host) = normalize_registry_host(raw)
            && !hosts.contains(&host)
        {
            hosts.push(host);
        }
    }
    let ordered = if let Some(h) = health {
        order_candidates_by_health(&hosts, h, current_unix_secs())
    } else {
        hosts
    };
    let mut urls = Vec::with_capacity(ordered.len());
    for host in ordered {
        let full = if host.starts_with("http://") || host.starts_with("https://") {
            host
        } else {
            format!("https://{host}")
        };
        if !urls.contains(&full) {
            urls.push(full);
        }
    }
    urls
}

/// Return HTTPS registry mirror URLs derived from `registry/mirrors.json -> layers.containers`.
pub fn docker_registry_mirrors_urls(manifest: &MirrorsManifest) -> Vec<String> {
    docker_registry_mirrors_urls_with_health(manifest, None)
}

/// Render standard Docker Engine `daemon.json` (`registry-mirrors`) snippet ordered by health telemetry.
pub fn render_docker_daemon_json_with_health(
    manifest: &MirrorsManifest,
    health: Option<&MirrorHealthState>,
) -> String {
    let mirrors = docker_registry_mirrors_urls_with_health(manifest, health);
    if mirrors.is_empty() {
        return String::new();
    }
    serde_json::to_string_pretty(&serde_json::json!({
        "registry-mirrors": mirrors,
    }))
    .unwrap_or_default()
        + "\n"
}

/// Render standard Docker Engine `daemon.json` (`registry-mirrors`) snippet from `mirrors.json`.
pub fn render_docker_daemon_json(manifest: &MirrorsManifest) -> String {
    render_docker_daemon_json_with_health(manifest, None)
}

/// Persist `<runtimes_dir>/docker/daemon-mirrors.json` when preset is `"cn"` / `"china_mainland"`
/// or `"auto"` on a China mainland host (safe read-only template for Colima / WSL2 Docker CE setup).
pub fn ensure_docker_daemon_mirrors_hint(
    runtimes_dir: &Path,
    region_preset: &str,
) -> Option<PathBuf> {
    ensure_docker_daemon_mirrors_hint_with_override(runtimes_dir, region_preset, None)
}

/// Same as `ensure_docker_daemon_mirrors_hint`, reading an optional hot-updated `registry/mirrors.json`.
pub fn ensure_docker_daemon_mirrors_hint_with_override(
    runtimes_dir: &Path,
    region_preset: &str,
    override_path: Option<&Path>,
) -> Option<PathBuf> {
    if !effective_is_china_mainland_with_override(region_preset, override_path) {
        return None;
    }
    let manifest = load_mirrors_manifest(override_path).ok()?;
    let health_path = mirror_health_path_from_override(override_path);
    let health = load_mirror_health(health_path.as_deref());
    let rendered =
        render_docker_daemon_json_with_health(&manifest, health_path.as_ref().map(|_| &health));
    if rendered.trim().is_empty() {
        return None;
    }
    let dest = runtimes_dir.join("docker").join("daemon-mirrors.json");
    if fs::read_to_string(&dest).ok().as_deref() != Some(rendered.as_str()) {
        write_file_atomic(&dest, rendered.as_bytes()).ok()?;
    }
    Some(dest)
}

/// Resolve OS/arch platform tokens inside mirror download URLs.
pub fn resolve_catalog_url(template: &str) -> String {
    let os_tok = match std::env::consts::OS {
        "macos" => "darwin",
        other => other,
    };
    let arch_tok = match std::env::consts::ARCH {
        "x86_64" => "amd64",
        "aarch64" => "arm64",
        other => other,
    };
    let arch_triple = match (std::env::consts::OS, std::env::consts::ARCH) {
        ("macos", "aarch64") => "aarch64-apple-darwin",
        ("macos", "x86_64") => "x86_64-apple-darwin",
        ("linux", "aarch64") => "aarch64-unknown-linux-gnu",
        ("linux", "x86_64") => "x86_64-unknown-linux-gnu",
        ("windows", "aarch64") => "aarch64-pc-windows-msvc",
        ("windows", "x86_64") => "x86_64-pc-windows-msvc",
        (o, a) => return template.replace("{os}", o).replace("{arch}", a),
    };
    template
        .replace("{os}", os_tok)
        .replace("{arch}", arch_tok)
        .replace("{arch_triple}", arch_triple)
}

/// List supported managed runtimes together with managed/system paths, current-platform SHA256,
/// and verified platform artifact availability.
pub fn list_runtime_catalog(
    runtimes_dir: &Path,
    bin_dir: &Path,
    override_path: Option<&Path>,
) -> Vec<RuntimeCatalogEntry> {
    let Ok(manifest) = load_mirrors_manifest(override_path) else {
        return vec![];
    };
    manifest
        .catalog
        .into_iter()
        .map(|entry| {
            let platform_asset = entry.current_platform_asset().cloned();
            let exe = platform_asset
                .as_ref()
                .and_then(|p| p.executable.as_deref())
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string)
                .unwrap_or_else(|| exe_name(&entry.binary_name));
            let bin_candidate = bin_dir.join(&exe);
            let managed_version_dir = runtimes_dir.join(&entry.tool_id).join(&entry.version);
            let managed_path = if bin_candidate.is_file() {
                Some(bin_candidate.to_string_lossy().to_string())
            } else {
                find_executable_recursive(&managed_version_dir, &exe)
                    .map(|p| p.to_string_lossy().to_string())
            };
            let system_path = find_system_in_path(&exe).map(|p| p.to_string_lossy().to_string());
            let installed = managed_path.is_some() || system_path.is_some();

            let (archive_format, download_url_official, download_url_cn, expected_sha256) =
                if let Some(asset) = platform_asset {
                    let sha = is_valid_sha256_hex(&asset.sha256)
                        .then(|| asset.sha256.trim().to_ascii_lowercase());
                    let cn = asset
                        .effective_cn_urls()
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| asset.url.clone());
                    (asset.archive_format, asset.url, cn, sha)
                } else {
                    let cn_tpl = entry
                        .effective_cn_url_templates()
                        .into_iter()
                        .next()
                        .unwrap_or_else(|| entry.official.clone());
                    (
                        entry.archive_format.clone(),
                        resolve_catalog_url(&entry.official),
                        resolve_catalog_url(&cn_tpl),
                        None,
                    )
                };
            let platform_supported = expected_sha256.is_some();

            RuntimeCatalogEntry {
                tool_id: entry.tool_id,
                display_name: entry.display_name,
                version: entry.version,
                installed,
                managed_path,
                system_path,
                archive_format,
                download_url_official,
                download_url_cn,
                install_strategy: entry.install_strategy,
                expected_sha256,
                platform_supported,
            }
        })
        .collect()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct InstalledRuntimeReceipt {
    tool_id: String,
    version: String,
    platform: String,
    archive_sha256: String,
    binary_sha256: String,
    installed_at: String,
}

fn read_runtime_receipt(path: &Path) -> Option<InstalledRuntimeReceipt> {
    if !path.is_file() {
        return None;
    }
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

fn temp_sibling_path(dest: &Path) -> PathBuf {
    let fname = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("file");
    let tmp_name = format!(".{fname}.{}.tmp", uuid::Uuid::new_v4().simple());
    match dest.parent() {
        Some(parent) => parent.join(tmp_name),
        None => PathBuf::from(tmp_name),
    }
}

struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

struct TempDirGuard {
    path: PathBuf,
    armed: bool,
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_dir_all(&self.path);
        }
    }
}

fn write_file_atomic(dest: &Path, data: &[u8]) -> Result<(), RuntimeError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling_path(dest);
    let write_res = (|| -> Result<(), RuntimeError> {
        let mut f = File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(windows)]
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn copy_file_atomic(src: &Path, dest: &Path) -> Result<(), RuntimeError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling_path(dest);
    if let Err(err) = fs::copy(src, &tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    if let Err(err) = ensure_executable_perms(&tmp) {
        let _ = fs::remove_file(&tmp);
        return Err(err);
    }
    #[cfg(windows)]
    if dest.exists() {
        let _ = fs::remove_file(dest);
    }
    if let Err(err) = fs::rename(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(err.into());
    }
    Ok(())
}

fn utc_now_rfc3339() -> String {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3600;
    let min = (rem % 3600) / 60;
    let sec = rem % 60;

    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if m <= 2 { y + 1 } else { y };
    format!("{year:04}-{m:02}-{d:02}T{hour:02}:{min:02}:{sec:02}Z")
}

static IN_PROCESS_INSTALL_LOCKS: OnceLock<StdMutex<HashMap<PathBuf, Arc<tokio::sync::Mutex<()>>>>> =
    OnceLock::new();

struct InstallLockGuard {
    // Field drop order matters: release & close the OS file lock BEFORE releasing the in-process mutex.
    file: File,
    _in_proc_guard: tokio::sync::OwnedMutexGuard<()>,
}

impl Drop for InstallLockGuard {
    fn drop(&mut self) {
        let _ = self.file.unlock();
        // Never unlink the lockfile while/after held so concurrent processes always lock the same inode.
    }
}

#[cfg(test)]
fn parse_lock_pid_str(raw: &str) -> Option<u32> {
    raw.lines().find_map(|line| {
        line.trim()
            .strip_prefix("pid=")
            .and_then(|v| v.trim().parse::<u32>().ok())
    })
}

#[cfg(test)]
fn parse_lock_pid(lock_path: &Path) -> Option<u32> {
    let raw = fs::read_to_string(lock_path).ok()?;
    parse_lock_pid_str(&raw)
}

#[cfg(test)]
fn parse_lock_pid_from_file(file: &mut File) -> Option<u32> {
    use std::io::Read;
    let _ = file.seek(SeekFrom::Start(0));
    let mut raw = String::new();
    file.read_to_string(&mut raw).ok()?;
    parse_lock_pid_str(&raw)
}

fn in_process_lock_for_path(lock_path: &Path) -> Arc<tokio::sync::Mutex<()>> {
    let canonical_key = match (lock_path.parent(), lock_path.file_name()) {
        (Some(parent), Some(name)) => {
            let canon_parent = fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
            canon_parent.join(name)
        }
        _ => lock_path.to_path_buf(),
    };
    let map = IN_PROCESS_INSTALL_LOCKS.get_or_init(|| StdMutex::new(HashMap::new()));
    let mut guard = map.lock().unwrap_or_else(|e| e.into_inner());
    Arc::clone(
        guard
            .entry(canonical_key)
            .or_insert_with(|| Arc::new(tokio::sync::Mutex::new(()))),
    )
}

fn is_lock_contended_error(err: &std::io::Error) -> bool {
    err.kind() == std::io::ErrorKind::WouldBlock
        || err.raw_os_error() == fs2::lock_contended_error().raw_os_error()
}

fn open_install_lock_file_hygienic(lock_path: &Path) -> Result<File, RuntimeError> {
    match fs::symlink_metadata(lock_path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(RuntimeError::Manifest(format!(
                    "安装锁文件禁止为符号链接: {}",
                    lock_path.display()
                )));
            }
            if !meta.is_file() {
                return Err(RuntimeError::Manifest(format!(
                    "安装锁路径必须是普通文件: {}",
                    lock_path.display()
                )));
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(RuntimeError::Io(e)),
    }

    let mut opts = OpenOptions::new();
    opts.read(true).write(true).create(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
        #[cfg(target_os = "macos")]
        opts.custom_flags(0x0100); // O_NOFOLLOW
        #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
        opts.custom_flags(0o400000); // O_NOFOLLOW (0x20000)
        #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
        opts.custom_flags(0o100000); // O_NOFOLLOW (0x8000; 0x10000 on arm64 is O_DIRECT!)
    }

    let file = match opts.open(lock_path) {
        Ok(f) => f,
        Err(e) => {
            #[cfg(unix)]
            {
                let is_eloop = matches!(e.raw_os_error(), Some(40 | 62));
                if is_eloop {
                    return Err(RuntimeError::Manifest(format!(
                        "安装锁文件禁止为符号链接 (O_NOFOLLOW): {}",
                        lock_path.display()
                    )));
                }
            }
            return Err(RuntimeError::Io(e));
        }
    };

    let fd_meta = file.metadata()?;
    if !fd_meta.is_file() {
        return Err(RuntimeError::Manifest(format!(
            "安装锁文件不是普通文件: {}",
            lock_path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if fd_meta.nlink() != 1 {
            return Err(RuntimeError::Manifest(format!(
                "安装锁文件硬链接计数异常 (nlink={})，拒绝加锁: {}",
                fd_meta.nlink(),
                lock_path.display()
            )));
        }
        let path_meta = fs::symlink_metadata(lock_path)?;
        if path_meta.file_type().is_symlink()
            || path_meta.ino() != fd_meta.ino()
            || path_meta.dev() != fd_meta.dev()
        {
            return Err(RuntimeError::Manifest(format!(
                "安装锁文件 inode 校验不一致或疑似符号链接替换: {}",
                lock_path.display()
            )));
        }
    }

    Ok(file)
}

async fn acquire_install_lock(
    lock_path: &Path,
    wait_timeout: Duration,
) -> Result<InstallLockGuard, RuntimeError> {
    if let Some(parent) = lock_path.parent() {
        fs::create_dir_all(parent)?;
    }

    let deadline = Instant::now() + wait_timeout;
    let in_proc_mutex = in_process_lock_for_path(lock_path);
    let remaining = deadline.saturating_duration_since(Instant::now());
    let in_proc_guard = tokio::time::timeout(remaining, in_proc_mutex.lock_owned())
        .await
        .map_err(|_| {
            RuntimeError::Manifest(format!(
                "等待运行时安装锁超时（{}），请确认无其他安装任务占用",
                lock_path.display()
            ))
        })?;

    let mut file = open_install_lock_file_hygienic(lock_path)?;
    let mut backoff_ms = 15u64;

    loop {
        match file.try_lock_exclusive() {
            Ok(()) => {
                let _ = file.set_len(0);
                let _ = file.seek(SeekFrom::Start(0));
                let _ = write!(file, "pid={}\nts={}\n", std::process::id(), utc_now_rfc3339());
                let _ = file.flush();
                return Ok(InstallLockGuard {
                    file,
                    _in_proc_guard: in_proc_guard,
                });
            }
            Err(e) if is_lock_contended_error(&e) => {
                if Instant::now() >= deadline {
                    return Err(RuntimeError::Manifest(format!(
                        "等待运行时安装锁超时（{}），请确认无其他安装进程占用",
                        lock_path.display()
                    )));
                }
                let sleep_dur = Duration::from_millis(backoff_ms)
                    .min(deadline.saturating_duration_since(Instant::now()));
                tokio::time::sleep(sleep_dur).await;
                backoff_ms = (backoff_ms * 2).min(100);
            }
            Err(e) => return Err(RuntimeError::Io(e)),
        }
    }
}

fn order_binary_download_candidates(
    official: String,
    cn_urls: Vec<String>,
    prefer_official: bool,
    health: &MirrorHealthState,
    now_unix: u64,
) -> Vec<(String, String)> {
    let mut labeled: Vec<(String, String)> = Vec::with_capacity(cn_urls.len() + 1);
    if prefer_official {
        labeled.push(("official".to_string(), official));
        for (idx, cn_url) in cn_urls.into_iter().enumerate() {
            let label = if idx == 0 {
                "cn_mirror".to_string()
            } else {
                format!("cn_mirror_{}", idx + 1)
            };
            labeled.push((label, cn_url));
        }
    } else {
        for (idx, cn_url) in cn_urls.into_iter().enumerate() {
            let label = if idx == 0 {
                "cn_mirror".to_string()
            } else {
                format!("cn_mirror_{}", idx + 1)
            };
            labeled.push((label, cn_url));
        }
        labeled.push(("official".to_string(), official));
    }
    let urls: Vec<String> = labeled.iter().map(|(_, u)| u.clone()).collect();
    order_candidates_by_health(&urls, health, now_unix)
        .into_iter()
        .filter_map(|u| labeled.iter().find(|(_, orig)| orig == &u).cloned())
        .collect()
}

fn unwrap_nested_runtime_root_if_bin(staging_dir: &Path, exe: &str) {
    if staging_dir.join("bin").join(exe).is_file() || staging_dir.join(exe).is_file() {
        return;
    }
    let Ok(entries) = fs::read_dir(staging_dir) else {
        return;
    };
    let children: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.file_name().and_then(|s| s.to_str()).is_some_and(|n| !n.starts_with('.')))
        .collect();
    if children.len() != 1 || !children[0].is_dir() {
        return;
    }
    let wrapper = &children[0];
    if !wrapper.join("bin").join(exe).is_file() && !wrapper.join(exe).is_file() {
        return;
    }
    if let Ok(inner) = fs::read_dir(wrapper) {
        for item in inner.flatten() {
            let src = item.path();
            if let Some(name) = src.file_name() {
                let dst = staging_dir.join(name);
                if !dst.exists() {
                    let _ = fs::rename(&src, &dst);
                }
            }
        }
    }
    let _ = fs::remove_dir_all(wrapper);
}

/// Install or import an isolated managed runtime into `<runtimes_dir>/<tool>/<version>/` and `<bin_dir>/`.
#[allow(clippy::too_many_arguments)]
pub async fn install_managed_runtime(
    tool_id: &str,
    runtimes_dir: &Path,
    bin_dir: &Path,
    preset: &str,
    source_url: Option<&str>,
    expected_sha256: Option<&str>,
    offline_archive: Option<&Path>,
    override_manifest: Option<&Path>,
) -> Result<RuntimeInstallReport, RuntimeError> {
    install_managed_runtime_with_version(
        tool_id,
        runtimes_dir,
        bin_dir,
        preset,
        source_url,
        expected_sha256,
        offline_archive,
        override_manifest,
        None,
    )
    .await
}

/// Same as `install_managed_runtime`, additionally allowing dynamic SemVer/prefix resolution
/// (such as `"20"` for `node` or `"1.23"` for `go`) with upstream `SHASUMS256`/JSON SHA256 verification.
#[allow(clippy::too_many_arguments)]
pub async fn install_managed_runtime_with_version(
    tool_id: &str,
    runtimes_dir: &Path,
    bin_dir: &Path,
    preset: &str,
    source_url: Option<&str>,
    expected_sha256: Option<&str>,
    offline_archive: Option<&Path>,
    override_manifest: Option<&Path>,
    requested_version: Option<&str>,
) -> Result<RuntimeInstallReport, RuntimeError> {
    let clean_tool = tool_id.trim().to_ascii_lowercase();
    let canonical_tool = match clean_tool.as_str() {
        "nodejs" => "node".to_string(),
        "golang" => "go".to_string(),
        other => other.to_string(),
    };
    let clean_req_ver = requested_version
        .map(str::trim)
        .filter(|s| !s.is_empty());
    let manifest = load_mirrors_manifest(override_manifest)?;
    let explicit_source = source_url.map(str::trim).filter(|s| !s.is_empty());

    let catalog_match = manifest
        .catalog
        .iter()
        .find(|e| e.tool_id == clean_tool || e.tool_id == canonical_tool)
        .cloned();

    let use_dynamic_lookup = offline_archive.is_none()
        && explicit_source.is_none()
        && match catalog_match.as_ref() {
            None => matches!(canonical_tool.as_str(), "node" | "go"),
            Some(entry) => clean_req_ver.is_some_and(|rv| !version_matches_constraint(&entry.version, rv)),
        };

    let (entry, dynamic_candidates, dynamic_sha) = if use_dynamic_lookup {
        let rep = smart_resolve_mirror_resource(&SmartResolveRequest {
            kind: "runtime".into(),
            query: canonical_tool.clone(),
            version: clean_req_ver.map(ToOwned::to_owned),
            preset: preset.to_string(),
            target_os: None,
            target_arch: None,
            cuda: None,
            override_path: override_manifest.map(Path::to_path_buf),
        })
        .await?;
        let Some(resolved_ver) = rep.resolved_version.clone().filter(|s| !s.is_empty()) else {
            return Err(RuntimeError::Manifest(format!(
                "未能解析 `{canonical_tool}` 可安装版本"
            )));
        };
        let urls: Vec<(String, String)> = rep
            .candidates
            .iter()
            .filter(|c| is_loopback_or_mirror_download(&c.url))
            .map(|c| (c.provider_id.clone(), c.url.clone()))
            .collect();
        if urls.is_empty() {
            return Err(RuntimeError::Manifest(format!(
                "未找到 `{canonical_tool}` 版本 `{resolved_ver}` 的可用镜像下载地址"
            )));
        }
        let binary_name = canonical_tool.as_str();
        let archive_format = if cfg!(target_os = "windows") {
            "zip"
        } else {
            "tar.gz"
        };
        let synth = CatalogRuntimeEntry {
            tool_id: canonical_tool.clone(),
            display_name: canonical_tool.clone(),
            version: resolved_ver,
            binary_name: binary_name.to_string(),
            archive_format: archive_format.to_string(),
            install_strategy: "managed_archive".to_string(),
            install_kind: Some("managed_archive".to_string()),
            official: urls[0].1.clone(),
            cn_mirror: urls[0].1.clone(),
            cn_mirrors: urls.iter().map(|(_, u)| u.clone()).collect(),
            platforms: BTreeMap::new(),
        };
        (synth, Some(urls), rep.sha256)
    } else {
        let entry = catalog_match
            .ok_or_else(|| RuntimeError::Manifest(format!("未知的托管运行时工具: {tool_id}")))?;
        (entry, None, None)
    };

    if entry.effective_install_kind() == "guided_system_pkg"
        && offline_archive.is_none()
        && explicit_source.is_none()
    {
        return Err(RuntimeError::Manifest(format!(
            "`{}` 属于系统级安装包 (guided_system_pkg)，请使用官方系统安装引导完成安装：{}",
            entry.tool_id, entry.official
        )));
    }

    let lock_path = runtimes_dir.join(&entry.tool_id).join(".install.lock");
    let _install_lock = acquire_install_lock(&lock_path, Duration::from_secs(30)).await?;

    let platform_asset = entry.current_platform_asset().cloned();
    let exe = platform_asset
        .as_ref()
        .and_then(|p| p.executable.as_deref())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .unwrap_or_else(|| exe_name(&entry.binary_name));
    let version_dir = runtimes_dir.join(&entry.tool_id).join(&entry.version);
    let target_bin = bin_dir.join(&exe);
    let receipt_path = runtimes_dir.join(&entry.tool_id).join("installed-receipt.json");
    let platform_key = current_platform_key();

    let expected_archive_sha = expected_sha256
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or(dynamic_sha)
        .or_else(|| {
            platform_asset
                .as_ref()
                .map(|p| p.sha256.trim().to_string())
                .filter(|s| !s.is_empty())
        })
        .filter(|s| is_valid_sha256_hex(s));

    if offline_archive.is_none()
        && explicit_source.is_none()
        && target_bin.is_file()
        && let Some(ref expected_sha) = expected_archive_sha
        && let Some(receipt) = read_runtime_receipt(&receipt_path)
        && receipt.tool_id == entry.tool_id
        && receipt.version == entry.version
        && receipt.platform == platform_key
        && receipt.archive_sha256.eq_ignore_ascii_case(expected_sha)
    {
        let actual_bin_sha = sha256_file(&target_bin)?;
        if actual_bin_sha.eq_ignore_ascii_case(&receipt.binary_sha256)
            && ensure_cached_bin_executable(&target_bin)?
        {
            let len = fs::metadata(&target_bin)?.len().min(u32::MAX as u64) as u32;
            return Ok(RuntimeInstallReport {
                tool_id: entry.tool_id,
                version: entry.version,
                source_url: "local-cache".to_string(),
                installed_path: target_bin.to_string_lossy().to_string(),
                sha256: actual_bin_sha,
                bytes_written: len,
                reused_existing: true,
            });
        }
    }

    fs::create_dir_all(&version_dir)?;
    fs::create_dir_all(bin_dir)?;

    let (used_source, archive_path, archive_sha) = if let Some(local_pkg) = offline_archive {
        if !local_pkg.is_file() {
            return Err(RuntimeError::Manifest(format!(
                "离线安装包不存在: {}",
                local_pkg.display()
            )));
        }
        let sha = sha256_file(local_pkg)?;
        if let Some(exp) = expected_sha256.map(str::trim).filter(|s| !s.is_empty())
            && !sha.eq_ignore_ascii_case(exp)
        {
            return Err(RuntimeError::ChecksumMismatch {
                expected: exp.to_lowercase(),
                actual: sha,
            });
        }
        (
            local_pkg.to_string_lossy().to_string(),
            local_pkg.to_path_buf(),
            sha,
        )
    } else {
        let Some(effective_sha) = expected_archive_sha else {
            return Err(RuntimeError::Manifest(
                "缺少可信 SHA256 校验值，拒绝无校验下载".to_string(),
            ));
        };

        let (effective_region, _) = resolve_effective_region_with_source(preset, override_manifest);
        let prefer_official =
            normalize_mirror_preset(preset) == "global" || effective_region != "china_mainland";
        let health_path = mirror_health_path_from_override(override_manifest);
        let health = load_mirror_health(health_path.as_deref());
        let now_unix = current_unix_secs();

        let candidates: Vec<(String, String)> = if let Some(explicit) = explicit_source {
            vec![("explicit".to_string(), explicit.to_string())]
        } else if let Some(dyn_list) = dynamic_candidates {
            dyn_list
        } else if let Some(ref asset) = platform_asset {
            order_binary_download_candidates(
                asset.url.trim().to_string(),
                asset.effective_cn_urls(),
                prefer_official,
                &health,
                now_unix,
            )
        } else {
            let official = resolve_catalog_url(&entry.official);
            let cn_urls: Vec<String> = entry
                .effective_cn_url_templates()
                .into_iter()
                .map(|tpl| resolve_catalog_url(&tpl))
                .collect();
            order_binary_download_candidates(official, cn_urls, prefer_official, &health, now_unix)
        };

        let mut attempt_urls: Vec<String> = Vec::with_capacity(candidates.len());
        if candidates.len() > 1 {
            let race = race_mirrors(preset, &candidates, 2000).await;
            if let Some(winner) = race.winner_url {
                attempt_urls.push(winner);
            }
        }
        for (_, url) in candidates {
            if !attempt_urls.contains(&url) {
                attempt_urls.push(url);
            }
        }

        let dl_dest = version_dir.join(format!("{}-{}.download", entry.tool_id, entry.version));
        let part_path = PathBuf::from(format!("{}.part", dl_dest.display()));
        let mut last_err: Option<RuntimeError> = None;
        let mut downloaded_from: Option<String> = None;

        for url in attempt_urls {
            let started = Instant::now();
            match download_verified_resumable(&url, &dl_dest, &effective_sha).await {
                Ok(_) => {
                    let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    record_mirror_outcome(
                        health_path.as_deref(),
                        &MirrorOutcome {
                            url: &url,
                            layer: "binaries",
                            region: &effective_region,
                            ok: true,
                            latency_ms: elapsed_ms,
                            error: None,
                        },
                    );
                    downloaded_from = Some(url);
                    break;
                }
                Err(err) => {
                    let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    let err_msg = err.to_string();
                    record_mirror_outcome(
                        health_path.as_deref(),
                        &MirrorOutcome {
                            url: &url,
                            layer: "binaries",
                            region: &effective_region,
                            ok: false,
                            latency_ms: elapsed_ms,
                            error: Some(&err_msg),
                        },
                    );
                    if matches!(
                        err,
                        RuntimeError::ChecksumMismatch { .. }
                            | RuntimeError::BadStatus(404 | 403 | 410)
                    ) {
                        let _ = fs::remove_file(&part_path);
                    }
                    let _ = fs::remove_file(&dl_dest);
                    last_err = Some(err);
                }
            }
        }

        let Some(chosen_url) = downloaded_from else {
            return Err(last_err.unwrap_or_else(|| {
                RuntimeError::Manifest("所有镜像源下载校验均失败".to_string())
            }));
        };
        let sha = sha256_file(&dl_dest)?;
        (chosen_url, dl_dest, sha)
    };

    let effective_format = platform_asset
        .as_ref()
        .map(|p| p.archive_format.as_str())
        .unwrap_or(entry.archive_format.as_str());

    let magic = read_magic_4(&archive_path);
    let is_zip_magic = magic == [0x50, 0x4b, 0x03, 0x04] || magic == [0x50, 0x4b, 0x05, 0x06];
    let is_gz_magic = magic[0] == 0x1f && magic[1] == 0x8b;

    let archive_name_lower = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_tgz = is_gz_magic
        || (!is_zip_magic
            && (archive_name_lower.ends_with(".tar.gz")
                || archive_name_lower.ends_with(".tgz")
                || (offline_archive.is_none()
                    && (effective_format == "tar.gz" || effective_format == "tgz"))));
    let is_zip = is_zip_magic
        || (!is_tgz
            && (archive_name_lower.ends_with(".zip")
                || (offline_archive.is_none() && effective_format == "zip")));

    // K07: Extract/stage strictly inside a fresh isolated staging directory with RAII cleanup,
    // and verify the executable ONLY inside staging so pre-existing stale binaries in `version_dir`
    // can NEVER be falsely picked up.
    let stage_parent = version_dir.parent().unwrap_or(runtimes_dir);
    fs::create_dir_all(stage_parent)?;
    let staging_dir = stage_parent.join(format!(".stage-{}", uuid::Uuid::new_v4().simple()));
    fs::create_dir_all(&staging_dir)?;
    let _stage_guard = TempDirGuard {
        path: staging_dir.clone(),
        armed: true,
    };

    if is_zip {
        import_offline_zip(&archive_path, &staging_dir, None)?;
    } else if is_tgz {
        import_offline_tar_gz(&archive_path, &staging_dir, None)?;
    } else {
        let staged_dest_exe = staging_dir.join(&exe);
        fs::copy(&archive_path, &staged_dest_exe)?;
    }

    let staged_exe = {
        unwrap_nested_runtime_root_if_bin(&staging_dir, &exe);
        find_executable_recursive(&staging_dir, &exe).ok_or_else(|| {
            RuntimeError::Manifest(format!(
                "离线/下载包校验失败：未在隔离暂存目录中找到可执行文件 `{exe}`"
            ))
        })?
    };
    ensure_executable_perms(&staged_exe)?;

    clean_stale_version_dir(&version_dir, &archive_path, &receipt_path)?;
    copy_dir_contents_recursive(&staging_dir, &version_dir, &archive_path)?;

    copy_file_atomic(&staged_exe, &target_bin)?;
    ensure_executable_perms(&target_bin)?;

    let installed_binary_sha = sha256_file(&target_bin)?;
    let receipt = InstalledRuntimeReceipt {
        tool_id: entry.tool_id.clone(),
        version: entry.version.clone(),
        platform: platform_key,
        archive_sha256: archive_sha.to_ascii_lowercase(),
        binary_sha256: installed_binary_sha.to_ascii_lowercase(),
        installed_at: utc_now_rfc3339(),
    };
    let receipt_bytes = serde_json::to_string_pretty(&receipt)
        .map_err(|e| RuntimeError::Manifest(format!("序列化安装凭据失败: {e}")))?
        + "\n";
    write_file_atomic(&receipt_path, receipt_bytes.as_bytes())?;

    let bytes_written = fs::metadata(&target_bin)?.len().min(u32::MAX as u64) as u32;
    Ok(RuntimeInstallReport {
        tool_id: entry.tool_id,
        version: entry.version,
        source_url: used_source,
        installed_path: target_bin.to_string_lossy().to_string(),
        sha256: archive_sha,
        bytes_written,
        reused_existing: false,
    })
}

/// Package in-memory `(safe_rel_path, bytes)` entries into a gzip-compressed `.tar.gz` file.
pub fn create_tar_gz_from_bytes(
    entries: &[(&str, &[u8])],
    output_path: &Path,
) -> Result<u32, RuntimeError> {
    if let Some(parent) = output_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = temp_sibling_path(output_path);
    let mut guard = TempFileGuard {
        path: tmp.clone(),
        armed: true,
    };
    {
        let enc = flate2::write::GzEncoder::new(
            File::create(&tmp)?,
            flate2::Compression::default(),
        );
        let mut builder = tar::Builder::new(enc);
        for (rel, data) in entries {
            let p = Path::new(rel);
            if p.is_absolute()
                || p.components()
                    .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
            {
                return Err(RuntimeError::UnsafeArchiveEntry(format!(
                    "打包诊断条目含不安全路径: {rel}"
                )));
            }
            let mut header = Header::new_gnu();
            header.set_size(data.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, rel, *data)?;
        }
        builder.into_inner()?.finish()?;
    }
    #[cfg(windows)]
    if output_path.exists() {
        let _ = fs::remove_file(output_path);
    }
    fs::rename(&tmp, output_path)?;
    guard.armed = false;
    Ok(fs::metadata(output_path)?.len().min(u32::MAX as u64) as u32)
}

fn read_magic_4(path: &Path) -> [u8; 4] {
    let mut buf = [0u8; 4];
    if let Ok(mut f) = File::open(path) {
        let _ = f.read(&mut buf);
    }
    buf
}

fn exe_name(base: &str) -> String {
    if cfg!(target_os = "windows") {
        format!("{base}.exe")
    } else {
        base.to_string()
    }
}

fn find_system_in_path(exe: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(exe);
        if candidate.is_file() {
            return Some(candidate);
        }
    }
    None
}

fn find_executable_recursive(root: &Path, exe: &str) -> Option<PathBuf> {
    if !root.is_dir() {
        return None;
    }
    let direct = root.join(exe);
    if direct.is_file() {
        return Some(direct);
    }
    if let Ok(entries) = fs::read_dir(root) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.is_dir()
                && let Some(found) = find_executable_recursive(&p, exe)
            {
                return Some(found);
            }
        }
    }
    None
}

fn copy_dir_contents_recursive(
    src_dir: &Path,
    dst_dir: &Path,
    preserve_archive: &Path,
) -> Result<(), RuntimeError> {
    fs::create_dir_all(dst_dir)?;
    let archive_canon =
        fs::canonicalize(preserve_archive).unwrap_or_else(|_| preserve_archive.to_path_buf());
    for entry in fs::read_dir(src_dir)? {
        let entry = entry?;
        let src_path = entry.path();
        let dst_path = dst_dir.join(entry.file_name());
        let ft = entry.file_type()?;
        if ft.is_dir() {
            copy_dir_contents_recursive(&src_path, &dst_path, preserve_archive)?;
        } else if ft.is_file() {
            let dst_canon = fs::canonicalize(&dst_path).unwrap_or_else(|_| dst_path.clone());
            if dst_path == preserve_archive || dst_canon == archive_canon {
                continue;
            }
            fs::copy(&src_path, &dst_path)?;
            #[cfg(unix)]
            {
                let perms = fs::metadata(&src_path)?.permissions();
                let _ = fs::set_permissions(&dst_path, perms);
            }
        }
    }
    Ok(())
}

fn clean_stale_version_dir(
    version_dir: &Path,
    archive_path: &Path,
    receipt_path: &Path,
) -> Result<(), RuntimeError> {
    if !version_dir.is_dir() {
        return Ok(());
    }
    let archive_canon = fs::canonicalize(archive_path).unwrap_or_else(|_| archive_path.to_path_buf());
    let receipt_canon = fs::canonicalize(receipt_path).unwrap_or_else(|_| receipt_path.to_path_buf());

    for entry in fs::read_dir(version_dir)? {
        let entry = entry?;
        let entry_path = entry.path();
        let entry_canon = fs::canonicalize(&entry_path).unwrap_or_else(|_| entry_path.clone());

        if entry_path == archive_path
            || entry_canon == archive_canon
            || archive_canon.starts_with(&entry_canon)
        {
            continue;
        }
        if entry_path == receipt_path
            || entry_canon == receipt_canon
            || receipt_canon.starts_with(&entry_canon)
        {
            continue;
        }
        if entry
            .file_name()
            .to_string_lossy()
            .to_ascii_lowercase()
            .ends_with(".part")
        {
            continue;
        }

        let ft = entry.file_type()?;
        if ft.is_dir() {
            fs::remove_dir_all(&entry_path)?;
        } else {
            fs::remove_file(&entry_path)?;
        }
    }
    Ok(())
}

fn ensure_cached_bin_executable(path: &Path) -> Result<bool, RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)?.permissions().mode();
        if mode & 0o111 == 0 {
            if ensure_executable_perms(path).is_err() {
                return Ok(false);
            }
            let updated_mode = fs::metadata(path)?.permissions().mode();
            return Ok(updated_mode & 0o111 != 0);
        }
    }
    let _ = path;
    Ok(true)
}

fn ensure_executable_perms(_path: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
}

fn is_loopback_or_mirror_download(url: &str) -> bool {
    is_loopback_or_https_mirror(url)
}

#[cfg(test)]
pub(crate) fn temp_dir(label: &str) -> PathBuf {
    let p = std::env::temp_dir().join(format!(
        "wpmmcc-rt-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    fs::create_dir_all(&p).unwrap();
    p
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::extract::State;
    use axum::http::{HeaderMap, StatusCode};
    use axum::response::Response;
    use axum::routing::{get, head};
    use axum::Router;
    use tar::Header;
    use flate2::Compression;
    use flate2::write::GzEncoder;

    fn temp_dir(label: &str) -> PathBuf {
        super::temp_dir(label)
    }

    async fn spawn_test_server(router: Router) -> String {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    #[tokio::test]
    async fn race_picks_fastest_reachable_mirror() {
        let app = Router::new()
            .route("/fast", head(|| async { StatusCode::OK }))
            .route(
                "/slow",
                head(|| async {
                    tokio::time::sleep(Duration::from_millis(600)).await;
                    StatusCode::OK
                }),
            )
            .route("/broken", head(|| async { StatusCode::INTERNAL_SERVER_ERROR }));
        let base = spawn_test_server(app).await;

        let res = race_mirrors(
            "auto",
            &[
                ("broken".into(), format!("{base}/broken")),
                ("slow".into(), format!("{base}/slow")),
                ("fast".into(), format!("{base}/fast")),
            ],
            2000,
        )
        .await;

        assert_eq!(res.winner_url.as_deref(), Some(format!("{base}/fast").as_str()));
        assert_eq!(res.tested.len(), 3);
    }

    #[tokio::test]
    async fn download_rejects_tampered_sha256_and_deletes_part() {
        let payload = b"tampered-binary-bytes";
        let app = Router::new().route("/bin", get(move || async move { payload.as_slice() }));
        let base = spawn_test_server(app).await;

        let dir = temp_dir("tamper");
        let dest = dir.join("tool.bin");
        let err = download_verified_resumable(
            &format!("{base}/bin"),
            &dest,
            "0000000000000000000000000000000000000000000000000000000000000000",
        )
        .await
        .unwrap_err();

        assert!(matches!(err, RuntimeError::ChecksumMismatch { .. }));
        assert!(!dest.exists());
        assert!(!PathBuf::from(format!("{}.part", dest.display())).exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn download_resumes_partial_file_via_range_header() {
        let full_payload: Vec<u8> = b"hello-resumable-wpmmcc-runtime-payload".to_vec();
        let expected_sha = {
            let mut hasher = Sha256::new();
            hasher.update(&full_payload);
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };

        let app = Router::new()
            .route(
                "/pkg",
                get(|State(data): State<Vec<u8>>, headers: HeaderMap| async move {
                    if let Some(range) = headers.get(RANGE).and_then(|v| v.to_str().ok())
                        && let Some(start_str) =
                            range.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-'))
                        && let Ok(start) = start_str.parse::<usize>()
                        && start < data.len()
                    {
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .body(Body::from(data[start..].to_vec()))
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from(data))
                        .unwrap()
                }),
            )
            .with_state(full_payload.clone());

        let base = spawn_test_server(app).await;
        let dir = temp_dir("resume");
        let dest = dir.join("pkg.tar.gz");
        let part = PathBuf::from(format!("{}.part", dest.display()));
        fs::write(&part, &full_payload[..10]).unwrap();

        let out = download_verified_resumable(&format!("{base}/pkg"), &dest, &expected_sha)
            .await
            .unwrap();
        assert_eq!(fs::read(&out).unwrap(), full_payload);
        assert!(!part.exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn offline_import_unpacks_valid_and_blocks_zip_slip() {
        let dir = temp_dir("offline");

        // 1. Valid archive
        let valid_tgz = dir.join("valid.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&valid_tgz).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let content = b"#!/bin/sh\necho ok\n";
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, "bin/mytool", &content[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let expected_sha = sha256_file(&valid_tgz).unwrap();
        let out_dir = dir.join("unpacked");
        let files = import_offline_tar_gz(&valid_tgz, &out_dir, Some(&expected_sha)).unwrap();
        assert_eq!(files, vec!["bin/mytool".to_string()]);
        assert!(out_dir.join("bin/mytool").is_file());

        // 2. Malicious Zip-Slip archive (`../escape.txt`)
        let evil_tgz = dir.join("evil.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&evil_tgz).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let content = b"pwned";
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            // Write raw path directly in tar header bytes to simulate malicious archive.
            header.as_gnu_mut().unwrap().name[..13].copy_from_slice(b"../escape.txt");
            header.set_cksum();
            builder.append(&header, &content[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let err = import_offline_tar_gz(&evil_tgz, &dir.join("evil_out"), None).unwrap_err();
        assert!(matches!(err, RuntimeError::UnsafeArchiveEntry(_)));
        assert!(!dir.join("escape.txt").exists());

        let _ = fs::remove_dir_all(dir);
    }

    fn build_test_zip(dest: &Path, files: &[(&str, &[u8])]) {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in files {
            let local_offset = out.len() as u32;
            let name_bytes = name.as_bytes();
            let crc = crc32_ieee(data);

            // Local file header (Stored = method 0)
            out.extend_from_slice(&ZIP_LOCAL_SIG);
            out.extend_from_slice(&20u16.to_le_bytes()); // version needed
            out.extend_from_slice(&0u16.to_le_bytes()); // flags
            out.extend_from_slice(&0u16.to_le_bytes()); // method Stored
            out.extend_from_slice(&0u16.to_le_bytes()); // mod time
            out.extend_from_slice(&0u16.to_le_bytes()); // mod date
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // extra len
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            // Central directory header
            central.extend_from_slice(&ZIP_CD_SIG);
            central.extend_from_slice(&((3u16 << 8) | 20u16).to_le_bytes()); // unix made by
            central.extend_from_slice(&20u16.to_le_bytes()); // version needed
            central.extend_from_slice(&0u16.to_le_bytes()); // flags
            central.extend_from_slice(&0u16.to_le_bytes()); // method Stored
            central.extend_from_slice(&0u16.to_le_bytes()); // mod time
            central.extend_from_slice(&0u16.to_le_bytes()); // mod date
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes()); // extra len
            central.extend_from_slice(&0u16.to_le_bytes()); // comment len
            central.extend_from_slice(&0u16.to_le_bytes()); // disk start
            central.extend_from_slice(&0u16.to_le_bytes()); // int attr
            central.extend_from_slice(&((0o100755u32) << 16).to_le_bytes()); // ext attr
            central.extend_from_slice(&local_offset.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_offset = out.len() as u32;
        let cd_size = central.len() as u32;
        out.extend_from_slice(&central);

        // EOCD
        out.extend_from_slice(&ZIP_EOCD_SIG);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&(files.len() as u16).to_le_bytes());
        out.extend_from_slice(&cd_size.to_le_bytes());
        out.extend_from_slice(&cd_offset.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        fs::write(dest, out).unwrap();
    }

    fn crc32_ieee(bytes: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFFu32;
        for &b in bytes {
            crc ^= b as u32;
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[tokio::test]
    async fn offline_zip_unpacks_valid_and_blocks_zip_slip_and_installs_by_magic() {
        let dir = temp_dir("zip");
        let exe = exe_name("uv");
        let valid_zip = dir.join("uv-win.zip");
        build_test_zip(&valid_zip, &[(exe.as_str(), b"uv-zip-binary-payload")]);
        let sha = sha256_file(&valid_zip).unwrap();

        let out = dir.join("zip_out");
        let entries = import_offline_zip(&valid_zip, &out, Some(&sha)).unwrap();
        assert_eq!(entries, vec![exe.clone()]);
        assert_eq!(fs::read(out.join(&exe)).unwrap(), b"uv-zip-binary-payload");

        let evil_zip = dir.join("evil.zip");
        build_test_zip(&evil_zip, &[("../evil.txt", b"escape")]);
        let err = import_offline_zip(&evil_zip, &dir.join("evil_out"), None).unwrap_err();
        assert!(matches!(err, RuntimeError::UnsafeArchiveEntry(_)));
        assert!(!dir.join("evil.txt").exists());

        // Even though mirrors.json marks uv as tar.gz by default, magic bytes dispatch .zip cleanly
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let installed = install_managed_runtime(
            "uv",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            Some(&sha),
            Some(&valid_zip),
            None,
        )
        .await
        .unwrap();
        assert!(PathBuf::from(&installed.installed_path).is_file());
        assert_eq!(
            fs::read(&installed.installed_path).unwrap(),
            b"uv-zip-binary-payload"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn catalog_lists_all_six_runtimes_and_detects_installed_managed_binary() {
        let dir = temp_dir("catalog");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_uv = bin_dir.join(exe_name("uv"));
        fs::write(&fake_uv, b"uv-bin").unwrap();

        let catalog = list_runtime_catalog(&runtimes_dir, &bin_dir, None);
        assert_eq!(catalog.len(), 9);
        assert!(catalog.iter().any(|c| c.tool_id == "docker"));
        assert!(catalog.iter().any(|c| c.tool_id == "docker-compose"));
        assert!(catalog.iter().any(|c| c.tool_id == "colima"));
        let uv = catalog.iter().find(|c| c.tool_id == "uv").unwrap();
        assert!(uv.installed);
        assert_eq!(
            uv.managed_path.as_deref(),
            Some(fake_uv.to_string_lossy().as_ref())
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn install_managed_runtime_from_mock_http_and_offline_tar_gz_places_executable_in_bin_dir() {
        let dir = temp_dir("install");
        let tgz_path = dir.join("caddy_pkg.tar.gz");
        let exe = exe_name("caddy");
        {
            let enc = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let content = b"#!/bin/sh\necho caddy\n";
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &exe, &content[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let pkg_bytes = fs::read(&tgz_path).unwrap();
        let pkg_sha = sha256_file(&tgz_path).unwrap();

        let app = Router::new().route(
            "/caddy.tar.gz",
            get(move || async move { pkg_bytes.clone() }),
        );
        let base = spawn_test_server(app).await;

        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let report = install_managed_runtime(
            "caddy",
            &runtimes_dir,
            &bin_dir,
            "auto",
            Some(&format!("{base}/caddy.tar.gz")),
            Some(&pkg_sha),
            None,
            None,
        )
        .await
        .unwrap();

        assert_eq!(report.tool_id, "caddy");
        assert_eq!(report.sha256, pkg_sha);
        assert!(!report.reused_existing);
        assert!(PathBuf::from(&report.installed_path).is_file());

        // Second offline import reuses safely and verifies SHA256
        let off = install_managed_runtime(
            "caddy",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            Some(&pkg_sha),
            Some(&tgz_path),
            None,
        )
        .await
        .unwrap();
        assert_eq!(off.sha256, pkg_sha);

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn embedded_mirrors_manifest_has_verified_per_platform_sha256_and_scoped_env_exports() {
        let manifest = load_mirrors_manifest(None).unwrap();
        let expected_platforms = [
            "macos-aarch64",
            "macos-x86_64",
            "linux-x86_64",
            "linux-aarch64",
            "windows-x86_64",
            "windows-aarch64",
        ];
        for tool in ["mise", "uv", "pixi", "caddy"] {
            let entry = manifest
                .catalog
                .iter()
                .find(|e| e.tool_id == tool)
                .unwrap_or_else(|| panic!("missing catalog entry {tool}"));
            assert_eq!(entry.effective_install_kind(), "managed_archive");
            for plat in expected_platforms {
                let asset = entry
                    .platforms
                    .get(plat)
                    .unwrap_or_else(|| panic!("{tool} missing platform {plat}"));
                assert!(
                    is_valid_sha256_hex(&asset.sha256),
                    "{tool}/{plat} has invalid sha256: {}",
                    asset.sha256
                );
                assert!(asset.url.starts_with("https://github.com/"));
            }
        }
        for guided in ["podman", "ollama"] {
            let entry = manifest.catalog.iter().find(|e| e.tool_id == guided).unwrap();
            assert_eq!(entry.effective_install_kind(), "guided_system_pkg");
            assert!(!entry.official.contains(".tar.gz"));
            assert!(!entry.official.contains(".tgz"));
        }

        let dir = temp_dir("scoped-env");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let env = build_scoped_env(&runtimes_dir, &bin_dir, "auto");
        assert_eq!(
            env.get("WPMMCC_RUNTIMES_DIR").map(String::as_str),
            Some(runtimes_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("WPMMCC_BIN_DIR").map(String::as_str),
            Some(bin_dir.to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("UV_PYTHON_INSTALL_DIR").map(String::as_str),
            Some(runtimes_dir.join("uv-python").to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("UV_CACHE_DIR").map(String::as_str),
            Some(runtimes_dir.join("uv-cache").to_string_lossy().as_ref())
        );
        assert_eq!(
            env.get("MISE_DATA_DIR").map(String::as_str),
            Some(runtimes_dir.join("mise").to_string_lossy().as_ref())
        );

        let catalog = list_runtime_catalog(&runtimes_dir, &bin_dir, None);
        let uv = catalog.iter().find(|c| c.tool_id == "uv").unwrap();
        assert!(uv.platform_supported);
        assert!(uv.expected_sha256.as_deref().is_some_and(is_valid_sha256_hex));
        let podman = catalog.iter().find(|c| c.tool_id == "podman").unwrap();
        assert!(!podman.platform_supported);
        assert!(podman.expected_sha256.is_none());

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn install_refuses_download_when_sha256_is_missing_from_caller_and_catalog() {
        let dir = temp_dir("missing-sha");
        let custom_manifest = dir.join("mirrors.json");
        fs::write(
            &custom_manifest,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": "http://127.0.0.1:1/uv.tar.gz",
                    "cn_mirror": "http://127.0.0.1:1/uv.tar.gz",
                    "platforms": {}
                }]
            })
            .to_string(),
        )
        .unwrap();

        let err = install_managed_runtime(
            "uv",
            &dir.join("runtimes"),
            &dir.join("bin"),
            "auto",
            Some("http://127.0.0.1:1/uv.tar.gz"),
            None,
            None,
            Some(&custom_manifest),
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, RuntimeError::Manifest(ref m) if m.contains("缺少可信 SHA256")),
            "expected missing SHA256 refusal, got: {err:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn install_discards_tampered_mirror_and_automatically_fails_over_to_valid_mirror() {
        let dir = temp_dir("failover");
        let exe = exe_name("uv");
        let valid_tgz = dir.join("uv.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&valid_tgz).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let content = b"#!/bin/sh\necho uv-ok\n";
            let mut header = Header::new_gnu();
            header.set_size(content.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &exe, &content[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let valid_bytes = fs::read(&valid_tgz).unwrap();
        let valid_sha = sha256_file(&valid_tgz).unwrap();

        // Mirror 1 wins the HEAD race (instant 200) but serves tampered bytes on GET.
        // Mirror 2 is slower on HEAD (120ms) and serves authentic bytes on GET.
        let valid_bytes_clone = valid_bytes.clone();
        let app = Router::new()
            .route(
                "/mirror1/uv.tar.gz",
                head(|| async { StatusCode::OK }).get(|| async { b"TAMPERED-CORRUPT-BYTES".to_vec() }),
            )
            .route(
                "/mirror2/uv.tar.gz",
                head(|| async {
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    StatusCode::OK
                })
                .get(move || {
                    let data = valid_bytes_clone.clone();
                    async move { data }
                }),
            );
        let base = spawn_test_server(app).await;

        let plat = current_platform_key();
        let custom_manifest = dir.join("mirrors.json");
        fs::write(
            &custom_manifest,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": format!("{base}/mirror2/uv.tar.gz"),
                    "cn_mirror": format!("{base}/mirror1/uv.tar.gz"),
                    "platforms": {
                        plat: {
                            "url": format!("{base}/mirror2/uv.tar.gz"),
                            "cn_mirror": format!("{base}/mirror1/uv.tar.gz"),
                            "archive_format": "tar.gz",
                            "sha256": valid_sha,
                            "executable": exe
                        }
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        let report = install_managed_runtime(
            "uv",
            &dir.join("runtimes"),
            &dir.join("bin"),
            "auto",
            None,
            None,
            None,
            Some(&custom_manifest),
        )
        .await
        .unwrap();

        assert_eq!(report.source_url, format!("{base}/mirror2/uv.tar.gz"));
        assert_eq!(report.sha256, valid_sha);
        assert!(PathBuf::from(&report.installed_path).is_file());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn download_recovers_from_416_and_corrupted_part_file() {
        let full_payload: Vec<u8> = b"authentic-wpmmcc-runtime-binary-bytes-2026".to_vec();
        let expected_sha = {
            let mut hasher = Sha256::new();
            hasher.update(&full_payload);
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };

        let app = Router::new()
            .route(
                "/pkg",
                get(|State(data): State<Vec<u8>>, headers: HeaderMap| async move {
                    if let Some(range) = headers.get(RANGE).and_then(|v| v.to_str().ok())
                        && let Some(start_str) =
                            range.strip_prefix("bytes=").and_then(|s| s.strip_suffix('-'))
                        && let Ok(start) = start_str.parse::<usize>()
                    {
                        if start >= data.len() {
                            return Response::builder()
                                .status(StatusCode::RANGE_NOT_SATISFIABLE)
                                .body(Body::empty())
                                .unwrap();
                        }
                        return Response::builder()
                            .status(StatusCode::PARTIAL_CONTENT)
                            .body(Body::from(data[start..].to_vec()))
                            .unwrap();
                    }
                    Response::builder()
                        .status(StatusCode::OK)
                        .body(Body::from(data))
                        .unwrap()
                }),
            )
            .with_state(full_payload.clone());

        let base = spawn_test_server(app).await;
        let dir = temp_dir("resume-recover");

        // Case 1: Oversized .part triggers HTTP 416 -> cleanly discards and downloads full file.
        let dest_416 = dir.join("pkg416.bin");
        fs::write(
            format!("{}.part", dest_416.display()),
            vec![b'X'; full_payload.len() + 20],
        )
        .unwrap();
        let out_416 = download_verified_resumable(&format!("{base}/pkg"), &dest_416, &expected_sha)
            .await
            .unwrap();
        assert_eq!(fs::read(&out_416).unwrap(), full_payload);

        // Case 2: Corrupted short .part triggers 206 -> SHA mismatch -> discards & retries from byte 0.
        let dest_corrupt = dir.join("pkgcorrupt.bin");
        fs::write(format!("{}.part", dest_corrupt.display()), b"CORRUPT___").unwrap();
        let out_corrupt =
            download_verified_resumable(&format!("{base}/pkg"), &dest_corrupt, &expected_sha)
                .await
                .unwrap();
        assert_eq!(fs::read(&out_corrupt).unwrap(), full_payload);

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn guided_system_packages_reject_blind_archive_download() {
        let dir = temp_dir("guided");
        for tool in ["podman", "ollama"] {
            let err = install_managed_runtime(
                tool,
                &dir.join("runtimes"),
                &dir.join("bin"),
                "auto",
                None,
                None,
                None,
                None,
            )
            .await
            .unwrap_err();
            assert!(
                matches!(err, RuntimeError::Manifest(ref m) if m.contains("guided_system_pkg")),
                "expected guided_system_pkg rejection for {tool}, got: {err:?}"
            );
        }
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn r06_install_verifies_receipt_replaces_unverified_and_reinstalls_on_tamper_or_bump() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = temp_dir("r06-receipt");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();

        let exe = exe_name("mise");
        let verified_v1 = b"#!/bin/sh\necho mise-v2025-verified\n";
        let verified_v2 = b"#!/bin/sh\necho mise-v2026-verified\n";

        let make_tgz = |name: &str, payload: &[u8]| -> (Vec<u8>, String) {
            let p = dir.join(name);
            let enc = GzEncoder::new(File::create(&p).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &exe, payload).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
            let bytes = fs::read(&p).unwrap();
            let sha = sha256_file(&p).unwrap();
            (bytes, sha)
        };

        let (tgz_v1_bytes, tgz_v1_sha) = make_tgz("mise-v1.tar.gz", verified_v1);
        let (tgz_v2_bytes, tgz_v2_sha) = make_tgz("mise-v2.tar.gz", verified_v2);

        let v1_hits = Arc::new(AtomicUsize::new(0));
        let v1_hits_srv = v1_hits.clone();
        let v1_data = tgz_v1_bytes.clone();
        let v2_data = tgz_v2_bytes.clone();
        let app = Router::new()
            .route(
                "/mise-v1.tar.gz",
                get(move || {
                    let hits = v1_hits_srv.clone();
                    let data = v1_data.clone();
                    async move {
                        hits.fetch_add(1, Ordering::SeqCst);
                        data
                    }
                }),
            )
            .route(
                "/mise-v2.tar.gz",
                get(move || {
                    let data = v2_data.clone();
                    async move { data }
                }),
            );
        let base = spawn_test_server(app).await;

        let plat = current_platform_key();
        let write_manifest = |path: &Path, version: &str, url: &str, sha: &str| {
            fs::write(
                path,
                serde_json::json!({
                    "schema_version": "1.1",
                    "layers": { "binaries": {}, "package_managers": {} },
                    "catalog": [{
                        "tool_id": "mise",
                        "display_name": "mise",
                        "version": version,
                        "binary_name": "mise",
                        "archive_format": "tar.gz",
                        "install_strategy": "managed_archive",
                        "install_kind": "managed_archive",
                        "official": url,
                        "cn_mirror": url,
                        "platforms": {
                            plat.clone(): {
                                "url": url,
                                "archive_format": "tar.gz",
                                "sha256": sha,
                                "executable": exe.clone()
                            }
                        }
                    }]
                })
                .to_string(),
            )
            .unwrap();
        };

        let manifest_v1 = dir.join("mirrors-v1.json");
        write_manifest(
            &manifest_v1,
            "2025.1.0",
            &format!("{base}/mise-v1.tar.gz"),
            &tgz_v1_sha,
        );

        // 1. Pre-populate bin/mise with arbitrary unverified bytes (NO receipt) -> MUST NOT reuse!
        let target_bin = bin_dir.join(&exe);
        fs::write(&target_bin, b"arbitrary-unverified-binary-dropped-by-user").unwrap();

        let r1 = install_managed_runtime(
            "mise",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            None,
            Some(&manifest_v1),
        )
        .await
        .unwrap();
        assert!(!r1.reused_existing, "must never blindly reuse unverified binary");
        assert_eq!(fs::read(&target_bin).unwrap(), verified_v1);
        assert_eq!(v1_hits.load(Ordering::SeqCst), 1);

        let receipt_path = runtimes_dir.join("mise").join("installed-receipt.json");
        let receipt = read_runtime_receipt(&receipt_path).expect("receipt must be written");
        assert_eq!(receipt.tool_id, "mise");
        assert_eq!(receipt.version, "2025.1.0");
        assert_eq!(receipt.platform, plat);
        assert_eq!(receipt.archive_sha256, tgz_v1_sha);
        assert_eq!(receipt.binary_sha256, sha256_file(&target_bin).unwrap());

        // 2. Second call with SAME version + SHA + intact binary -> MUST reuse without HTTP hit!
        let r2 = install_managed_runtime(
            "mise",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            None,
            Some(&manifest_v1),
        )
        .await
        .unwrap();
        assert!(r2.reused_existing, "verified receipt + intact binary should reuse");
        assert_eq!(v1_hits.load(Ordering::SeqCst), 1);

        // 3. Mutate a single byte of bin/mise -> third call MUST detect mismatch & reinstall!
        let mut tampered = fs::read(&target_bin).unwrap();
        tampered[0] ^= 0xFF;
        fs::write(&target_bin, &tampered).unwrap();

        let r3 = install_managed_runtime(
            "mise",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            None,
            Some(&manifest_v1),
        )
        .await
        .unwrap();
        assert!(!r3.reused_existing, "mutated binary must trigger verified reinstall");
        assert_eq!(fs::read(&target_bin).unwrap(), verified_v1);
        assert_eq!(v1_hits.load(Ordering::SeqCst), 2);

        // 4. Catalog bumps version from 2025.1.0 -> 2026.1.0 -> MUST reinstall and update receipt!
        let manifest_v2 = dir.join("mirrors-v2.json");
        write_manifest(
            &manifest_v2,
            "2026.1.0",
            &format!("{base}/mise-v2.tar.gz"),
            &tgz_v2_sha,
        );
        let r4 = install_managed_runtime(
            "mise",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            None,
            Some(&manifest_v2),
        )
        .await
        .unwrap();
        assert!(!r4.reused_existing, "catalog version bump must not reuse stale binary");
        assert_eq!(fs::read(&target_bin).unwrap(), verified_v2);
        let receipt_v2 = read_runtime_receipt(&receipt_path).unwrap();
        assert_eq!(receipt_v2.version, "2026.1.0");
        assert_eq!(receipt_v2.archive_sha256, tgz_v2_sha);

        // 5. Offline install also writes a verified installed-receipt.json.
        let offline_dir = temp_dir("r06-offline-receipt");
        let offline_rt = offline_dir.join("runtimes");
        let offline_bin = offline_dir.join("bin");
        let offline_tgz = dir.join("mise-v1.tar.gz");
        let r_off = install_managed_runtime(
            "mise",
            &offline_rt,
            &offline_bin,
            "auto",
            None,
            Some(&tgz_v1_sha),
            Some(&offline_tgz),
            Some(&manifest_v1),
        )
        .await
        .unwrap();
        assert!(!r_off.reused_existing);
        let off_receipt =
            read_runtime_receipt(&offline_rt.join("mise").join("installed-receipt.json"))
                .expect("offline install must write receipt");
        assert_eq!(off_receipt.archive_sha256, tgz_v1_sha);
        assert_eq!(
            off_receipt.binary_sha256,
            sha256_file(&offline_bin.join(&exe)).unwrap()
        );
        let _ = fs::remove_dir_all(offline_dir);

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn r07_preserves_part_on_abrupt_drop_and_sends_range_on_retry() {
        use std::sync::{Arc, Mutex as StdMutex};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let payload: Vec<u8> = (0..10_000usize).map(|i| ((i * 31 + 7) % 251) as u8).collect();
        let expected_sha = {
            let mut hasher = Sha256::new();
            hasher.update(&payload);
            hasher
                .finalize()
                .iter()
                .map(|b| format!("{b:02x}"))
                .collect::<String>()
        };

        // Case 1: Server declares Content-Length: 10000, sends 512 bytes and abruptly closes socket
        // on EVERY request -> download fails, .part is preserved at 512 bytes, attempt #2 sent Range: bytes=512-!
        let recorded_ranges: Arc<StdMutex<Vec<Option<String>>>> = Arc::new(StdMutex::new(Vec::new()));
        let listener1 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr1 = listener1.local_addr().unwrap();
        let ranges_srv1 = recorded_ranges.clone();
        let payload1 = payload.clone();
        let srv1 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener1.accept().await else {
                    break;
                };
                let ranges = ranges_srv1.clone();
                let data = payload1.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let range_hdr = req_str
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_string());
                    ranges.lock().unwrap().push(range_hdr.clone());

                    if range_hdr.is_some() {
                        // Acknowledge 206 Partial Content then drop immediately after 0 bytes.
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 512-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len() - 1,
                            data.len(),
                            data.len() - 512
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                    } else {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&data[..512]).await;
                    }
                    let _ = sock.flush().await;
                    drop(sock);
                });
            }
        });

        let dir = temp_dir("r07-drop");
        let dest1 = dir.join("drop-always.bin");
        let part1 = PathBuf::from(format!("{}.part", dest1.display()));
        let err = download_verified_resumable(&format!("http://{addr1}/pkg"), &dest1, &expected_sha)
            .await
            .unwrap_err();
        assert!(
            matches!(err, RuntimeError::Http(_) | RuntimeError::Manifest(_)),
            "expected transient network/truncation error, got: {err:?}"
        );
        assert!(!dest1.exists(), "incomplete download must not create final dest");
        assert!(part1.is_file(), ".part file MUST be preserved after network drop");
        assert_eq!(fs::metadata(&part1).unwrap().len(), 512);
        assert_eq!(fs::read(&part1).unwrap(), &payload[..512]);
        let seen_ranges = recorded_ranges.lock().unwrap().clone();
        assert_eq!(seen_ranges.len(), 2, "expected 2 attempts, got: {seen_ranges:?}");
        assert_eq!(seen_ranges[0], None);
        assert_eq!(seen_ranges[1].as_deref(), Some("bytes=512-"));
        srv1.abort();

        // Case 2: Request 1 sends 512 bytes and abruptly closes socket; Request 2 honors
        // `Range: bytes=512-` and sends the remaining 9488 bytes -> single call automatically
        // resumes and passes SHA256!
        let req_count = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let listener2 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr2 = listener2.local_addr().unwrap();
        let count_srv2 = req_count.clone();
        let payload2 = payload.clone();
        let srv2 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener2.accept().await else {
                    break;
                };
                let count = count_srv2.clone();
                let data = payload2.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let range_hdr = req_str
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_string());
                    let attempt_idx = count.fetch_add(1, std::sync::atomic::Ordering::SeqCst);

                    if attempt_idx == 0 {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&data[..512]).await;
                    } else if range_hdr.as_deref() == Some("bytes=512-") {
                        let rem = &data[512..];
                        let hdr = format!(
                            "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 512-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            data.len() - 1,
                            data.len(),
                            rem.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(rem).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                    let _ = sock.flush().await;
                    drop(sock);
                });
            }
        });

        let dest2 = dir.join("drop-then-resume.bin");
        let part2 = PathBuf::from(format!("{}.part", dest2.display()));
        let out = download_verified_resumable(&format!("http://{addr2}/pkg"), &dest2, &expected_sha)
            .await
            .unwrap();
        assert_eq!(out, dest2);
        assert_eq!(fs::read(&dest2).unwrap(), payload);
        assert!(!part2.exists(), ".part should be renamed to dest upon completion");
        assert_eq!(
            req_count.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "should succeed on the immediate Range resume attempt"
        );
        srv2.abort();

        // Case 3: In `install_managed_runtime`, when mirror 1 transiently drops after 512 bytes,
        // `.part` is NOT deleted so mirror 2 immediately resumes via `Range: bytes=512-`.
        let exe = exe_name("uv");
        let tgz_path = dir.join("uv-big.tar.gz");
        let big_bin_payload: Vec<u8> = (0..12_000usize).map(|i| ((i * 17 + 3) % 251) as u8).collect();
        {
            let enc = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::none());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(big_bin_payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, &exe, big_bin_payload.as_slice())
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        assert!(tgz_bytes.len() > 2048);
        let tgz_sha = sha256_file(&tgz_path).unwrap();

        let m2_ranges: Arc<StdMutex<Vec<Option<String>>>> = Arc::new(StdMutex::new(Vec::new()));
        let listener3 = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr3 = listener3.local_addr().unwrap();
        let m2_ranges_srv = m2_ranges.clone();
        let tgz_srv = tgz_bytes.clone();
        let srv3 = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener3.accept().await else {
                    break;
                };
                let ranges = m2_ranges_srv.clone();
                let data = tgz_srv.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req_str = String::from_utf8_lossy(&buf[..n]);
                    let first_line = req_str.lines().next().unwrap_or("");
                    let range_hdr = req_str
                        .lines()
                        .find(|l| l.to_ascii_lowercase().starts_with("range:"))
                        .and_then(|l| l.split_once(':'))
                        .map(|(_, v)| v.trim().to_string());

                    if first_line.starts_with("HEAD ") {
                        if first_line.contains("/m2") {
                            tokio::time::sleep(Duration::from_millis(120)).await;
                        }
                        let _ = sock
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                            .await;
                    } else if first_line.contains("/m1") {
                        // Mirror 1 always drops after 512 bytes (or 0 bytes on Range)
                        if range_hdr.is_some() {
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes 512-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len() - 1,
                                data.len(),
                                data.len() - 512
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                        } else {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&data[..512]).await;
                        }
                    } else if first_line.contains("/m2") {
                        ranges.lock().unwrap().push(range_hdr.clone());
                        if let Some(start) = range_hdr
                            .as_deref()
                            .and_then(|r| r.strip_prefix("bytes="))
                            .and_then(|r| r.strip_suffix('-'))
                            .and_then(|s| s.parse::<usize>().ok())
                            && start < data.len()
                        {
                            let rem = &data[start..];
                            let hdr = format!(
                                "HTTP/1.1 206 Partial Content\r\nContent-Range: bytes {start}-{}/{}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len() - 1,
                                data.len(),
                                rem.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(rem).await;
                        } else {
                            let hdr = format!(
                                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                                data.len()
                            );
                            let _ = sock.write_all(hdr.as_bytes()).await;
                            let _ = sock.write_all(&data).await;
                        }
                    }
                    let _ = sock.flush().await;
                    drop(sock);
                });
            }
        });

        let plat = current_platform_key();
        let manifest_m = dir.join("mirrors-r07.json");
        fs::write(
            &manifest_m,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": format!("http://{addr3}/m2"),
                    "cn_mirror": format!("http://{addr3}/m1"),
                    "platforms": {
                        plat: {
                            "url": format!("http://{addr3}/m2"),
                            "cn_mirror": format!("http://{addr3}/m1"),
                            "archive_format": "tar.gz",
                            "sha256": tgz_sha,
                            "executable": exe
                        }
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        let report = install_managed_runtime(
            "uv",
            &dir.join("runtimes"),
            &dir.join("bin"),
            "auto",
            None,
            None,
            None,
            Some(&manifest_m),
        )
        .await
        .unwrap();
        assert_eq!(report.source_url, format!("http://{addr3}/m2"));
        assert_eq!(fs::read(&report.installed_path).unwrap(), big_bin_payload);
        let seen_m2_ranges = m2_ranges.lock().unwrap().clone();
        assert_eq!(
            seen_m2_ranges.first().and_then(|o| o.as_deref()),
            Some("bytes=512-"),
            "mirror 2 must resume from preserved .part instead of restarting from 0: {seen_m2_ranges:?}"
        );
        srv3.abort();

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn p1_10_render_and_ensure_podman_registries_conf_and_scoped_env_export() {
        let manifest = load_mirrors_manifest(None).unwrap();
        let conf = render_podman_registries_conf(&manifest);

        assert!(conf.contains("unqualified-search-registries = ["));
        assert!(conf.contains("\"docker.io\""));
        assert!(conf.contains("\"ghcr.io\""));
        assert!(!conf.contains("prefix = \"public.ecr.aws\""));
        assert!(conf.contains("[[registry]]"));
        assert!(conf.contains("prefix = \"docker.io\""));
        assert!(conf.contains("location = \"docker.io\""));
        assert!(conf.contains("prefix = \"ghcr.io\""));
        assert!(conf.contains("location = \"ghcr.io\""));
        assert!(conf.contains("[[registry.mirror]]"));
        assert!(conf.contains("location = \"docker.m.daocloud.io\""));
        assert!(conf.contains("location = \"mirror.ccs.tencentyun.com\""));

        let dir = temp_dir("registries-conf");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");

        // "cn" preset writes registries.conf and sets CONTAINERS_REGISTRIES_CONF
        let env_cn = build_scoped_env(&runtimes_dir, &bin_dir, "cn");
        let conf_path = env_cn
            .get("CONTAINERS_REGISTRIES_CONF")
            .expect("cn preset must set CONTAINERS_REGISTRIES_CONF");
        let conf_pb = PathBuf::from(conf_path);
        assert!(conf_pb.is_file(), "registries.conf must exist on disk");
        assert_eq!(conf_pb, runtimes_dir.join("containers/registries.conf"));
        assert_eq!(fs::read_to_string(&conf_pb).unwrap(), conf);

        // "auto" preset only sets CONTAINERS_REGISTRIES_CONF when host locale/TZ indicates CN
        let auto_dir = temp_dir("registries-auto");
        let env_auto = build_scoped_env(&auto_dir.join("runtimes"), &auto_dir.join("bin"), "auto");
        if host_indicates_china_mainland() {
            assert!(env_auto.contains_key("CONTAINERS_REGISTRIES_CONF"));
        } else {
            assert!(!env_auto.contains_key("CONTAINERS_REGISTRIES_CONF"));
            assert!(!auto_dir.join("runtimes/containers/registries.conf").exists());
        }

        // Verify E3 locale/timezone CN detection rules explicitly
        assert!(host_indicates_china_mainland_from(Some("zh_CN.UTF-8"), None, None));
        assert!(host_indicates_china_mainland_from(None, Some("zh_CN.GBK"), None));
        assert!(host_indicates_china_mainland_from(Some("en_US.UTF-8"), None, Some("Asia/Shanghai")));
        assert!(!host_indicates_china_mainland_from(Some("en_US.UTF-8"), None, Some("UTC")));
        assert!(!host_indicates_china_mainland_from(Some("zh_TW.UTF-8"), None, Some("Asia/Taipei")));
        assert!(!host_indicates_china_mainland_from(None, None, None));

        // "global" preset does NOT set CONTAINERS_REGISTRIES_CONF
        let global_dir = temp_dir("registries-global");
        let env_global = build_scoped_env(&global_dir.join("runtimes"), &global_dir.join("bin"), "global");
        assert!(!env_global.contains_key("CONTAINERS_REGISTRIES_CONF"));
        assert!(!global_dir.join("runtimes/containers/registries.conf").exists());

        let _ = fs::remove_dir_all(dir);
        let _ = fs::remove_dir_all(auto_dir);
        let _ = fs::remove_dir_all(global_dir);
    }

    #[tokio::test]
    async fn r06_hygiene_cleans_stale_version_dir_files_before_extract_and_recovers_lost_exec_perms() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = temp_dir("r06-hygiene");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let exe = exe_name("uv");

        // Build archive with binary nested inside `nested/bin/<exe>` so a stale top-level
        // `version_dir/<exe>` WOULD overshadow it if stale cleanup didn't run!
        let fresh_payload = b"#!/bin/sh\necho fresh-nested-uv\n";
        let tgz_path = dir.join("uv-nested.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(fresh_payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("nested/bin/{exe}"), &fresh_payload[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let tgz_sha = sha256_file(&tgz_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let data_srv = tgz_bytes.clone();
        let app = Router::new().route(
            "/uv.tar.gz",
            get(move || {
                let c = hits_srv.clone();
                let d = data_srv.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    d
                }
            }),
        );
        let base = spawn_test_server(app).await;

        let plat = current_platform_key();
        let manifest_path = dir.join("mirrors-hygiene.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": format!("{base}/uv.tar.gz"),
                    "cn_mirror": format!("{base}/uv.tar.gz"),
                    "platforms": {
                        plat: {
                            "url": format!("{base}/uv.tar.gz"),
                            "archive_format": "tar.gz",
                            "sha256": tgz_sha,
                            "executable": exe.clone()
                        }
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        // Pre-populate version_dir with stale top-level binary, stale subdir, AND a .part file.
        let version_dir = runtimes_dir.join("uv").join("0.6.3");
        fs::create_dir_all(version_dir.join("old-subdir")).unwrap();
        let stale_top_exe = version_dir.join(&exe);
        fs::write(&stale_top_exe, b"STALE-OVERSHADOW-BINARY").unwrap();
        fs::write(version_dir.join("old-subdir/junk.txt"), b"stale").unwrap();
        let keep_part = version_dir.join("other.download.part");
        fs::write(&keep_part, b"partial-bytes").unwrap();

        let r1 = install_managed_runtime(
            "uv",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            None,
            Some(&manifest_path),
        )
        .await
        .unwrap();
        assert!(!r1.reused_existing);
        assert_eq!(hits.load(Ordering::SeqCst), 1);

        // Stale top-level binary and stale subdir MUST be removed; .part file MUST remain!
        assert!(!stale_top_exe.exists(), "stale top-level binary must be cleaned");
        assert!(!version_dir.join("old-subdir").exists(), "stale subdir must be cleaned");
        assert!(keep_part.is_file(), "*.part file must be preserved");

        // Installed target_bin MUST come from the freshly extracted nested binary, not the stale one!
        let target_bin = bin_dir.join(&exe);
        assert_eq!(fs::read(&target_bin).unwrap(), fresh_payload);

        // On Unix, strip +x bits from cached target_bin and verify reuse restores +x without re-downloading!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&target_bin, fs::Permissions::from_mode(0o644)).unwrap();
            assert_eq!(fs::metadata(&target_bin).unwrap().permissions().mode() & 0o111, 0);

            let r2 = install_managed_runtime(
                "uv",
                &runtimes_dir,
                &bin_dir,
                "auto",
                None,
                None,
                None,
                Some(&manifest_path),
            )
            .await
            .unwrap();
            assert!(r2.reused_existing, "intact cached binary should reuse after restoring +x");
            assert_eq!(hits.load(Ordering::SeqCst), 1, "must not re-download when +x is recoverable");
            let restored_mode = fs::metadata(&target_bin).unwrap().permissions().mode();
            assert_ne!(restored_mode & 0o111, 0, "executable permission bits must be restored");
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn e4_install_lock_serializes_concurrent_installs_and_recovers_stale_locks() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = temp_dir("e4-lock");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let exe = exe_name("uv");

        let payload = b"#!/bin/sh\necho locked-uv\n";
        let tgz_path = dir.join("uv-lock.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &exe, &payload[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let tgz_sha = sha256_file(&tgz_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let data_srv = tgz_bytes.clone();
        let app = Router::new().route(
            "/uv.tar.gz",
            get(move || {
                let c = hits_srv.clone();
                let d = data_srv.clone();
                async move {
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    d
                }
            }),
        );
        let base = spawn_test_server(app).await;

        let plat = current_platform_key();
        let manifest_path = dir.join("mirrors-lock.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": format!("{base}/uv.tar.gz"),
                    "cn_mirror": format!("{base}/uv.tar.gz"),
                    "platforms": {
                        plat: {
                            "url": format!("{base}/uv.tar.gz"),
                            "archive_format": "tar.gz",
                            "sha256": tgz_sha,
                            "executable": exe.clone()
                        }
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        // 1. Concurrent installs serialize via `.install.lock`: 1 downloads, 1 reuses cache!
        let (r1, r2) = tokio::join!(
            install_managed_runtime(
                "uv",
                &runtimes_dir,
                &bin_dir,
                "auto",
                None,
                None,
                None,
                Some(&manifest_path)
            ),
            install_managed_runtime(
                "uv",
                &runtimes_dir,
                &bin_dir,
                "auto",
                None,
                None,
                None,
                Some(&manifest_path)
            )
        );
        let r1 = r1.unwrap();
        let r2 = r2.unwrap();
        assert_eq!(
            hits.load(Ordering::SeqCst),
            1,
            "concurrent installs must serialize so only one downloads"
        );
        assert!(
            r1.reused_existing ^ r2.reused_existing,
            "one install should download and the second should reuse cache: r1={r1:?}, r2={r2:?}"
        );
        let lock_file = runtimes_dir.join("uv").join(".install.lock");
        // A1/K24: OS-level fs2 lockfile is NEVER unlinked while/after held so concurrent processes
        // always contend on the exact same inode.
        assert!(lock_file.is_file(), "fs2 lock file should remain on disk as stable inode");

        // 2. Pre-existing stale/unlocked lock file (from a crashed process) is immediately acquirable via fs2!
        fs::write(&lock_file, "pid=999999\n").unwrap();
        {
            let mut guard = acquire_install_lock(&lock_file, Duration::from_secs(2))
                .await
                .unwrap();
            assert!(lock_file.is_file());
            // Read via the locked handle (Windows LockFileEx is mandatory and blocks external handles).
            assert_eq!(
                parse_lock_pid_from_file(&mut guard.file),
                Some(std::process::id())
            );
            #[cfg(not(windows))]
            assert_eq!(parse_lock_pid(&lock_file), Some(std::process::id()));
        }
        assert_eq!(parse_lock_pid(&lock_file), Some(std::process::id()));

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn n33_install_lock_serializes_in_process_and_cross_handle_fs2_exclusivity() {
        let dir = temp_dir("n33-lock-live");
        let lock_file = dir.join(".install.lock");

        // 1. Holding InstallLockGuard blocks both a second in-process waiter and an external OS flock handle!
        let mut guard = acquire_install_lock(&lock_file, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(
            parse_lock_pid_from_file(&mut guard.file),
            Some(std::process::id())
        );
        #[cfg(not(windows))]
        assert_eq!(parse_lock_pid(&lock_file), Some(std::process::id()));

        let in_proc_err = acquire_install_lock(&lock_file, Duration::from_millis(120)).await;
        assert!(
            in_proc_err.is_err(),
            "in-process concurrent acquisition must time out while guard is held"
        );

        // External independent FD attempting fs2::try_lock_exclusive MUST fail with contention!
        let external_fd = OpenOptions::new().read(true).write(true).open(&lock_file).unwrap();
        let ext_res = external_fd.try_lock_exclusive();
        assert!(
            ext_res.is_err(),
            "OS-level fs2 exclusive lock must reject external handle while held"
        );

        // 2. Dropping guard releases BOTH OS flock and in-process mutex immediately!
        drop(guard);
        assert!(lock_file.is_file(), "lockfile inode must not be unlinked on drop");
        assert_eq!(parse_lock_pid(&lock_file), Some(std::process::id()));
        external_fd
            .try_lock_exclusive()
            .expect("OS flock must be released once InstallLockGuard drops");

        // While external OS handle holds flock, acquire_install_lock must time out cleanly!
        let os_contended = acquire_install_lock(&lock_file, Duration::from_millis(120)).await;
        assert!(
            os_contended.is_err(),
            "acquire_install_lock must respect external OS fs2 lock"
        );
        let _ = external_fd.unlock();
        drop(external_fd);

        // After external OS unlock, acquire_install_lock succeeds immediately!
        let _reacquired = acquire_install_lock(&lock_file, Duration::from_secs(1))
            .await
            .unwrap();

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn k24_a1_fifteen_task_concurrent_install_stress_test() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};

        let dir = temp_dir("k24-15-stress");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let exe = exe_name("uv");

        let payload = b"#!/bin/sh\necho stress-uv-15\n";
        let tgz_path = dir.join("uv-stress.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&tgz_path).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder.append_data(&mut header, &exe, &payload[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let tgz_bytes = fs::read(&tgz_path).unwrap();
        let tgz_sha = sha256_file(&tgz_path).unwrap();

        let hits = Arc::new(AtomicUsize::new(0));
        let in_flight = Arc::new(AtomicUsize::new(0));
        let max_concurrent = Arc::new(AtomicUsize::new(0));
        let hits_srv = hits.clone();
        let in_flight_srv = in_flight.clone();
        let max_srv = max_concurrent.clone();
        let data_srv = tgz_bytes.clone();
        let app = Router::new().route(
            "/uv-stress.tar.gz",
            get(move || {
                let c = hits_srv.clone();
                let inf = in_flight_srv.clone();
                let mx = max_srv.clone();
                let d = data_srv.clone();
                async move {
                    let cur = inf.fetch_add(1, Ordering::SeqCst) + 1;
                    mx.fetch_max(cur, Ordering::SeqCst);
                    c.fetch_add(1, Ordering::SeqCst);
                    tokio::time::sleep(Duration::from_millis(80)).await;
                    inf.fetch_sub(1, Ordering::SeqCst);
                    d
                }
            }),
        );
        let base = spawn_test_server(app).await;

        let plat = current_platform_key();
        let manifest_path = dir.join("mirrors-stress.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": format!("{base}/uv-stress.tar.gz"),
                    "cn_mirror": format!("{base}/uv-stress.tar.gz"),
                    "platforms": {
                        plat: {
                            "url": format!("{base}/uv-stress.tar.gz"),
                            "archive_format": "tar.gz",
                            "sha256": tgz_sha,
                            "executable": exe.clone()
                        }
                    }
                }]
            })
            .to_string(),
        )
        .unwrap();

        let mut join_set = JoinSet::new();
        for _ in 0..15 {
            let rt = runtimes_dir.clone();
            let bd = bin_dir.clone();
            let mp = manifest_path.clone();
            join_set.spawn(async move {
                install_managed_runtime("uv", &rt, &bd, "auto", None, None, None, Some(&mp)).await
            });
        }

        let mut downloaded_count = 0usize;
        let mut reused_count = 0usize;
        while let Some(res) = join_set.join_next().await {
            let report = res.unwrap().unwrap();
            if report.reused_existing {
                reused_count += 1;
            } else {
                downloaded_count += 1;
            }
        }

        assert_eq!(hits.load(Ordering::SeqCst), 1, "exactly 1 HTTP download across 15 tasks");
        assert_eq!(max_concurrent.load(Ordering::SeqCst), 1, "zero concurrent downloads allowed");
        assert_eq!(downloaded_count, 1);
        assert_eq!(reused_count, 14);
        assert_eq!(fs::read(bin_dir.join(&exe)).unwrap(), payload);

        // Verify zero leftover staging directories
        let leftover_stages: Vec<String> = fs::read_dir(runtimes_dir.join("uv"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".stage-"))
            .collect();
        assert!(leftover_stages.is_empty(), "leftover staging dirs: {leftover_stages:?}");

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn k24_a1_lock_rejects_symlink_and_hardlink_lockfiles() {
        let dir = temp_dir("k24-hygiene");
        let victim = dir.join("victim.txt");
        fs::write(&victim, "do-not-touch").unwrap();

        // 1. Symlink lockfile MUST be rejected!
        let sym_lock = dir.join("sym.install.lock");
        std::os::unix::fs::symlink(&victim, &sym_lock).unwrap();
        let sym_err = acquire_install_lock(&sym_lock, Duration::from_secs(1))
            .await
            .err()
            .expect("symlink lockfile must be rejected");
        assert!(
            sym_err.to_string().contains("符号链接"),
            "unexpected symlink lock error: {sym_err}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");

        // 2. Hardlinked lockfile (nlink > 1) MUST be rejected!
        let hard_lock = dir.join("hard.install.lock");
        fs::hard_link(&victim, &hard_lock).unwrap();
        let hard_err = acquire_install_lock(&hard_lock, Duration::from_secs(1))
            .await
            .err()
            .expect("hardlinked lockfile must be rejected");
        assert!(
            hard_err.to_string().contains("硬链接") || hard_err.to_string().contains("nlink"),
            "unexpected hardlink lock error: {hard_err}"
        );
        assert_eq!(fs::read_to_string(&victim).unwrap(), "do-not-touch");

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn k07_offline_archive_without_executable_fails_despite_stale_binary_in_version_dir() {
        let dir = temp_dir("k07-staging");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let exe = exe_name("uv");

        let manifest_path = dir.join("mirrors-k07.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": { "binaries": {}, "package_managers": {} },
                "catalog": [{
                    "tool_id": "uv",
                    "display_name": "uv",
                    "version": "0.6.3",
                    "binary_name": "uv",
                    "archive_format": "tar.gz",
                    "install_strategy": "managed_archive",
                    "install_kind": "managed_archive",
                    "official": "https://example.invalid/uv.tar.gz",
                    "cn_mirror": "https://example.invalid/uv.tar.gz",
                    "platforms": {}
                }]
            })
            .to_string(),
        )
        .unwrap();

        // Pre-populate version_dir with BOTH a top-level stale binary AND a stale binary
        // next to the offline archive inside a subdirectory of version_dir!
        let version_dir = runtimes_dir.join("uv").join("0.6.3");
        let sub_dir = version_dir.join("inbox");
        fs::create_dir_all(&sub_dir).unwrap();
        fs::write(version_dir.join(&exe), b"STALE-TOP-BINARY").unwrap();
        fs::write(sub_dir.join(&exe), b"STALE-SUB-BINARY").unwrap();

        // Build an offline archive containing NO executable (only README.txt)
        let bad_archive = sub_dir.join("empty-uv.tar.gz");
        {
            let enc = GzEncoder::new(File::create(&bad_archive).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let readme = b"no executable inside this archive\n";
            let mut header = Header::new_gnu();
            header.set_size(readme.len() as u64);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, "README.txt", &readme[..]).unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }

        let err = install_managed_runtime(
            "uv",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            Some(&bad_archive),
            Some(&manifest_path),
        )
        .await
        .unwrap_err();
        assert!(
            err.to_string().contains(&exe),
            "expected missing executable error for `{exe}`, got: {err}"
        );
        assert!(
            !bin_dir.join(&exe).exists(),
            "stale binary MUST NEVER be copied into bin_dir on failed offline import"
        );
        assert!(
            bad_archive.is_file(),
            "caller's offline_archive inside version_dir MUST NOT be deleted"
        );

        // Now verify a valid offline archive placed INSIDE version_dir succeeds AND does not delete itself!
        let good_archive = sub_dir.join("valid-uv.tar.gz");
        let fresh_payload = b"#!/bin/sh\necho fresh-offline-uv\n";
        {
            let enc = GzEncoder::new(File::create(&good_archive).unwrap(), Compression::default());
            let mut builder = tar::Builder::new(enc);
            let mut header = Header::new_gnu();
            header.set_size(fresh_payload.len() as u64);
            header.set_mode(0o755);
            header.set_cksum();
            builder
                .append_data(&mut header, format!("nested/{exe}"), &fresh_payload[..])
                .unwrap();
            builder.into_inner().unwrap().finish().unwrap();
        }
        let report = install_managed_runtime(
            "uv",
            &runtimes_dir,
            &bin_dir,
            "auto",
            None,
            None,
            Some(&good_archive),
            Some(&manifest_path),
        )
        .await
        .unwrap();
        assert!(!report.reused_existing);
        assert_eq!(fs::read(bin_dir.join(&exe)).unwrap(), fresh_payload);
        assert!(
            good_archive.is_file(),
            "caller's valid offline_archive inside version_dir MUST survive installation"
        );

        // Zero leftover staging directories
        let leftover_stages: Vec<String> = fs::read_dir(runtimes_dir.join("uv"))
            .unwrap()
            .flatten()
            .map(|e| e.file_name().to_string_lossy().to_string())
            .filter(|n| n.starts_with(".stage-"))
            .collect();
        assert!(leftover_stages.is_empty(), "leftover staging dirs: {leftover_stages:?}");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n33_registries_conf_marks_managed_and_respects_user_configs_under_auto() {
        let dir = temp_dir("n33-reg-conf");
        let runtimes_dir = dir.join("runtimes");
        let fake_home = dir.join("home");
        fs::create_dir_all(&fake_home).unwrap();

        // 1. Auto + CN + no user overrides -> creates managed registries.conf with marker
        let created = ensure_podman_registries_conf_with_context(
            &runtimes_dir,
            "auto",
            true,
            None,
            Some(&fake_home),
        )
        .expect("should create managed registries.conf");
        let content = fs::read_to_string(&created).unwrap();
        assert!(content.contains(MANAGED_REGISTRIES_MARKER));

        // 2. Auto + CONTAINERS_REGISTRIES_CONF already set -> returns None (does not override)
        let skipped_env = ensure_podman_registries_conf_with_context(
            &runtimes_dir,
            "auto",
            true,
            Some(OsStr::new("/etc/containers/registries.conf")),
            Some(&fake_home),
        );
        assert!(skipped_env.is_none());

        // 3. Auto + user's ~/.config/containers/registries.conf exists -> returns None
        let user_conf = fake_home.join(".config/containers/registries.conf");
        fs::create_dir_all(user_conf.parent().unwrap()).unwrap();
        fs::write(&user_conf, "unqualified-search-registries = [\"my.corp\"]\n").unwrap();
        let skipped_home = ensure_podman_registries_conf_with_context(
            &runtimes_dir,
            "auto",
            true,
            None,
            Some(&fake_home),
        );
        assert!(skipped_home.is_none());
        let _ = fs::remove_file(&user_conf);

        // 4. Auto + existing unmanaged <runtimes_dir>/containers/registries.conf -> MUST NOT overwrite!
        let custom_body = "# custom user config\nunqualified-search-registries = [\"corp.local\"]\n";
        fs::write(&created, custom_body).unwrap();
        let skipped_unmanaged = ensure_podman_registries_conf_with_context(
            &runtimes_dir,
            "auto",
            true,
            None,
            Some(&fake_home),
        );
        assert!(skipped_unmanaged.is_none());
        assert_eq!(
            fs::read_to_string(&created).unwrap(),
            custom_body,
            "unmanaged registries.conf MUST NOT be overwritten under auto"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn capability_catalog_embedded_validates_pinned_images_and_budgets() {
        let cat = load_capability_catalog(None).expect("embedded capability catalog");
        assert!(cat.capabilities.len() >= 25);
        assert!(cat.capabilities.iter().any(|c| c.capability_id == "db.postgres"));
        assert!(cat.capabilities.iter().any(|c| c.capability_id == "iot.mqtt"));
        assert!(cat.capabilities.iter().any(|c| c.capability_id == "vector.qdrant"));
        assert!(cat.capabilities.iter().any(|c| c.capability_id == "ai.ollama" && c.native_host_preferred));

        let bad_latest = r#"{"schema_version":"1.0","updated_at":"2026-12-05","capabilities":[{"capability_id":"x","category":"data","display_name":"X","description":"x","image":"postgres:latest","platforms":["linux/amd64"],"default_resources":{"mem_limit_mb":256,"cpus":"0.5","min_host_ram_mb":2048},"service_role":"internal_dep","protocol":"tcp"}]}"#;
        assert!(parse_and_validate_capability_catalog(bad_latest).is_err());

        let manifest = load_mirrors_manifest(None).unwrap();
        for oss_tool in ["docker", "docker-compose", "colima"] {
            let entry = manifest
                .catalog
                .iter()
                .find(|e| e.tool_id == oss_tool)
                .unwrap_or_else(|| panic!("missing docker stack tool {oss_tool}"));
            assert_eq!(entry.effective_install_kind(), "managed_archive");
            assert!(!entry.platforms.is_empty());
            for (plat, asset) in &entry.platforms {
                assert!(is_valid_sha256_hex(&asset.sha256), "{oss_tool}/{plat}");
            }
        }
        let daemon_json = render_docker_daemon_json(&manifest);
        assert!(daemon_json.contains("https://docker.m.daocloud.io"));
        assert!(daemon_json.contains("https://mirror.ccs.tencentyun.com"));
    }

    #[tokio::test]
    async fn multi_layer_mirror_race_supports_v2_401_models_cargo_pypi_and_pixi_env() {
        let app = Router::new()
            .route("/caddy-cn", head(|| async { StatusCode::OK }))
            .route("/caddy-off", head(|| async { StatusCode::OK }))
            .route("/npm", head(|| async { StatusCode::OK }))
            .route("/pypi", head(|| async { StatusCode::OK }))
            .route("/goproxy", head(|| async { StatusCode::OK }))
            .route("/cargo", head(|| async { StatusCode::OK }))
            .route("/hf", head(|| async { StatusCode::OK }))
            .route("/ms", head(|| async { StatusCode::OK }))
            .route("/v2/", head(|| async { StatusCode::UNAUTHORIZED }))
            .route("/non-v2-unauth", head(|| async { StatusCode::UNAUTHORIZED }))
            .route("/broken/v2/", head(|| async { StatusCode::BAD_GATEWAY }));
        let base = spawn_test_server(app).await;

        let v2_res = race_mirrors(
            "auto",
            &[
                ("ok_v2".into(), format!("{base}/v2/")),
                ("bad_unauth".into(), format!("{base}/non-v2-unauth")),
                ("bad_502".into(), format!("{base}/broken/v2/")),
            ],
            2000,
        )
        .await;
        assert_eq!(v2_res.winner_url.as_deref(), Some(format!("{base}/v2/").as_str()));
        assert!(!v2_res.tested.iter().find(|p| p.name == "bad_unauth").unwrap().ok);
        assert!(!v2_res.tested.iter().find(|p| p.name == "bad_502").unwrap().ok);

        let dir = temp_dir("multi-layer");
        let manifest_path = dir.join("mirrors.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "1.1",
                "layers": {
                    "binaries": {
                        "caddy": {
                            "official": format!("{base}/caddy-off"),
                            "cn_mirror": format!("{base}/caddy-cn")
                        }
                    },
                    "containers": {
                        "registries_cn": [base.to_string()],
                        "registries_official": [],
                        "prefix_mirrors_cn": {}
                    },
                    "package_managers": {
                        "cn": {
                            "NPM_CONFIG_REGISTRY": format!("{base}/npm"),
                            "PIP_INDEX_URL": format!("{base}/pypi"),
                            "GOPROXY": format!("{base}/goproxy,direct"),
                            "CARGO_REGISTRIES_CRATES_IO_INDEX": format!("sparse+{base}/cargo")
                        }
                    },
                    "models": {
                        "cn": {
                            "HF_ENDPOINT": format!("{base}/hf"),
                            "MODELSCOPE_MIRROR": format!("{base}/ms")
                        }
                    }
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let multi = race_default_mirrors("china_mainland", Some(&manifest_path)).await;
        assert!(multi.winner_url.is_some());
        assert_eq!(multi.layer_summary.get("binaries"), Some(&true));
        assert_eq!(multi.layer_summary.get("package_managers"), Some(&true));
        assert_eq!(multi.layer_summary.get("containers"), Some(&true));
        assert_eq!(multi.layer_summary.get("models"), Some(&true));

        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let env_cn = build_scoped_env(&runtimes_dir, &bin_dir, "cn");
        assert_eq!(env_cn.get("HF_ENDPOINT").map(String::as_str), Some("https://hf-mirror.com"));
        assert_eq!(
            env_cn.get("MODELSCOPE_MIRROR").map(String::as_str),
            Some("https://www.modelscope.cn")
        );
        assert_eq!(
            env_cn.get("CARGO_REGISTRIES_CRATES_IO_PROTOCOL").map(String::as_str),
            Some("sparse")
        );
        assert!(env_cn.contains_key("UV_PYTHON_INSTALL_DIR"));
        assert!(env_cn.contains_key("UV_PYTHON_INSTALL_MIRROR"));
        assert!(env_cn.contains_key("MISE_NODE_MIRROR_URL"));
        assert!(!env_cn.contains_key("PIXI_CONDA_FORGE_MIRROR"));
        let pixi_conf = runtimes_dir.join("pixi").join("config.toml");
        assert_eq!(
            env_cn.get("PIXI_HOME").map(String::as_str),
            Some(runtimes_dir.join("pixi").to_string_lossy().as_ref())
        );
        let pixi_toml = fs::read_to_string(&pixi_conf).unwrap();
        assert!(pixi_toml.contains(MANAGED_REGISTRIES_MARKER));
        assert!(pixi_toml.contains("conda-forge"));
        assert!(pixi_toml.contains("mirrors.tuna.tsinghua.edu.cn"));

        let env_global = build_scoped_env(&runtimes_dir, &bin_dir, "global");
        assert_eq!(
            env_global.get("HF_ENDPOINT").map(String::as_str),
            Some("https://huggingface.co")
        );
        assert!(
            !pixi_conf.exists(),
            "managed pixi config.toml must be cleaned when switching to global"
        );

        let embedded = load_mirrors_manifest(None).unwrap();
        assert_eq!(
            rewrite_container_image_for_cn("ghcr.io/muchobien/pocketbase:0.22.27", &embedded),
            "ghcr.m.daocloud.io/muchobien/pocketbase:0.22.27"
        );
        assert_eq!(
            rewrite_container_image_for_cn("postgres:16-alpine", &embedded),
            "postgres:16-alpine"
        );
        // T03: CN rewrite must preserve @sha256 digest suffix.
        let digest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            rewrite_container_image_for_cn(
                &format!("ghcr.io/muchobien/pocketbase@{digest}"),
                &embedded
            ),
            format!("ghcr.m.daocloud.io/muchobien/pocketbase@{digest}")
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn t03_https_only_mirrors_and_digest_pinning() {
        assert!(is_safe_mirror_url("https://mirrors.example.com/debian"));
        assert!(!is_safe_mirror_url("http://mirrors.example.com/debian"));
        assert!(!is_safe_mirror_url("http://evil.example/x"));
        assert!(is_loopback_or_mirror_download("http://127.0.0.1:9/x"));
        assert!(is_loopback_or_mirror_download("http://localhost:9/x"));
        assert!(is_loopback_or_mirror_download("https://registry.example/v2/"));
        // MIR-02: prefix-lookalike hosts must NOT count as loopback.
        assert!(!is_loopback_or_mirror_download("http://127.0.0.1.evil.com/x"));
        assert!(!is_loopback_or_mirror_download("http://localhost.evil.com/x"));
        assert!(!is_loopback_or_https_mirror("http://127.0.0.1.evil.com:8080/v2/"));
        assert!(!http_url_host_is_loopback("http://127.0.0.1.evil.com"));
        assert!(http_url_host_is_loopback("http://127.0.0.1:9/x"));
        assert!(http_url_host_is_loopback("http://[::1]/"));

        let digest = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        assert_eq!(
            normalize_oci_digest(digest).unwrap(),
            format!("sha256:{digest}")
        );
        assert_eq!(
            pin_oci_image_digest("nginx:1.27-alpine", digest).unwrap(),
            format!("nginx@{}", normalize_oci_digest(digest).unwrap())
        );
        assert_eq!(
            pin_oci_image_digest("localhost:5000/app:1", &format!("sha256:{digest}")).unwrap(),
            format!("localhost:5000/app@sha256:{digest}")
        );
        assert!(
            pin_oci_image_digest(
                &format!("nginx@sha256:{digest}"),
                "sha256:ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"
            )
            .is_err()
        );
        // MIR-01: strip_oci_image_tag must not truncate `@sha256:` digests.
        assert_eq!(
            strip_oci_image_tag(&format!("nginx@sha256:{digest}")),
            "nginx"
        );
        assert_eq!(
            strip_oci_image_tag(&format!("localhost:5000/app@sha256:{digest}")),
            "localhost:5000/app"
        );

        let mut map = BTreeMap::new();
        map.insert(
            "nginx:1.27-alpine".into(),
            format!("sha256:{digest}"),
        );
        let pinned = apply_trusted_image_digests(
            &["nginx:1.27-alpine".into(), "redis:7".into()],
            &map,
        )
        .unwrap();
        assert_eq!(pinned[0], format!("nginx@sha256:{digest}"));
        assert_eq!(pinned[1], "redis:7");
        // MIR-01: full-ref match only — digest for `:1.27-alpine` must not pin `:latest`.
        let soft_other_tag = apply_trusted_image_digests(&["nginx:latest".into()], &map).unwrap();
        assert_eq!(soft_other_tag[0], "nginx:latest");

        // H06: deny_unpinned fails floating refs that are not in the trusted map.
        let deny_err = apply_trusted_image_digests_with_policy(
            &["nginx:1.27-alpine".into(), "redis:7".into()],
            &map,
            DigestPinPolicy::DenyUnpinned,
        )
        .unwrap_err();
        assert!(
            deny_err.to_string().contains("redis:7")
                || deny_err.to_string().contains("未钉扎"),
            "{deny_err}"
        );
        let deny_wrong_tag = apply_trusted_image_digests_with_policy(
            &["nginx:latest".into()],
            &map,
            DigestPinPolicy::DenyUnpinned,
        )
        .unwrap_err();
        assert!(
            deny_wrong_tag.to_string().contains("nginx:latest")
                || deny_wrong_tag.to_string().contains("未钉扎"),
            "{deny_wrong_tag}"
        );
        let already = format!("redis@sha256:{digest}");
        let ok_deny = apply_trusted_image_digests_with_policy(
            &["nginx:1.27-alpine".into(), already.clone()],
            &map,
            DigestPinPolicy::DenyUnpinned,
        )
        .unwrap();
        assert_eq!(ok_deny[0], format!("nginx@sha256:{digest}"));
        assert_eq!(ok_deny[1], already);
        assert_eq!(
            DigestPinPolicy::parse_lock_value(Some("deny_unpinned")),
            DigestPinPolicy::DenyUnpinned
        );
        assert_eq!(
            DigestPinPolicy::parse_lock_value(Some("soft")),
            DigestPinPolicy::Soft
        );
    }

    #[tokio::test]
    async fn build_scoped_env_with_override_and_cn_mirrors_fallback_work_end_to_end() {
        let dir = temp_dir("scoped-override");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let override_path = dir.join("mirrors.override.json");
        let archive_bytes = {
            let mut raw = Vec::new();
            {
                let enc = flate2::write::GzEncoder::new(&mut raw, flate2::Compression::default());
                let mut tb = tar::Builder::new(enc);
                let exe = exe_name("uv");
                let mut hdr = tar::Header::new_gnu();
                let body = b"#!/bin/sh\necho uv\n";
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                tb.append_data(&mut hdr, &exe, &body[..]).unwrap();
                tb.into_inner().unwrap().finish().unwrap();
            }
            raw
        };
        let archive_sha = {
            let mut h = Sha256::new();
            h.update(&archive_bytes);
            h.finalize().iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
        };
        let payload_bytes = archive_bytes.clone();
        let app = Router::new()
            .route(
                "/primary-down/uv.tar.gz",
                axum::routing::get(|| async { StatusCode::BAD_GATEWAY }),
            )
            .route(
                "/fallback-ok/uv.tar.gz",
                axum::routing::get(move || {
                    let b = payload_bytes.clone();
                    async move { (StatusCode::OK, b) }
                }),
            )
            .route(
                "/official-down/uv.tar.gz",
                axum::routing::get(|| async { StatusCode::SERVICE_UNAVAILABLE }),
            );
        let base = spawn_test_server(app).await;
        let plat_key = current_platform_key();
        fs::write(
            &override_path,
            serde_json::json!({
                "schema_version": "2.0",
                "updated_at": "2026-12-06T12:00:00Z",
                "layers": {
                    "binaries": {},
                    "containers": {
                        "registries_cn": ["hot-mirror.example.cn"],
                        "registries_official": ["docker.io"],
                        "prefix_mirrors_cn": {"ghcr.io": "ghcr.hot.example.cn"}
                    },
                    "package_managers": {
                        "cn": {
                            "NPM_CONFIG_REGISTRY": "https://hot-npm.example.cn",
                            "HF_ENDPOINT": "https://hot-hf.example.cn"
                        }
                    },
                    "models": {
                        "cn": {
                            "HF_ENDPOINT": "https://hot-hf.example.cn"
                        }
                    }
                },
                "catalog": [
                    {
                        "tool_id": "uv",
                        "display_name": "uv",
                        "version": "0.9.9",
                        "binary_name": "uv",
                        "archive_format": "tar.gz",
                        "install_strategy": "managed_archive",
                        "official": format!("{base}/official-down/uv.tar.gz"),
                        "cn_mirror": format!("{base}/primary-down/uv.tar.gz"),
                        "cn_mirrors": [
                            format!("{base}/primary-down/uv.tar.gz"),
                            format!("{base}/fallback-ok/uv.tar.gz")
                        ],
                        "platforms": {
                            plat_key: {
                                "url": format!("{base}/official-down/uv.tar.gz"),
                                "cn_mirror": format!("{base}/primary-down/uv.tar.gz"),
                                "cn_mirrors": [
                                    format!("{base}/primary-down/uv.tar.gz"),
                                    format!("{base}/fallback-ok/uv.tar.gz")
                                ],
                                "archive_format": "tar.gz",
                                "sha256": archive_sha,
                                "executable": exe_name("uv")
                            }
                        }
                    }
                ]
            })
            .to_string(),
        )
        .unwrap();

        let scoped = build_scoped_env_with_override(
            &runtimes_dir,
            &bin_dir,
            "china_mainland",
            Some(&override_path),
        );
        assert_eq!(
            scoped.get("NPM_CONFIG_REGISTRY").map(String::as_str),
            Some("https://hot-npm.example.cn")
        );
        assert_eq!(
            scoped.get("HF_ENDPOINT").map(String::as_str),
            Some("https://hot-hf.example.cn")
        );
        assert_eq!(
            scoped.get("WPMMCC_MIRROR_PRESET").map(String::as_str),
            Some("china_mainland")
        );
        assert_eq!(
            scoped.get("WPMMCC_MIRRORS_MANIFEST_PATH").map(String::as_str),
            Some(override_path.to_string_lossy().as_ref())
        );
        let reg_conf = fs::read_to_string(scoped.get("CONTAINERS_REGISTRIES_CONF").unwrap()).unwrap();
        assert!(reg_conf.contains("hot-mirror.example.cn"));
        assert!(reg_conf.contains("ghcr.hot.example.cn"));
        let daemon_hint =
            fs::read_to_string(runtimes_dir.join("docker/daemon-mirrors.json")).unwrap();
        assert!(daemon_hint.contains("https://hot-mirror.example.cn"));

        let rep = install_managed_runtime(
            "uv",
            &runtimes_dir,
            &bin_dir,
            "china_mainland",
            None,
            None,
            None,
            Some(&override_path),
        )
        .await
        .expect("multi-cn_mirrors fallback should succeed on second mirror");
        assert!(rep.source_url.ends_with("/fallback-ok/uv.tar.gz"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn p2_managed_configs_and_extended_cn_mirrors_work_and_clean_on_global() {
        let dir = temp_dir("p2-managed-configs");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");

        let env_cn = build_scoped_env(&runtimes_dir, &bin_dir, "china_mainland");
        assert_eq!(
            env_cn.get("PUB_HOSTED_URL").map(String::as_str),
            Some("https://pub.flutter-io.cn")
        );
        assert_eq!(
            env_cn.get("PLAYWRIGHT_DOWNLOAD_HOST").map(String::as_str),
            Some("https://npmmirror.com/mirrors/playwright")
        );
        assert_eq!(
            env_cn.get("ELECTRON_MIRROR").map(String::as_str),
            Some("https://npmmirror.com/mirrors/electron/")
        );
        assert_eq!(
            env_cn.get("NUGET_MIRROR_URL").map(String::as_str),
            Some("https://repo.huaweicloud.com/repository/nuget/v3/index.json")
        );
        assert_eq!(
            env_cn.get("TORCH_CUDA_INDEX_URL").map(String::as_str),
            Some("https://mirrors.aliyun.com/pytorch-wheels/cu124/")
        );
        assert!(env_cn.contains_key("COMPOSER_HOME"));
        assert!(env_cn.contains_key("MAVEN_ARGS"));
        assert!(env_cn.contains_key("GRADLE_USER_HOME"));
        assert!(env_cn.contains_key("WPMMCC_NUGET_CONFIG_FILE"));
        assert!(env_cn.contains_key("WPMMCC_APT_MIRROR"));
        assert!(env_cn.contains_key("WPMMCC_ALPINE_MIRROR"));

        let composer_json = fs::read_to_string(runtimes_dir.join("composer/config.json")).unwrap();
        assert!(composer_json.contains("https://mirrors.aliyun.com/composer/"));
        let maven_xml = fs::read_to_string(runtimes_dir.join("maven/settings.xml")).unwrap();
        assert!(maven_xml.contains("https://maven.aliyun.com/repository/public"));
        let gradle_init =
            fs::read_to_string(runtimes_dir.join("gradle/init.d/wpmmcc-mirrors.gradle")).unwrap();
        assert!(gradle_init.contains("https://maven.aliyun.com/repository/public"));
        let nuget_cfg = fs::read_to_string(runtimes_dir.join("nuget/NuGet.Config")).unwrap();
        assert!(nuget_cfg.contains("https://repo.huaweicloud.com/repository/nuget/v3/index.json"));

        // ModelScope Ollama CN alias resolution
        assert_eq!(
            resolve_ollama_cn_pull_model("qwen2.5:7b-instruct-q4_K_M", "china_mainland", None)
                .as_deref(),
            Some("modelscope.cn/Qwen/Qwen2.5-7B-Instruct-GGUF:Q4_K_M")
        );
        assert_eq!(
            resolve_ollama_cn_pull_model("qwen2.5:7b-instruct-q4_K_M", "global", None),
            None
        );

        // Switching to global cleans managed config files without removing runtimes_dir itself
        let env_global = build_scoped_env(&runtimes_dir, &bin_dir, "global");
        assert!(!env_global.contains_key("COMPOSER_HOME"));
        assert!(!env_global.contains_key("MAVEN_ARGS"));
        assert!(!env_global.contains_key("GRADLE_USER_HOME"));
        assert!(!env_global.contains_key("WPMMCC_NUGET_CONFIG_FILE"));
        assert!(!runtimes_dir.join("composer/config.json").exists());
        assert!(!runtimes_dir.join("maven/settings.xml").exists());
        assert!(!runtimes_dir.join("gradle/init.d/wpmmcc-mirrors.gradle").exists());
        assert!(!runtimes_dir.join("nuget/NuGet.Config").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn global_regions_ewma_circuit_breaker_and_dynamic_failover() {
        let dir = temp_dir("global-scheduler");
        let manifest_path = dir.join("mirrors.json");
        let health_path = dir.join("mirror-health.json");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");

        // Embedded v2.2 manifest covers all 4 canonical global regions & candidate pools.
        let embedded = load_mirrors_manifest(None).unwrap();
        assert_eq!(embedded.schema_version, "2.2");
        for reg in CANONICAL_MIRROR_REGIONS {
            assert!(embedded.regions.contains_key(*reg), "missing region {reg}");
            assert!(!embedded.regions[*reg].probe_anchors.is_empty());
            assert!(!embedded.regions[*reg].apt_mirrors.is_empty());
            assert!(!embedded.regions[*reg].alpine_mirrors.is_empty());
        }
        assert!(
            embedded
                .layers
                .containers
                .prefix_mirror_candidates_cn
                .get("ghcr.io")
                .is_some_and(|v| v.len() >= 2)
        );

        // 1. Canonical health key normalizes bare container hosts, /v2/, sparse+, and ,direct
        assert_eq!(
            canonical_mirror_health_key("ghcr.1ms.run"),
            canonical_mirror_health_key("https://ghcr.1ms.run/v2/")
        );
        assert_eq!(
            canonical_mirror_health_key("sparse+https://mirrors.tuna.tsinghua.edu.cn/crates.io-index/"),
            "https://mirrors.tuna.tsinghua.edu.cn/crates.io-index"
        );
        assert_eq!(
            canonical_mirror_health_key("https://goproxy.cn,direct"),
            "https://goproxy.cn"
        );

        // 2. Circuit breaker trips after 2 consecutive failures -> shifts primary PIP & ghcr.io prefix
        let mut health = MirrorHealthState::default();
        let now = current_unix_secs();
        apply_mirror_outcome_to_state(
            &mut health,
            &MirrorOutcome {
                url: "https://pypi.tuna.tsinghua.edu.cn/simple",
                layer: "package_managers",
                region: "china_mainland",
                ok: false,
                latency_ms: 1500,
                error: Some("HTTP 502"),
            },
            now,
        );
        assert!(!is_mirror_tripped(&health, "https://pypi.tuna.tsinghua.edu.cn/simple", now));
        apply_mirror_outcome_to_state(
            &mut health,
            &MirrorOutcome {
                url: "https://pypi.tuna.tsinghua.edu.cn/simple",
                layer: "package_managers",
                region: "china_mainland",
                ok: false,
                latency_ms: 1500,
                error: Some("HTTP 502"),
            },
            now,
        );
        assert!(is_mirror_tripped(&health, "https://pypi.tuna.tsinghua.edu.cn/simple", now));

        apply_mirror_outcome_to_state(
            &mut health,
            &MirrorOutcome {
                url: "ghcr.m.daocloud.io",
                layer: "containers",
                region: "china_mainland",
                ok: false,
                latency_ms: 2000,
                error: Some("timeout"),
            },
            now,
        );
        apply_mirror_outcome_to_state(
            &mut health,
            &MirrorOutcome {
                url: "https://ghcr.m.daocloud.io/v2/",
                layer: "containers",
                region: "china_mainland",
                ok: false,
                latency_ms: 2000,
                error: Some("timeout"),
            },
            now,
        );
        assert!(is_mirror_tripped(&health, "ghcr.m.daocloud.io", now));

        // 3. Auto region detection overrides host locale/timezone within TTL
        health.auto_detected_region = Some("china_mainland".to_string());
        health.auto_detected_at_unix = Some(now);
        save_mirror_health(&health_path, &health).unwrap();

        fs::write(&manifest_path, EMBEDDED_MIRRORS_JSON).unwrap();
        assert!(effective_is_china_mainland_with_override("auto", Some(&manifest_path)));

        let scoped_cn =
            build_scoped_env_with_override(&runtimes_dir, &bin_dir, "auto", Some(&manifest_path));
        assert_eq!(
            scoped_cn.get("WPMMCC_EFFECTIVE_REGION").map(String::as_str),
            Some("china_mainland")
        );
        assert_eq!(
            scoped_cn.get("PIP_INDEX_URL").map(String::as_str),
            Some("https://mirrors.aliyun.com/pypi/simple/"),
            "tripped TUNA PyPI must fail over automatically to Aliyun"
        );
        let (rewritten, proxy_used) = rewrite_container_image_for_region_with_health(
            "ghcr.io/muchobien/pocketbase:0.22.27",
            "china_mainland",
            &embedded,
            Some(&health),
            &[],
        );
        assert_eq!(rewritten, "ghcr.1ms.run/muchobien/pocketbase:0.22.27");
        assert_eq!(
            proxy_used,
            Some(("ghcr.io".to_string(), "ghcr.1ms.run".to_string()))
        );

        // Switching to ap_east / eu_west selects regional APT/Alpine mirrors & official registries
        let scoped_eu =
            build_scoped_env_with_override(&runtimes_dir, &bin_dir, "eu_west", Some(&manifest_path));
        assert_eq!(
            scoped_eu.get("WPMMCC_EFFECTIVE_REGION").map(String::as_str),
            Some("eu_west")
        );
        assert_eq!(
            scoped_eu.get("WPMMCC_APT_MIRROR").map(String::as_str),
            Some("https://ftp.fau.de/debian")
        );
        assert_eq!(
            scoped_eu.get("WPMMCC_ALPINE_MIRROR").map(String::as_str),
            Some("https://ftp.halifax.rwth-aachen.de/alpine")
        );
        assert_eq!(
            scoped_eu.get("PIP_INDEX_URL").map(String::as_str),
            Some("https://pypi.org/simple")
        );

        let scoped_ap =
            build_scoped_env_with_override(&runtimes_dir, &bin_dir, "ap_east", Some(&manifest_path));
        assert_eq!(
            scoped_ap.get("WPMMCC_APT_MIRROR").map(String::as_str),
            Some("https://ftp.jaist.ac.jp/debian")
        );

        // Region evaluation picks lowest median latency region (e.g. VPN to HK -> ap_east wins over slow CN)
        let mut probes = BTreeMap::new();
        probes.insert("china_mainland".to_string(), vec![(true, 260), (true, 290)]);
        probes.insert("ap_east".to_string(), vec![(true, 35), (true, 45), (true, 55)]);
        probes.insert("na_global".to_string(), vec![(true, 180), (true, 200)]);
        let (best_reg, scores) =
            evaluate_best_region_from_probes(&embedded, &probes, true).unwrap();
        assert_eq!(best_reg, "ap_east");
        assert!(scores["ap_east"] < scores["china_mainland"]);

        let route = build_mirror_route_status_report("auto", Some(&manifest_path), false);
        assert_eq!(route.effective_region, "china_mainland");
        assert_eq!(route.detection_source, "network_probe");
        assert!(route
            .endpoint_health
            .iter()
            .any(|ep| ep.status == "tripped" && ep.url.contains("pypi.tuna")));
        assert!(!route.providers.is_empty(), "provider hubs must populate route report");

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn smart_install_resolves_dynamic_node_version_from_mirror_index_and_verifies_sha256() {
        let dir = temp_dir("dynamic-node-install");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        let manifest_path = dir.join("mirrors.json");

        let (os_tok, arch_tok) = smart_resolver::canonical_os_arch(None, None);
        let node_os = match os_tok.as_str() {
            "darwin" => "darwin",
            "windows" => "win",
            _ => "linux",
        };
        let node_arch = if arch_tok == "arm64" { "arm64" } else { "x64" };
        let filename = format!("node-v20.19.5-{node_os}-{node_arch}.tar.gz");
        let wrapper = format!("node-v20.19.5-{node_os}-{node_arch}");

        let tar_bytes = if cfg!(target_os = "windows") {
            let mut raw = Vec::new();
            {
                let enc = flate2::write::GzEncoder::new(&mut raw, flate2::Compression::default());
                let mut tb = tar::Builder::new(enc);
                let exe_rel = format!("{wrapper}/node.exe");
                let mut hdr = tar::Header::new_gnu();
                let body = b"mock-node-exe";
                hdr.set_size(body.len() as u64);
                hdr.set_mode(0o755);
                hdr.set_cksum();
                tb.append_data(&mut hdr, &exe_rel, &body[..]).unwrap();
                tb.into_inner().unwrap().finish().unwrap();
            }
            raw
        } else {
            let mut raw = Vec::new();
            {
                let enc = flate2::write::GzEncoder::new(&mut raw, flate2::Compression::default());
                let mut tb = tar::Builder::new(enc);
                for (rel, body) in [
                    (format!("{wrapper}/bin/node"), b"#!/bin/sh\necho v20.19.5\n".as_slice()),
                    (format!("{wrapper}/bin/npm"), b"#!/bin/sh\necho 10.8.2\n".as_slice()),
                ] {
                    let mut hdr = tar::Header::new_gnu();
                    hdr.set_size(body.len() as u64);
                    hdr.set_mode(0o755);
                    hdr.set_cksum();
                    tb.append_data(&mut hdr, &rel, body).unwrap();
                }
                tb.into_inner().unwrap().finish().unwrap();
            }
            raw
        };
        let sha_hex = {
            let mut h = Sha256::new();
            h.update(&tar_bytes);
            h.finalize().iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
        };
        let shasums_txt = format!("{sha_hex}  {filename}\n");
        let index_json = serde_json::json!([
            {
                "version": "v22.14.0",
                "lts": "Jod",
                "files": [format!("{node_os}-{node_arch}")]
            },
            {
                "version": "v20.19.5",
                "lts": "Iron",
                "files": [format!("{node_os}-{node_arch}")]
            }
        ])
        .to_string();

        let archive_payload = tar_bytes.clone();
        let file_route = format!("/mirrors/node/v20.19.5/{filename}");
        let idx_clone = index_json.clone();
        let sha_clone = shasums_txt.clone();
        let app = Router::new()
            .route(
                "/mirrors/node/index.json",
                get(move || {
                    let s = idx_clone.clone();
                    async move { (StatusCode::OK, s) }
                }),
            )
            .route(
                "/mirrors/node/v20.19.5/SHASUMS256.txt",
                get(move || {
                    let s = sha_clone.clone();
                    async move { (StatusCode::OK, s) }
                }),
            )
            .route(
                &file_route,
                head(|| async { StatusCode::OK }).get(move || {
                    let b = archive_payload.clone();
                    async move { (StatusCode::OK, b) }
                }),
            );
        let base = spawn_test_server(app).await;

        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "2.2",
                "providers": {
                    "npmmirror": {
                        "display_name": "Mock npmmirror",
                        "base_url": base,
                        "regions": ["china_mainland"],
                        "ecosystems": ["node"],
                        "paths": {
                            "node_dist": format!("{base}/mirrors/node/")
                        }
                    }
                },
                "layers": {
                    "binaries": {},
                    "containers": {},
                    "package_managers": {
                        "cn": {
                            "CONDA_MAIN_MIRROR": "https://mirrors.tuna.tsinghua.edu.cn/anaconda/pkgs/main",
                            "CONDA_FORGE_MIRROR": "https://mirrors.tuna.tsinghua.edu.cn/anaconda/cloud/conda-forge",
                            "CRAN_MIRROR_URL": "https://mirrors.tuna.tsinghua.edu.cn/CRAN/",
                            "HOMEBREW_API_DOMAIN": "https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles/api"
                        }
                    }
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let rep = install_managed_runtime_with_version(
            "node",
            &runtimes_dir,
            &bin_dir,
            "china_mainland",
            None,
            None,
            None,
            Some(&manifest_path),
            Some("20"),
        )
        .await
        .expect("dynamic Node v20 install from mirror index must succeed");
        assert_eq!(rep.tool_id, "node");
        assert_eq!(rep.version, "v20.19.5");
        assert_eq!(rep.sha256, sha_hex);

        let scoped = build_scoped_env_with_hardware(
            &runtimes_dir,
            &bin_dir,
            "china_mainland",
            Some(&manifest_path),
            Some("cpu"),
        );
        assert!(scoped.contains_key("CONDARC"));
        assert!(scoped.contains_key("R_PROFILE_USER"));
        assert_eq!(
            scoped.get("HOMEBREW_API_DOMAIN").map(String::as_str),
            Some("https://mirrors.tuna.tsinghua.edu.cn/homebrew-bottles/api")
        );

        let _ = fs::remove_dir_all(dir);
    }
}
