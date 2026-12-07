//! Provider-based smart mirror discovery, version/artifact resolution, and cross-mirror compatibility analysis.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use wpmmcc_protocol::{
    CapabilityAtom, HardwareReport, MirrorCompatIssueDto, MirrorCompatReport,
    MirrorProviderSummaryDto, MirrorResolveCandidateDto, MirrorResolveReport,
};

use crate::{
    EMBEDDED_CAPABILITY_CATALOG_JSON, MirrorHealthState, MirrorOutcome, MirrorsManifest,
    RuntimeError, canonical_mirror_health_key, current_unix_secs, is_mirror_tripped,
    is_safe_mirror_url, is_valid_sha256_hex, load_mirror_health, load_mirrors_manifest,
    mirror_health_path_from_override, normalize_mirror_preset, order_candidates_by_health,
    parse_and_validate_capability_catalog, record_mirror_outcome, resolve_catalog_url,
    resolve_effective_region_with_source, select_best_healthy_candidate,
};

const MAX_SCAN_FILE_BYTES: u64 = 256 * 1024;

/// Smart mirror provider hub metadata (`providers.<id>` inside `registry/mirrors.json`).
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MirrorProviderSpec {
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub base_url: String,
    #[serde(default)]
    pub regions: Vec<String>,
    #[serde(default)]
    pub ecosystems: Vec<String>,
    #[serde(default)]
    pub paths: BTreeMap<String, String>,
}

/// Request payload for `smart_resolve_mirror_resource`.
#[derive(Debug, Clone, Default)]
pub struct SmartResolveRequest {
    pub kind: String,
    pub query: String,
    pub version: Option<String>,
    pub preset: String,
    pub target_os: Option<String>,
    pub target_arch: Option<String>,
    pub cuda: Option<String>,
    pub override_path: Option<PathBuf>,
}

/// Request parameters for `analyze_mirror_compatibility`.
#[derive(Debug, Clone, Default)]
pub struct CompatCheckInput<'a> {
    pub project_dir: Option<&'a Path>,
    pub preset: &'a str,
    pub override_path: Option<&'a Path>,
    pub hardware: Option<&'a HardwareReport>,
    pub target_tool: Option<&'a str>,
    pub target_version: Option<&'a str>,
    pub check_remote: bool,
}

/// Summarize provider hubs together with aggregated EWMA health across all child endpoints.
pub fn summarize_providers(
    manifest: &MirrorsManifest,
    health: &MirrorHealthState,
    now_unix: u64,
) -> Vec<MirrorProviderSummaryDto> {
    let mut out = Vec::with_capacity(manifest.providers.len());
    for (id, spec) in &manifest.providers {
        let base_key = canonical_mirror_health_key(&spec.base_url);
        let mut lat_sum: u64 = 0;
        let mut lat_cnt: u64 = 0;
        let mut any_tripped = false;
        let mut any_degraded = false;
        let mut matched_hosts = vec![base_key.clone()];
        for path_val in spec.paths.values() {
            let clean = path_val.trim();
            if clean.contains("://") {
                let k = canonical_mirror_health_key(clean);
                if !k.is_empty() && !matched_hosts.contains(&k) {
                    matched_hosts.push(k);
                }
            }
        }
        for (ep_key, ep) in &health.endpoints {
            let belongs = matched_hosts
                .iter()
                .any(|h| !h.is_empty() && (ep_key == h || ep_key.starts_with(&format!("{h}/"))));
            if !belongs {
                continue;
            }
            if ep.cooldown_until_unix.is_some_and(|u| u > now_unix) {
                any_tripped = true;
            } else if ep.consecutive_failures > 0 {
                any_degraded = true;
            }
            if let Some(ms) = ep.ewma_latency_ms {
                lat_sum += ms as u64;
                lat_cnt += 1;
            }
        }
        let status = if any_tripped {
            "tripped"
        } else if any_degraded {
            "degraded"
        } else if lat_cnt > 0 {
            "healthy"
        } else {
            "ready"
        };
        out.push(MirrorProviderSummaryDto {
            provider_id: id.clone(),
            display_name: spec.display_name.clone(),
            base_url: spec.base_url.clone(),
            regions: spec.regions.clone(),
            ecosystems: spec.ecosystems.clone(),
            health_status: status.to_string(),
            ewma_latency_ms: (lat_cnt > 0).then(|| (lat_sum / lat_cnt) as u32),
        });
    }
    out
}

/// Normalize OS/Arch strings into `(node_os, node_arch)` and `(go_os, go_arch)` tokens.
pub fn canonical_os_arch(os_opt: Option<&str>, arch_opt: Option<&str>) -> (String, String) {
    let raw_os = os_opt.unwrap_or(std::env::consts::OS).trim().to_ascii_lowercase();
    let os = match raw_os.as_str() {
        "macos" | "darwin" => "darwin".to_string(),
        "windows" | "win" | "win32" => "windows".to_string(),
        _ => "linux".to_string(),
    };
    let raw_arch = arch_opt
        .unwrap_or(std::env::consts::ARCH)
        .trim()
        .to_ascii_lowercase();
    let arch = match raw_arch.as_str() {
        "aarch64" | "arm64" => "arm64".to_string(),
        "x86_64" | "amd64" | "x64" => "amd64".to_string(),
        other => other.to_string(),
    };
    (os, arch)
}

fn node_platform_slug(os: &str, arch: &str) -> (&'static str, &'static str, &'static str) {
    let n_os = match os {
        "darwin" => "darwin",
        "windows" => "win",
        _ => "linux",
    };
    let n_arch = match arch {
        "arm64" => "arm64",
        _ => "x64",
    };
    let ext = if n_os == "win" { "zip" } else { "tar.gz" };
    (n_os, n_arch, ext)
}

/// Parse dotted numeric tuples (`"v20.19.5"` / `"go1.23.4"` / `"3.11.2"`) cleanly into `(major, minor, patch)`.
pub fn parse_semver_tuple(raw: &str) -> Option<(u64, u64, u64)> {
    let mut s = raw.trim();
    if let Some(rest) = s.strip_prefix("go") {
        s = rest;
    }
    s = s.trim_start_matches(['v', 'V', '=', '^', '~']);
    let core = s
        .split(['-', '+', ' '])
        .next()
        .unwrap_or("")
        .trim();
    if core.is_empty() {
        return None;
    }
    let mut parts = core.split('.');
    let major = parts.next()?.trim().parse::<u64>().ok()?;
    let minor = parts
        .next()
        .and_then(|p| p.trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().ok())
        .unwrap_or(0);
    let patch = parts
        .next()
        .and_then(|p| p.trim_end_matches(|c: char| !c.is_ascii_digit()).parse::<u64>().ok())
        .unwrap_or(0);
    Some((major, minor, patch))
}

fn version_part_count(raw: &str) -> usize {
    let s = raw
        .trim()
        .trim_start_matches("go")
        .trim_start_matches(['v', 'V', '=', '^', '~', '>', '<'])
        .split(['-', '+', ' '])
        .next()
        .unwrap_or("");
    if s.is_empty() {
        0
    } else {
        s.split('.').count()
    }
}

/// Match a candidate version string (`"v20.19.5"`, `"go1.23.4"`, `"0.6.3"`) against prefixes or comparators
/// such as `"20"`, `"1.23"`, `">=20 <22"`, `"^20"`, `"~1.23"`, `"lts"`, or `"latest"`.
pub fn version_matches_constraint(candidate: &str, constraint: &str) -> bool {
    let clean_req = constraint.trim();
    if clean_req.is_empty()
        || clean_req.eq_ignore_ascii_case("latest")
        || clean_req.eq_ignore_ascii_case("*")
        || clean_req.eq_ignore_ascii_case("lts")
    {
        return true;
    }
    let Some(cand) = parse_semver_tuple(candidate) else {
        return false;
    };

    // Support comma/space-separated comparator clauses: `>=20, <22` or `>=3.10 <3.13`
    let normalized = clean_req.replace(',', " ");
    let clauses: Vec<&str> = normalized.split_whitespace().collect();
    for clause in clauses {
        if let Some(rest) = clause.strip_prefix(">=") {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand < req {
                return false;
            }
        } else if let Some(rest) = clause.strip_prefix("<=") {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand > req {
                return false;
            }
        } else if let Some(rest) = clause.strip_prefix('>') {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand <= req {
                return false;
            }
        } else if let Some(rest) = clause.strip_prefix('<') {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand >= req {
                return false;
            }
        } else if let Some(rest) = clause.strip_prefix('^') {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand < req || cand.0 != req.0 {
                return false;
            }
        } else if let Some(rest) = clause.strip_prefix('~') {
            let Some(req) = parse_semver_tuple(rest) else {
                return false;
            };
            if cand < req || cand.0 != req.0 || cand.1 != req.1 {
                return false;
            }
        } else {
            let stripped = clause.trim_start_matches(['=', 'v', 'V']);
            let Some(req) = parse_semver_tuple(stripped) else {
                return false;
            };
            let parts = version_part_count(stripped);
            match parts {
                1 => {
                    if cand.0 != req.0 {
                        return false;
                    }
                }
                2 => {
                    if cand.0 != req.0 || cand.1 != req.1 {
                        return false;
                    }
                }
                _ => {
                    if cand != req {
                        return false;
                    }
                }
            }
        }
    }
    true
}

#[derive(Debug, Deserialize)]
struct NodeIndexRow {
    version: String,
    #[serde(default)]
    lts: serde_json::Value,
    #[serde(default)]
    files: Vec<String>,
}

/// Select the newest matching Node.js release from `<dist>/index.json` for `(os, arch)`.
pub fn parse_node_index_and_select(
    index_json: &str,
    version_req: Option<&str>,
    os: &str,
    arch: &str,
) -> Option<(String, String, bool)> {
    let rows: Vec<NodeIndexRow> = serde_json::from_str(index_json).ok()?;
    let (n_os, n_arch, ext) = node_platform_slug(os, arch);
    let want_lts = version_req
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("lts"))
        || version_req.is_none_or(|v| v.trim().is_empty());
    let file_token = format!("{n_os}-{n_arch}");

    let mut best: Option<((u64, u64, u64), String, bool)> = None;
    for row in rows {
        let is_lts = row.lts.as_str().is_some() || row.lts.as_bool() == Some(true);
        if want_lts && !is_lts {
            continue;
        }
        if let Some(req) = version_req
            && !version_matches_constraint(&row.version, req)
        {
            continue;
        }
        if !row.files.is_empty() {
            let supports_plat = row.files.iter().any(|f| {
                f.starts_with(&file_token)
                    || (n_os == "linux" && f == &format!("linux-{n_arch}"))
                    || (n_os == "darwin" && f.starts_with("osx-") && f.contains(n_arch))
            });
            if !supports_plat {
                continue;
            }
        }
        if let Some(ver) = parse_semver_tuple(&row.version)
            && best.as_ref().is_none_or(|(b_ver, _, _)| ver > *b_ver)
        {
            best = Some((ver, row.version, is_lts));
        }
    }

    // If no LTS release matched an explicit non-LTS constraint (e.g. `23`), retry including non-LTS.
    if best.is_none() && version_req.is_some() {
        for row in serde_json::from_str::<Vec<NodeIndexRow>>(index_json).ok()? {
            if let Some(req) = version_req
                && !version_matches_constraint(&row.version, req)
            {
                continue;
            }
            if let Some(ver) = parse_semver_tuple(&row.version)
                && best.as_ref().is_none_or(|(b_ver, _, _)| ver > *b_ver)
            {
                let is_lts = row.lts.as_str().is_some() || row.lts.as_bool() == Some(true);
                best = Some((ver, row.version, is_lts));
            }
        }
    }

    let (_, tag, is_lts) = best?;
    let filename = format!("node-{tag}-{n_os}-{n_arch}.{ext}");
    Some((tag, filename, is_lts))
}

/// Extract the 64-char hex SHA256 digest for `target_filename` from an upstream `SHASUMS256.txt`.
pub fn parse_shasums256_for_filename(body: &str, target_filename: &str) -> Option<String> {
    for line in body.lines() {
        let mut parts = line.split_whitespace();
        let Some(hash) = parts.next() else {
            continue;
        };
        let Some(file) = parts.next() else {
            continue;
        };
        let clean_file = file.trim_start_matches('*');
        if clean_file == target_filename && is_valid_sha256_hex(hash) {
            return Some(hash.to_ascii_lowercase());
        }
    }
    None
}

#[derive(Debug, Deserialize)]
struct GoReleaseFile {
    filename: String,
    #[serde(default)]
    os: String,
    #[serde(default)]
    arch: String,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    kind: String,
}

#[derive(Debug, Deserialize)]
struct GoReleaseRow {
    version: String,
    #[serde(default)]
    stable: bool,
    #[serde(default)]
    files: Vec<GoReleaseFile>,
}

/// Select the newest matching stable Go archive from `/dl/?mode=json` with SHA256.
pub fn parse_go_dl_json_and_select(
    dl_json: &str,
    version_req: Option<&str>,
    os: &str,
    arch: &str,
) -> Option<(String, String, String)> {
    let rows: Vec<GoReleaseRow> = serde_json::from_str(dl_json).ok()?;
    let g_os = match os {
        "darwin" => "darwin",
        "windows" => "windows",
        _ => "linux",
    };
    let g_arch = match arch {
        "arm64" => "arm64",
        _ => "amd64",
    };
    struct BestGoCandidate {
        semver: (u64, u64, u64),
        version: String,
        filename: String,
        sha256: String,
    }
    let mut best: Option<BestGoCandidate> = None;
    for row in rows {
        if !row.stable && version_req.is_none_or(|v| v.trim().is_empty()) {
            continue;
        }
        if let Some(req) = version_req
            && !version_matches_constraint(&row.version, req)
        {
            continue;
        }
        let Some(file) = row.files.iter().find(|f| {
            f.kind == "archive"
                && f.os == g_os
                && f.arch == g_arch
                && is_valid_sha256_hex(&f.sha256)
        }) else {
            continue;
        };
        if let Some(ver) = parse_semver_tuple(&row.version)
            && best.as_ref().is_none_or(|b| ver > b.semver)
        {
            best = Some(BestGoCandidate {
                semver: ver,
                version: row.version.clone(),
                filename: file.filename.clone(),
                sha256: file.sha256.to_ascii_lowercase(),
            });
        }
    }
    best.map(|b| (b.version, b.filename, b.sha256))
}

/// Choose recommended PyTorch accelerator tag (`"cpu"` | `"cu118"` | `"cu121"` | `"cu124"` | `"cu126"`)
/// from explicit request + host OS/GPU telemetry.
pub fn choose_recommended_cuda_tag(
    explicit_cuda: Option<&str>,
    hardware: Option<&HardwareReport>,
    host_os: &str,
) -> String {
    if let Some(raw) = explicit_cuda.map(str::trim).filter(|s| !s.is_empty()) {
        let lower = raw.to_ascii_lowercase();
        match lower.as_str() {
            "cpu" => return "cpu".to_string(),
            "11.8" | "cu118" => return "cu118".to_string(),
            "12.1" | "cu121" => return "cu121".to_string(),
            "12.4" | "cu124" => return "cu124".to_string(),
            "12.6" | "cu126" => return "cu126".to_string(),
            _ => {}
        }
    }
    let clean_os = host_os.trim().to_ascii_lowercase();
    if clean_os == "macos" || clean_os == "darwin" {
        return "cpu".to_string();
    }
    if let Some(hw) = hardware {
        let has_nvidia = hw
            .gpus
            .iter()
            .any(|g| g.vendor.eq_ignore_ascii_case("nvidia") || g.name.to_ascii_lowercase().contains("nvidia"));
        return if has_nvidia {
            "cu124".to_string()
        } else {
            "cpu".to_string()
        };
    }
    // Without hardware confirmation on Windows/Linux, keep safe `cu124` default only if GPU likely, else `cpu`
    "cpu".to_string()
}

/// Resolve ordered PyTorch wheel index candidates for `(effective_region, cuda_tag)`.
pub fn select_pytorch_wheel_candidates(
    manifest: &MirrorsManifest,
    effective_region: &str,
    preset: &str,
    cuda_tag: &str,
    health: &MirrorHealthState,
) -> Vec<String> {
    let layer_key = if effective_region == "china_mainland"
        && normalize_mirror_preset(preset) != "global"
    {
        "cn"
    } else {
        "official"
    };
    let mut raw_list = manifest
        .layers
        .pytorch_wheels
        .get(layer_key)
        .and_then(|by_tag| by_tag.get(cuda_tag).or_else(|| by_tag.get("cpu")))
        .cloned()
        .unwrap_or_default();
    if let Some(official_list) = manifest
        .layers
        .pytorch_wheels
        .get("official")
        .and_then(|by_tag| by_tag.get(cuda_tag).or_else(|| by_tag.get("cpu")))
    {
        for url in official_list {
            if !raw_list.contains(url) {
                raw_list.push(url.clone());
            }
        }
    }
    if raw_list.is_empty() {
        raw_list.push(format!("https://download.pytorch.org/whl/{cuda_tag}/"));
    }
    order_candidates_by_health(&raw_list, health, current_unix_secs())
}

/// Select the healthiest Ubuntu / Ubuntu-Ports mirrors alongside Debian/Alpine OS mirrors.
pub fn select_os_distro_mirrors(
    manifest: &MirrorsManifest,
    effective_region: &str,
    preset: &str,
    health: &MirrorHealthState,
) -> (Option<String>, Option<String>) {
    if normalize_mirror_preset(preset) == "global" {
        return (None, None);
    }
    let now = current_unix_secs();
    let reg_prof = manifest.regions.get(effective_region);
    let mut ubuntu_pool: Vec<String> = reg_prof
        .map(|r| r.ubuntu_mirrors.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|s| is_safe_mirror_url(s.trim()))
        .collect();
    if ubuntu_pool.is_empty() && effective_region == "china_mainland" {
        ubuntu_pool = manifest
            .layers
            .containers
            .ubuntu_mirrors_cn
            .iter()
            .filter(|s| is_safe_mirror_url(s.trim()))
            .cloned()
            .collect();
    }
    let mut ports_pool: Vec<String> = reg_prof
        .map(|r| r.ubuntu_ports_mirrors.clone())
        .unwrap_or_default()
        .into_iter()
        .filter(|s| is_safe_mirror_url(s.trim()))
        .collect();
    if ports_pool.is_empty() && effective_region == "china_mainland" {
        ports_pool = manifest
            .layers
            .containers
            .ubuntu_ports_mirrors_cn
            .iter()
            .filter(|s| is_safe_mirror_url(s.trim()))
            .cloned()
            .collect();
    }
    (
        select_best_healthy_candidate(&ubuntu_pool, health, now),
        select_best_healthy_candidate(&ports_pool, health, now),
    )
}

fn provider_url_for_capability(
    manifest: &MirrorsManifest,
    provider_id: &str,
    cap_key: &str,
) -> Option<String> {
    let spec = manifest.providers.get(provider_id)?;
    let val = spec.paths.get(cap_key)?;
    if val.contains("://") {
        Some(val.clone())
    } else {
        Some(format!(
            "{}/{}",
            spec.base_url.trim_end_matches('/'),
            val.trim_start_matches('/')
        ))
    }
}

fn is_loopback_or_https(url: &str) -> bool {
    url.starts_with("http://127.0.0.1")
        || url.starts_with("http://localhost")
        || is_safe_mirror_url(url)
}

async fn fetch_json_timed(
    client: &reqwest::Client,
    url: &str,
    accept_json: bool,
    health_path: Option<&Path>,
    layer: &str,
    region: &str,
) -> Result<(serde_json::Value, u32), RuntimeError> {
    let started = Instant::now();
    let mut req = client.get(url);
    if accept_json {
        req = req.header("Accept", "application/vnd.pypi.simple.v1+json, application/json");
    }
    let res = req.send().await;
    let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match res {
        Ok(resp) if resp.status().is_success() => {
            let parsed = resp.json::<serde_json::Value>().await.map_err(|e| {
                let msg = format!("解析索引 JSON 失败: {e}");
                record_mirror_outcome(
                    health_path,
                    &MirrorOutcome {
                        url,
                        layer,
                        region,
                        ok: false,
                        latency_ms: ms,
                        error: Some(&msg),
                    },
                );
                RuntimeError::Manifest(msg)
            })?;
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: true,
                    latency_ms: ms,
                    error: None,
                },
            );
            Ok((parsed, ms))
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let err_s = format!("HTTP {code}");
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: false,
                    latency_ms: ms,
                    error: Some(&err_s),
                },
            );
            Err(RuntimeError::BadStatus(code))
        }
        Err(e) => {
            let err_s = e.to_string();
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: false,
                    latency_ms: ms,
                    error: Some(&err_s),
                },
            );
            Err(RuntimeError::Http(e))
        }
    }
}

async fn fetch_text_timed(
    client: &reqwest::Client,
    url: &str,
    health_path: Option<&Path>,
    layer: &str,
    region: &str,
) -> Result<(String, u32), RuntimeError> {
    let started = Instant::now();
    let res = client.get(url).send().await;
    let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
    match res {
        Ok(resp) if resp.status().is_success() => {
            let text = resp.text().await?;
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: true,
                    latency_ms: ms,
                    error: None,
                },
            );
            Ok((text, ms))
        }
        Ok(resp) => {
            let code = resp.status().as_u16();
            let err_s = format!("HTTP {code}");
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: false,
                    latency_ms: ms,
                    error: Some(&err_s),
                },
            );
            Err(RuntimeError::BadStatus(code))
        }
        Err(e) => {
            let err_s = e.to_string();
            record_mirror_outcome(
                health_path,
                &MirrorOutcome {
                    url,
                    layer,
                    region,
                    ok: false,
                    latency_ms: ms,
                    error: Some(&err_s),
                },
            );
            Err(RuntimeError::Http(e))
        }
    }
}

/// Normalize ModelScope repo files payload to determine available quantization tag (`Q4_K_M`, `Q8_0`, etc.).
pub fn pick_modelscope_gguf_quant(files: &[String], preferred_quant: Option<&str>) -> Option<String> {
    let ggufs: Vec<&str> = files
        .iter()
        .map(String::as_str)
        .filter(|name| name.to_ascii_lowercase().ends_with(".gguf"))
        .collect();
    if ggufs.is_empty() {
        return None;
    }
    let prefs: Vec<String> = match preferred_quant.map(str::trim).filter(|s| !s.is_empty()) {
        Some(q) => vec![q.to_ascii_uppercase(), "Q4_K_M".into(), "Q8_0".into()],
        None => vec!["Q4_K_M".into(), "Q8_0".into(), "Q4_0".into()],
    };
    for quant in prefs {
        let lower_q = quant.to_ascii_lowercase();
        if ggufs.iter().any(|f| f.to_ascii_lowercase().contains(&lower_q)) {
            return Some(quant);
        }
    }
    Some("Q4_K_M".to_string())
}

/// Resolve curated + dynamic mirror resources & verified versions across healthy provider hubs.
pub async fn smart_resolve_mirror_resource(
    req: &SmartResolveRequest,
) -> Result<MirrorResolveReport, RuntimeError> {
    let clean_kind = req.kind.trim().to_ascii_lowercase();
    let clean_query = req.query.trim();
    if clean_query.is_empty() {
        return Err(RuntimeError::Manifest("mirror.resolve 缺少 query 参数".into()));
    }

    let manifest = load_mirrors_manifest(req.override_path.as_deref())?;
    let override_ref = req.override_path.as_deref();
    let health_path = mirror_health_path_from_override(override_ref);
    let health = load_mirror_health(health_path.as_deref());
    let now = current_unix_secs();
    let preset_eff = if req.preset.trim().is_empty() {
        "auto"
    } else {
        req.preset.trim()
    };
    let (effective_region, _) = resolve_effective_region_with_source(preset_eff, override_ref);
    let use_cn =
        effective_region == "china_mainland" && normalize_mirror_preset(preset_eff) != "global";
    let (os_tok, arch_tok) = canonical_os_arch(req.target_os.as_deref(), req.target_arch.as_deref());
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("wpmmcc-smart-mirror/1.0")
        .build()?;

    match clean_kind.as_str() {
        "runtime" => resolve_runtime_resource(
            &client,
            &manifest,
            &health,
            health_path.as_deref(),
            &effective_region,
            preset_eff,
            use_cn,
            clean_query,
            req.version.as_deref(),
            &os_tok,
            &arch_tok,
            now,
        )
        .await,
        "pypi" => {
            resolve_pypi_resource(
                &client,
                &manifest,
                &health,
                health_path.as_deref(),
                &effective_region,
                use_cn,
                clean_query,
                req.version.as_deref(),
                now,
            )
            .await
        }
        "npm" => {
            resolve_npm_resource(
                &client,
                &manifest,
                &health,
                health_path.as_deref(),
                &effective_region,
                use_cn,
                clean_query,
                req.version.as_deref(),
                now,
            )
            .await
        }
        "pytorch" => {
            let cuda_tag = choose_recommended_cuda_tag(req.cuda.as_deref(), None, &os_tok);
            let ordered = select_pytorch_wheel_candidates(
                &manifest,
                &effective_region,
                preset_eff,
                &cuda_tag,
                &health,
            );
            let primary = ordered.first().cloned();
            let candidates = ordered
                .into_iter()
                .map(|url| MirrorResolveCandidateDto {
                    version: cuda_tag.clone(),
                    url,
                    provider_id: "pytorch_wheels".into(),
                    sha256: None,
                    latency_ms: None,
                    verified: true,
                    os: Some(os_tok.clone()),
                    arch: Some(arch_tok.clone()),
                    note: Some(format!("pip/uv --index-url ({cuda_tag})")),
                })
                .collect();
            Ok(MirrorResolveReport {
                kind: "pytorch".into(),
                query: clean_query.to_string(),
                requested_version: req.version.clone(),
                effective_region,
                resolved_version: Some(cuda_tag),
                resolved_url: primary,
                sha256: None,
                provider_id: Some("pytorch_wheels".into()),
                source_mode: "provider_template".into(),
                candidates,
                warnings: vec![],
            })
        }
        "ollama" => {
            resolve_ollama_resource(
                &client,
                &manifest,
                health_path.as_deref(),
                &effective_region,
                use_cn,
                clean_query,
                req.version.as_deref(),
            )
            .await
        }
        "huggingface" | "hf" => {
            resolve_huggingface_resource(
                &client,
                &manifest,
                health_path.as_deref(),
                &effective_region,
                use_cn,
                clean_query,
            )
            .await
        }
        other => Err(RuntimeError::Manifest(format!(
            "不支持的资源解析类型 `{other}`，可选 runtime / pypi / npm / pytorch / ollama / huggingface"
        ))),
    }
}

#[allow(clippy::too_many_arguments)]
async fn resolve_runtime_resource(
    client: &reqwest::Client,
    manifest: &MirrorsManifest,
    health: &MirrorHealthState,
    health_path: Option<&Path>,
    effective_region: &str,
    preset: &str,
    use_cn: bool,
    query: &str,
    version_req: Option<&str>,
    os_tok: &str,
    arch_tok: &str,
    now: u64,
) -> Result<MirrorResolveReport, RuntimeError> {
    let tool = query.trim().to_ascii_lowercase();
    let mut warnings = Vec::new();

    // 1. Check verified curated catalog first when matching version (or no specific version constraint).
    if let Some(entry) = manifest.catalog.iter().find(|e| e.tool_id == tool) {
        let matches_catalog = version_req
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .is_none_or(|req| version_matches_constraint(&entry.version, req));
        if matches_catalog && entry.effective_install_kind() == "managed_archive" {
            let plat_key = crate::platform_key_for(os_tok, arch_tok);
            let plat_asset = entry.platforms.get(&plat_key);
            let official_url = plat_asset
                .map(|a| a.url.trim().to_string())
                .unwrap_or_else(|| resolve_catalog_url(&entry.official));
            let cn_urls = plat_asset
                .map(|a| a.effective_cn_urls())
                .unwrap_or_else(|| {
                    entry
                        .effective_cn_url_templates()
                        .into_iter()
                        .map(|t| resolve_catalog_url(&t))
                        .collect()
                });
            let sha = plat_asset
                .map(|a| a.sha256.trim().to_ascii_lowercase())
                .filter(|s| is_valid_sha256_hex(s));
            let ordered = if use_cn {
                let mut pool = cn_urls;
                pool.push(official_url);
                order_candidates_by_health(&pool, health, now)
            } else {
                let mut pool = vec![official_url];
                pool.extend(cn_urls);
                order_candidates_by_health(&pool, health, now)
            };
            let primary = ordered.first().cloned();
            let candidates = ordered
                .into_iter()
                .map(|url| MirrorResolveCandidateDto {
                    version: entry.version.clone(),
                    url,
                    provider_id: "catalog".into(),
                    sha256: sha.clone(),
                    latency_ms: None,
                    verified: sha.is_some(),
                    os: Some(os_tok.into()),
                    arch: Some(arch_tok.into()),
                    note: Some(entry.display_name.clone()),
                })
                .collect();
            return Ok(MirrorResolveReport {
                kind: "runtime".into(),
                query: tool,
                requested_version: version_req.map(ToOwned::to_owned),
                effective_region: effective_region.to_string(),
                resolved_version: Some(entry.version.clone()),
                resolved_url: primary,
                sha256: sha,
                provider_id: Some("catalog".into()),
                source_mode: "catalog_verified".into(),
                candidates,
                warnings,
            });
        }
    }

    // 2. Dynamic provider-index lookup for Node.js (supports any LTS/SemVer e.g. 20 / 22 / lts).
    if tool == "node" || tool == "nodejs" {
        let mut bases = Vec::new();
        if use_cn
            && let Some(u) = provider_url_for_capability(manifest, "npmmirror", "node_dist")
        {
            bases.push(u.trim_end_matches('/').to_string());
        }
        bases.push("https://nodejs.org/dist".to_string());
        if !use_cn
            && let Some(u) = provider_url_for_capability(manifest, "npmmirror", "node_dist")
        {
            bases.push(u.trim_end_matches('/').to_string());
        }
        let ordered_bases = order_candidates_by_health(&bases, health, now);
        for base in &ordered_bases {
            let index_url = format!("{}/index.json", base.trim_end_matches('/'));
            if let Ok((index_body, ms)) =
                fetch_text_timed(client, &index_url, health_path, "binaries", effective_region).await
                && let Some((tag, filename, is_lts)) =
                    parse_node_index_and_select(&index_body, version_req, os_tok, arch_tok)
            {
                let shasums_url = format!("{}/{tag}/SHASUMS256.txt", base.trim_end_matches('/'));
                let sha = fetch_text_timed(
                    client,
                    &shasums_url,
                    health_path,
                    "binaries",
                    effective_region,
                )
                .await
                .ok()
                .and_then(|(txt, _)| parse_shasums256_for_filename(&txt, &filename));
                let mut candidates = Vec::new();
                for cand_base in &ordered_bases {
                    let url = format!("{}/{tag}/{filename}", cand_base.trim_end_matches('/'));
                    candidates.push(MirrorResolveCandidateDto {
                        version: tag.clone(),
                        url,
                        provider_id: if cand_base.contains("npmmirror") {
                            "npmmirror".into()
                        } else {
                            "nodejs_official".into()
                        },
                        sha256: sha.clone(),
                        latency_ms: Some(ms),
                        verified: sha.is_some(),
                        os: Some(os_tok.into()),
                        arch: Some(arch_tok.into()),
                        note: Some(if is_lts { "LTS".into() } else { "Current".into() }),
                    });
                }
                let primary_url = candidates.first().map(|c| c.url.clone());
                let primary_prov = candidates.first().map(|c| c.provider_id.clone());
                return Ok(MirrorResolveReport {
                    kind: "runtime".into(),
                    query: "node".into(),
                    requested_version: version_req.map(ToOwned::to_owned),
                    effective_region: effective_region.to_string(),
                    resolved_version: Some(tag),
                    resolved_url: primary_url,
                    sha256: sha,
                    provider_id: primary_prov,
                    source_mode: "provider_index_live".into(),
                    candidates,
                    warnings,
                });
            }
        }
        return Err(RuntimeError::Manifest(format!(
            "未能从镜像索引中解析出匹配的 Node.js 版本（要求：{:?}）",
            version_req
        )));
    }

    // 3. Dynamic provider-index lookup for Go toolchain (`golang.google.cn` / `go.dev` + `mirrors.aliyun.com/golang`).
    if tool == "go" || tool == "golang" {
        let include_all = version_req.is_some_and(|v| !v.trim().is_empty());
        let suffix = if include_all {
            "?mode=json&include=all"
        } else {
            "?mode=json"
        };
        let mut bases = Vec::new();
        if use_cn {
            if let Some(u) = manifest
                .providers
                .get("golang_cn")
                .map(|p| p.base_url.trim_end_matches('/').to_string())
            {
                bases.push(format!("{u}/dl/{suffix}"));
            } else {
                bases.push(format!("https://golang.google.cn/dl/{suffix}"));
            }
        }
        bases.push(format!("https://go.dev/dl/{suffix}"));
        let ordered_idx = order_candidates_by_health(&bases, health, now);

        for idx_url in &ordered_idx {
            if let Ok((dl_body, ms)) =
                fetch_text_timed(client, idx_url, health_path, "binaries", effective_region).await
                && let Some((ver, filename, sha)) =
                    parse_go_dl_json_and_select(&dl_body, version_req, os_tok, arch_tok)
            {
                let mut archive_urls = Vec::new();
                if use_cn {
                    if let Some(al_go) =
                        provider_url_for_capability(manifest, "aliyun", "golang")
                    {
                        archive_urls.push((
                            "aliyun".to_string(),
                            format!("{}/{}", al_go.trim_end_matches('/'), filename),
                        ));
                    }
                    archive_urls.push((
                        "golang_cn".to_string(),
                        format!("https://golang.google.cn/dl/{filename}"),
                    ));
                }
                archive_urls.push((
                    "go_official".to_string(),
                    format!("https://dl.google.com/go/{filename}"),
                ));
                let urls_only: Vec<String> = archive_urls.iter().map(|(_, u)| u.clone()).collect();
                let ordered_urls = order_candidates_by_health(&urls_only, health, now);
                let candidates: Vec<MirrorResolveCandidateDto> = ordered_urls
                    .into_iter()
                    .filter_map(|u| {
                        let pid = archive_urls
                            .iter()
                            .find(|(_, orig)| orig == &u)
                            .map(|(p, _)| p.clone())?;
                        Some(MirrorResolveCandidateDto {
                            version: ver.clone(),
                            url: u,
                            provider_id: pid,
                            sha256: Some(sha.clone()),
                            latency_ms: Some(ms),
                            verified: true,
                            os: Some(os_tok.into()),
                            arch: Some(arch_tok.into()),
                            note: Some("Official Go SHA256 Archive".into()),
                        })
                    })
                    .collect();
                let primary_url = candidates.first().map(|c| c.url.clone());
                let primary_prov = candidates.first().map(|c| c.provider_id.clone());
                return Ok(MirrorResolveReport {
                    kind: "runtime".into(),
                    query: "go".into(),
                    requested_version: version_req.map(ToOwned::to_owned),
                    effective_region: effective_region.to_string(),
                    resolved_version: Some(ver),
                    resolved_url: primary_url,
                    sha256: Some(sha),
                    provider_id: primary_prov,
                    source_mode: "provider_index_live".into(),
                    candidates,
                    warnings,
                });
            }
        }
        return Err(RuntimeError::Manifest(format!(
            "未能从 Go 镜像索引中解析出匹配版本（要求：{:?}，系统：{os_tok}/{arch_tok}）",
            version_req
        )));
    }

    if let Some(entry) = manifest.catalog.iter().find(|e| e.tool_id == tool) {
        warnings.push(format!(
            "`{tool}` 锁定安全校验版本为 {}，暂不支持在无上游签名校验和的情况下自动切换未经校验的版本 {:?}",
            entry.version, version_req
        ));
        return Ok(MirrorResolveReport {
            kind: "runtime".into(),
            query: tool,
            requested_version: version_req.map(ToOwned::to_owned),
            effective_region: effective_region.to_string(),
            resolved_version: Some(entry.version.clone()),
            resolved_url: None,
            sha256: None,
            provider_id: Some("catalog".into()),
            source_mode: "catalog_version_pinned".into(),
            candidates: vec![],
            warnings,
        });
    }

    let _ = preset;
    Err(RuntimeError::Manifest(format!(
        "未知或暂未支持动态索引解析的运行时 `{tool}`"
    )))
}

fn pypi_json_endpoint_from_simple(simple_url: &str, pkg: &str) -> String {
    let trimmed = simple_url.trim().trim_end_matches('/');
    let root = trimmed
        .strip_suffix("/web/simple")
        .or_else(|| trimmed.strip_suffix("/simple"))
        .unwrap_or(trimmed);
    format!("{root}/pypi/{pkg}/json")
}

#[allow(clippy::too_many_arguments)]
async fn resolve_pypi_resource(
    client: &reqwest::Client,
    manifest: &MirrorsManifest,
    health: &MirrorHealthState,
    health_path: Option<&Path>,
    effective_region: &str,
    use_cn: bool,
    pkg: &str,
    version_req: Option<&str>,
    now: u64,
) -> Result<MirrorResolveReport, RuntimeError> {
    let layer_key = if use_cn { "cn" } else { "official" };
    let mut pool = manifest
        .layers
        .package_manager_candidates
        .get(layer_key)
        .and_then(|m| m.get("PIP_INDEX_URL"))
        .cloned()
        .unwrap_or_default();
    if let Some(primary) = manifest
        .layers
        .package_managers
        .get(layer_key)
        .and_then(|m| m.get("PIP_INDEX_URL"))
        && !pool.contains(primary)
    {
        pool.insert(0, primary.clone());
    }
    if pool.is_empty() {
        pool.push("https://pypi.org/simple".to_string());
    }
    let ordered = order_candidates_by_health(&pool, health, now);

    for idx_url in &ordered {
        let api_url = pypi_json_endpoint_from_simple(idx_url, pkg);
        if !is_loopback_or_https(&api_url) {
            continue;
        }
        if let Ok((json, ms)) =
            fetch_json_timed(client, &api_url, true, health_path, "package_managers", effective_region)
                .await
        {
            let info_ver = json
                .pointer("/info/version")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let mut matched_ver = info_ver.clone();
            if let Some(req) = version_req.map(str::trim).filter(|s| !s.is_empty()) {
                let mut best: Option<((u64, u64, u64), String)> = None;
                if let Some(rels) = json.get("releases").and_then(|r| r.as_object()) {
                    for (ver_s, files) in rels {
                        if files.as_array().is_some_and(|a| !a.is_empty())
                            && version_matches_constraint(ver_s, req)
                            && let Some(tup) = parse_semver_tuple(ver_s)
                            && best.as_ref().is_none_or(|(b, _)| tup > *b)
                        {
                            best = Some((tup, ver_s.clone()));
                        }
                    }
                }
                if let Some((_, v)) = best {
                    matched_ver = Some(v);
                }
            }
            let Some(chosen_ver) = matched_ver else {
                continue;
            };
            let req_py = json
                .pointer("/info/requires_python")
                .and_then(|v| v.as_str())
                .map(|s| format!("requires_python={s}"));
            let files = json
                .get("releases")
                .and_then(|r| r.get(&chosen_ver))
                .and_then(|f| f.as_array())
                .cloned()
                .unwrap_or_default();
            let chosen_file = files
                .iter()
                .find(|f| f.get("packagetype").and_then(|v| v.as_str()) == Some("bdist_wheel"))
                .or_else(|| files.first());
            let file_url = chosen_file
                .and_then(|f| f.get("url").and_then(|v| v.as_str()))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| idx_url.clone());
            let sha = chosen_file
                .and_then(|f| f.pointer("/digests/sha256").and_then(|v| v.as_str()))
                .filter(|s| is_valid_sha256_hex(s))
                .map(|s| s.to_ascii_lowercase());
            let prov_id = canonical_mirror_health_key(idx_url);
            return Ok(MirrorResolveReport {
                kind: "pypi".into(),
                query: pkg.to_string(),
                requested_version: version_req.map(ToOwned::to_owned),
                effective_region: effective_region.to_string(),
                resolved_version: Some(chosen_ver.clone()),
                resolved_url: Some(file_url.clone()),
                sha256: sha.clone(),
                provider_id: Some(prov_id.clone()),
                source_mode: "provider_index_live".into(),
                candidates: vec![MirrorResolveCandidateDto {
                    version: chosen_ver,
                    url: file_url,
                    provider_id: prov_id,
                    sha256: sha.clone(),
                    latency_ms: Some(ms),
                    verified: sha.is_some(),
                    os: None,
                    arch: None,
                    note: req_py,
                }],
                warnings: vec![],
            });
        }
    }
    Err(RuntimeError::Manifest(format!(
        "无法从 PyPI 镜像源解析包 `{pkg}`（要求版本：{:?}）",
        version_req
    )))
}

#[allow(clippy::too_many_arguments)]
async fn resolve_npm_resource(
    client: &reqwest::Client,
    manifest: &MirrorsManifest,
    health: &MirrorHealthState,
    health_path: Option<&Path>,
    effective_region: &str,
    use_cn: bool,
    pkg: &str,
    version_req: Option<&str>,
    now: u64,
) -> Result<MirrorResolveReport, RuntimeError> {
    let layer_key = if use_cn { "cn" } else { "official" };
    let mut pool = manifest
        .layers
        .package_manager_candidates
        .get(layer_key)
        .and_then(|m| m.get("NPM_CONFIG_REGISTRY"))
        .cloned()
        .unwrap_or_default();
    if let Some(primary) = manifest
        .layers
        .package_managers
        .get(layer_key)
        .and_then(|m| m.get("NPM_CONFIG_REGISTRY"))
        && !pool.contains(primary)
    {
        pool.insert(0, primary.clone());
    }
    if pool.is_empty() {
        pool.push("https://registry.npmjs.org".to_string());
    }
    let ordered = order_candidates_by_health(&pool, health, now);

    for reg_url in &ordered {
        let meta_url = format!("{}/{}", reg_url.trim_end_matches('/'), pkg.trim_start_matches('/'));
        if !is_loopback_or_https(&meta_url) {
            continue;
        }
        if let Ok((json, ms)) =
            fetch_json_timed(client, &meta_url, true, health_path, "package_managers", effective_region)
                .await
        {
            let latest_tag = json
                .pointer("/dist-tags/latest")
                .and_then(|v| v.as_str())
                .map(ToOwned::to_owned);
            let chosen_ver = if let Some(req) = version_req.map(str::trim).filter(|s| !s.is_empty())
            {
                let mut best: Option<((u64, u64, u64), String)> = None;
                if let Some(vers) = json.get("versions").and_then(|v| v.as_object()) {
                    for ver_s in vers.keys() {
                        if version_matches_constraint(ver_s, req)
                            && let Some(tup) = parse_semver_tuple(ver_s)
                            && best.as_ref().is_none_or(|(b, _)| tup > *b)
                        {
                            best = Some((tup, ver_s.clone()));
                        }
                    }
                }
                best.map(|(_, v)| v).or(latest_tag)
            } else {
                latest_tag
            };
            let Some(ver) = chosen_ver else {
                continue;
            };
            let ver_obj = json.pointer(&format!("/versions/{ver}"));
            let tarball = ver_obj
                .and_then(|v| v.pointer("/dist/tarball").and_then(|u| u.as_str()))
                .map(ToOwned::to_owned)
                .unwrap_or_else(|| reg_url.clone());
            let shasum = ver_obj
                .and_then(|v| v.pointer("/dist/shasum").and_then(|s| s.as_str()))
                .map(ToOwned::to_owned);
            let node_engine = ver_obj
                .and_then(|v| v.pointer("/engines/node").and_then(|s| s.as_str()))
                .map(|s| format!("engines.node={s}"));
            let prov_id = canonical_mirror_health_key(reg_url);
            return Ok(MirrorResolveReport {
                kind: "npm".into(),
                query: pkg.to_string(),
                requested_version: version_req.map(ToOwned::to_owned),
                effective_region: effective_region.to_string(),
                resolved_version: Some(ver.clone()),
                resolved_url: Some(tarball.clone()),
                sha256: shasum.clone(),
                provider_id: Some(prov_id.clone()),
                source_mode: "provider_index_live".into(),
                candidates: vec![MirrorResolveCandidateDto {
                    version: ver,
                    url: tarball,
                    provider_id: prov_id,
                    sha256: None,
                    latency_ms: Some(ms),
                    verified: shasum.is_some(),
                    os: None,
                    arch: None,
                    note: node_engine,
                }],
                warnings: vec![],
            });
        }
    }
    Err(RuntimeError::Manifest(format!(
        "无法从 NPM 镜像源解析包 `{pkg}`（要求版本：{:?}）",
        version_req
    )))
}

/// Curated rule + live ModelScope Search/Files GGUF resolver for China Mainland Ollama pulls.
async fn resolve_ollama_resource(
    client: &reqwest::Client,
    manifest: &MirrorsManifest,
    health_path: Option<&Path>,
    effective_region: &str,
    use_cn: bool,
    model: &str,
    quant_hint: Option<&str>,
) -> Result<MirrorResolveReport, RuntimeError> {
    let trimmed = model.trim();
    if let Some(static_hit) = lookup_static_ollama_alias(trimmed, manifest) {
        return Ok(MirrorResolveReport {
            kind: "ollama".into(),
            query: trimmed.to_string(),
            requested_version: quant_hint.map(ToOwned::to_owned),
            effective_region: effective_region.to_string(),
            resolved_version: Some(static_hit.clone()),
            resolved_url: Some(static_hit.clone()),
            sha256: None,
            provider_id: Some("modelscope".into()),
            source_mode: "rule_alias".into(),
            candidates: vec![MirrorResolveCandidateDto {
                version: static_hit.clone(),
                url: static_hit,
                provider_id: "modelscope".into(),
                sha256: None,
                latency_ms: None,
                verified: true,
                os: None,
                arch: None,
                note: Some("Curated ModelScope GGUF alias".into()),
            }],
            warnings: vec![],
        });
    }

    if !use_cn {
        let canonical = if trimmed.contains(':') {
            trimmed.to_string()
        } else {
            format!("{trimmed}:latest")
        };
        return Ok(MirrorResolveReport {
            kind: "ollama".into(),
            query: trimmed.to_string(),
            requested_version: quant_hint.map(ToOwned::to_owned),
            effective_region: effective_region.to_string(),
            resolved_version: Some(canonical.clone()),
            resolved_url: Some(canonical),
            sha256: None,
            provider_id: Some("ollama_official".into()),
            source_mode: "official".into(),
            candidates: vec![],
            warnings: vec![],
        });
    }

    let ms_base = manifest
        .providers
        .get("modelscope")
        .map(|p| p.base_url.trim_end_matches('/'))
        .unwrap_or("https://www.modelscope.cn");
    let search_url = format!("{ms_base}/api/v1/dolphin/models");
    let base_term = trimmed
        .split(':')
        .next()
        .unwrap_or(trimmed)
        .replace(':', " ");
    let search_term = if base_term.to_ascii_lowercase().contains("gguf") {
        base_term.clone()
    } else {
        format!("{base_term} GGUF")
    };
    let tag_part = trimmed.split_once(':').map(|(_, t)| t);
    let wanted_quant = quant_hint.or_else(|| {
        tag_part.filter(|t| {
            let l = t.to_ascii_lowercase();
            l.contains("q4") || l.contains("q5") || l.contains("q8") || l.contains("fp16")
        })
    });

    let started = Instant::now();
    if let Ok(resp) = client
        .put(&search_url)
        .json(&serde_json::json!({
            "PageSize": 5,
            "PageNumber": 1,
            "Name": search_term,
        }))
        .send()
        .await
        && resp.status().is_success()
        && let Ok(body) = resp.json::<serde_json::Value>().await
    {
        let ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        record_mirror_outcome(
            health_path,
            &MirrorOutcome {
                url: ms_base,
                layer: "models",
                region: effective_region,
                ok: true,
                latency_ms: ms,
                error: None,
            },
        );
        let models = body
            .pointer("/Data/Model/Models")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let mut candidates = Vec::new();
        for m in models.iter().take(3) {
            let owner = m.get("Path").and_then(|v| v.as_str()).unwrap_or("");
            let name = m.get("Name").and_then(|v| v.as_str()).unwrap_or("");
            if owner.is_empty() || name.is_empty() {
                continue;
            }
            let repo = format!("{owner}/{name}");
            let files_url = format!("{ms_base}/api/v1/models/{repo}/repo/files?Revision=master&Recursive=False");
            if let Ok((f_json, _)) =
                fetch_json_timed(client, &files_url, false, health_path, "models", effective_region)
                    .await
            {
                let file_names: Vec<String> = f_json
                    .pointer("/Data/Files")
                    .and_then(|v| v.as_array())
                    .map(|arr| {
                        arr.iter()
                            .filter_map(|it| it.get("Name").and_then(|n| n.as_str()).map(ToOwned::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                if let Some(quant) = pick_modelscope_gguf_quant(&file_names, wanted_quant) {
                    let pull_ref = format!("modelscope.cn/{repo}:{quant}");
                    candidates.push(MirrorResolveCandidateDto {
                        version: pull_ref.clone(),
                        url: pull_ref,
                        provider_id: "modelscope".into(),
                        sha256: None,
                        latency_ms: Some(ms),
                        verified: true,
                        os: None,
                        arch: None,
                        note: Some(format!("Matched ModelScope GGUF ({repo})")),
                    });
                }
            }
        }
        if let Some(first) = candidates.first().cloned() {
            return Ok(MirrorResolveReport {
                kind: "ollama".into(),
                query: trimmed.to_string(),
                requested_version: quant_hint.map(ToOwned::to_owned),
                effective_region: effective_region.to_string(),
                resolved_version: Some(first.version),
                resolved_url: Some(first.url),
                sha256: None,
                provider_id: Some("modelscope".into()),
                source_mode: "modelscope_api".into(),
                candidates,
                warnings: vec![],
            });
        }
    }

    Ok(MirrorResolveReport {
        kind: "ollama".into(),
        query: trimmed.to_string(),
        requested_version: quant_hint.map(ToOwned::to_owned),
        effective_region: effective_region.to_string(),
        resolved_version: Some(trimmed.to_string()),
        resolved_url: Some(trimmed.to_string()),
        sha256: None,
        provider_id: Some("ollama_official".into()),
        source_mode: "official_fallback".into(),
        candidates: vec![],
        warnings: vec![format!(
            "魔搭在线索引未检索到 `{trimmed}` 的匹配 GGUF，已回退官方 Ollama 仓库名"
        )],
    })
}

async fn resolve_huggingface_resource(
    client: &reqwest::Client,
    manifest: &MirrorsManifest,
    health_path: Option<&Path>,
    effective_region: &str,
    use_cn: bool,
    query: &str,
) -> Result<MirrorResolveReport, RuntimeError> {
    let base = manifest
        .layers
        .models
        .get(if use_cn { "cn" } else { "official" })
        .and_then(|m| m.get("HF_ENDPOINT"))
        .map(String::as_str)
        .unwrap_or(if use_cn {
            "https://hf-mirror.com"
        } else {
            "https://huggingface.co"
        })
        .trim_end_matches('/');
    let search_url = format!("{base}/api/models?search={query}&limit=5");
    let (json, ms) =
        fetch_json_timed(client, &search_url, true, health_path, "models", effective_region).await?;
    let mut candidates = Vec::new();
    if let Some(arr) = json.as_array() {
        for item in arr {
            if let Some(id) = item.get("id").and_then(|v| v.as_str()) {
                let dls = item.get("downloads").and_then(|v| v.as_u64()).unwrap_or(0);
                candidates.push(MirrorResolveCandidateDto {
                    version: id.to_string(),
                    url: format!("{base}/{id}"),
                    provider_id: if base.contains("hf-mirror") {
                        "hf_mirror".into()
                    } else {
                        "huggingface".into()
                    },
                    sha256: None,
                    latency_ms: Some(ms),
                    verified: true,
                    os: None,
                    arch: None,
                    note: Some(format!("downloads={dls}")),
                });
            }
        }
    }
    let first = candidates.first().cloned();
    Ok(MirrorResolveReport {
        kind: "huggingface".into(),
        query: query.to_string(),
        requested_version: None,
        effective_region: effective_region.to_string(),
        resolved_version: first.as_ref().map(|c| c.version.clone()),
        resolved_url: first.as_ref().map(|c| c.url.clone()),
        sha256: None,
        provider_id: first.map(|c| c.provider_id),
        source_mode: "provider_index_live".into(),
        candidates,
        warnings: vec![],
    })
}

fn lookup_static_ollama_alias(model: &str, manifest: &MirrorsManifest) -> Option<String> {
    let trimmed = model.trim();
    if trimmed.is_empty() || trimmed.contains('/') {
        return None;
    }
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
    // Normalized fallback e.g. `qwen2.5:14b-instruct-q4_K_M` -> match base `qwen2.5:14b`
    if let Some((family, tag)) = without_latest.split_once(':') {
        let size_prefix = tag.split('-').next().unwrap_or(tag);
        let short_key = format!("{family}:{size_prefix}");
        for (k, v) in &manifest.layers.ollama_cn_aliases {
            if k.trim().eq_ignore_ascii_case(&short_key) && !v.trim().is_empty() {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

/// Asynchronous Ollama pull resolver: tries curated rules/aliases first, then searches ModelScope API cleanly.
pub async fn smart_resolve_ollama_cn_pull_model(
    model: &str,
    region_preset: &str,
    override_path: Option<&Path>,
) -> Option<String> {
    let manifest = load_mirrors_manifest(override_path).ok()?;
    let (region, _) = resolve_effective_region_with_source(region_preset, override_path);
    if region != "china_mainland" || normalize_mirror_preset(region_preset) == "global" {
        return None;
    }
    if let Some(hit) = lookup_static_ollama_alias(model, &manifest) {
        return Some(hit);
    }
    let report = smart_resolve_mirror_resource(&SmartResolveRequest {
        kind: "ollama".into(),
        query: model.trim().to_string(),
        version: None,
        preset: region_preset.to_string(),
        target_os: None,
        target_arch: None,
        cuda: None,
        override_path: override_path.map(Path::to_path_buf),
    })
    .await
    .ok()?;
    report
        .resolved_url
        .filter(|u| u.starts_with("modelscope.cn/"))
}

fn read_bounded_project_file(root: &Path, rel: &str) -> Option<String> {
    let candidate = root.join(rel);
    let meta = fs::symlink_metadata(&candidate).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > MAX_SCAN_FILE_BYTES {
        return None;
    }
    let canon_root = fs::canonicalize(root).ok()?;
    let canon_file = fs::canonicalize(&candidate).ok()?;
    if !canon_file.starts_with(&canon_root) {
        return None;
    }
    fs::read_to_string(&canon_file).ok()
}

fn extract_dockerfile_from_images(dockerfile: &str) -> Vec<String> {
    dockerfile
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            let upper = trimmed.to_ascii_uppercase();
            if upper.starts_with("FROM ") {
                let rest = trimmed[5..].trim();
                let img = rest
                    .split_whitespace()
                    .find(|tok| !tok.starts_with("--"))?;
                Some(img.to_string())
            } else {
                None
            }
        })
        .collect()
}

fn extract_quoted_toml_or_ini_value<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        if let Some((lhs, rhs)) = trimmed.split_once('=')
            && lhs.trim() == key
        {
            let clean = rhs
                .split('#')
                .next()
                .unwrap_or("")
                .trim()
                .trim_matches('"')
                .trim_matches('\'')
                .trim();
            if !clean.is_empty() {
                return Some(clean);
            }
        }
    }
    None
}

fn image_tag_version(image: &str) -> Option<&str> {
    let no_digest = image.split('@').next().unwrap_or(image);
    let last_seg = no_digest.rsplit('/').next()?;
    last_seg.split_once(':').map(|(_, tag)| tag)
}

/// Analyze cross-mirror and multi-config runtime compatibility & conflicts inside an optional workspace.
pub async fn analyze_mirror_compatibility(input: CompatCheckInput<'_>) -> MirrorCompatReport {
    let manifest = load_mirrors_manifest(input.override_path).ok();
    let health_path = mirror_health_path_from_override(input.override_path);
    let health = load_mirror_health(health_path.as_deref());
    let now = current_unix_secs();
    let (effective_region, _) = resolve_effective_region_with_source(input.preset, input.override_path);
    let use_cn = effective_region == "china_mainland"
        && normalize_mirror_preset(input.preset) != "global";

    let host_os = input
        .hardware
        .map(|h| h.os.clone())
        .unwrap_or_else(|| std::env::consts::OS.to_string());
    let host_arch = input
        .hardware
        .map(|h| h.arch.clone())
        .unwrap_or_else(|| std::env::consts::ARCH.to_string());
    let recommended_cuda_tag =
        choose_recommended_cuda_tag(None, input.hardware, &host_os);

    let mut detected_runtimes: BTreeMap<String, String> = BTreeMap::new();
    let mut issues: Vec<MirrorCompatIssueDto> = Vec::new();
    let mut recommended_env_overrides: BTreeMap<String, String> = BTreeMap::new();

    if let Some(ref mf) = manifest {
        let torch_cands = select_pytorch_wheel_candidates(
            mf,
            &effective_region,
            input.preset,
            &recommended_cuda_tag,
            &health,
        );
        if let Some(best_torch) = torch_cands.first() {
            recommended_env_overrides.insert("TORCH_CUDA_INDEX_URL".into(), best_torch.clone());
        }
    }

    if let Some(root) = input.project_dir {
        let mut node_decls: Vec<(String, String)> = Vec::new();
        let mut py_decls: Vec<(String, String)> = Vec::new();
        let mut cuda_decls: Vec<(String, String)> = Vec::new();
        let mut base_images: Vec<String> = Vec::new();
        let mut uses_pytorch = false;
        let mut uses_electron_or_pw = false;

        if let Some(nvmrc) = read_bounded_project_file(root, ".nvmrc")
            .or_else(|| read_bounded_project_file(root, ".node-version"))
        {
            let v = nvmrc.lines().next().unwrap_or("").trim().to_string();
            if !v.is_empty() {
                detected_runtimes.insert("node(.nvmrc)".into(), v.clone());
                node_decls.push((".nvmrc".into(), v));
            }
        }
        if let Some(pkg_raw) = read_bounded_project_file(root, "package.json")
            && let Ok(pkg_json) = serde_json::from_str::<serde_json::Value>(&pkg_raw)
        {
            if let Some(node_eng) = pkg_json.pointer("/engines/node").and_then(|v| v.as_str()) {
                detected_runtimes.insert("node(package.json)".into(), node_eng.to_string());
                node_decls.push(("package.json#engines.node".into(), node_eng.to_string()));
            }
            let all_deps: String = ["dependencies", "devDependencies"]
                .iter()
                .filter_map(|k| pkg_json.get(k))
                .map(|v| v.to_string())
                .collect::<Vec<_>>()
                .join(" ");
            let lower_deps = all_deps.to_ascii_lowercase();
            if lower_deps.contains("\"electron\"")
                || lower_deps.contains("\"playwright\"")
                || lower_deps.contains("\"sharp\"")
            {
                uses_electron_or_pw = true;
            }
        }

        if let Some(py_ver) = read_bounded_project_file(root, ".python-version") {
            let v = py_ver.lines().next().unwrap_or("").trim().to_string();
            if !v.is_empty() {
                detected_runtimes.insert("python(.python-version)".into(), v.clone());
                py_decls.push((".python-version".into(), v));
            }
        }
        if let Some(pyproj) = read_bounded_project_file(root, "pyproject.toml") {
            if let Some(req_py) = extract_quoted_toml_or_ini_value(&pyproj, "requires-python") {
                detected_runtimes.insert("python(pyproject.toml)".into(), req_py.to_string());
                py_decls.push(("pyproject.toml#requires-python".into(), req_py.to_string()));
            }
            let lower = pyproj.to_ascii_lowercase();
            if lower.contains("torch") || lower.contains("vllm") || lower.contains("transformers") {
                uses_pytorch = true;
            }
        }
        for req_rel in ["requirements.txt", "deploy/requirements.txt"] {
            if let Some(req_txt) = read_bounded_project_file(root, req_rel) {
                let lower = req_txt.to_ascii_lowercase();
                if lower.contains("torch") || lower.contains("vllm") {
                    uses_pytorch = true;
                }
                for tok in ["cu118", "cu121", "cu124", "cu126", "cpu"] {
                    let needle = format!("+{tok}");
                    if lower.contains(&needle) {
                        cuda_decls.push((req_rel.into(), tok.into()));
                    }
                }
            }
        }

        if let Some(go_mod) = read_bounded_project_file(root, "go.mod") {
            for line in go_mod.lines() {
                if let Some(rest) = line.trim().strip_prefix("go ") {
                    let gv = rest.trim().to_string();
                    if !gv.is_empty() {
                        detected_runtimes.insert("go(go.mod)".into(), gv);
                    }
                }
            }
        }

        // Dockerfile distro & base runtime inspection
        for df_rel in ["Dockerfile", "deploy/Dockerfile"] {
            if let Some(df) = read_bounded_project_file(root, df_rel) {
                for img in extract_dockerfile_from_images(&df) {
                    base_images.push(img.clone());
                    let lower = img.to_ascii_lowercase();
                    if (lower.starts_with("ubuntu:") || lower.contains("/cuda:"))
                        && let Some(ref mf) = manifest
                    {
                        let (ubuntu_url, _) = select_os_distro_mirrors(
                            mf,
                            &effective_region,
                            input.preset,
                            &health,
                        );
                        if let Some(u_url) = ubuntu_url {
                            recommended_env_overrides.insert("WPMMCC_UBUNTU_MIRROR".into(), u_url.clone());
                            if !df.contains("archive.ubuntu.com") && df.contains("ARG APT_MIRROR") {
                                issues.push(MirrorCompatIssueDto {
                                    code: "DISTRO_MIRROR_MISMATCH".into(),
                                    severity: "warn".into(),
                                    ecosystem: "container_os".into(),
                                    title: "Ubuntu 基础镜像与 Debian APT 源需匹配".into(),
                                    detail: format!(
                                        "{df_rel} 使用 Ubuntu/CUDA 镜像 `{img}`，请确保构建参数使用 Ubuntu 镜像源 `{u_url}` 而非 Debian `/debian` 路径。"
                                    ),
                                    conflicting_items: vec![img.clone(), u_url],
                                    recommended_fix: Some("传入 `WPMMCC_UBUNTU_MIRROR` 或更新 Dockerfile `sed` 同时重写 `archive.ubuntu.com` / `security.ubuntu.com`。".into()),
                                });
                            }
                        }
                    }
                    let repo_base = img.rsplit('/').next().unwrap_or(&img).to_ascii_lowercase();
                    if repo_base.starts_with("node:")
                        && let Some(tag) = image_tag_version(&img)
                    {
                        let clean_tag = tag.split('-').next().unwrap_or(tag);
                        detected_runtimes.insert(format!("node({df_rel})"), clean_tag.into());
                        node_decls.push((format!("{df_rel}:{img}"), clean_tag.into()));
                    } else if repo_base.starts_with("python:")
                        && let Some(tag) = image_tag_version(&img)
                    {
                        let clean_tag = tag.split('-').next().unwrap_or(tag);
                        detected_runtimes.insert(format!("python({df_rel})"), clean_tag.into());
                        py_decls.push((format!("{df_rel}:{img}"), clean_tag.into()));
                    }
                }
            }
        }

        // Cross-file Node version conflict detection
        check_version_pair_conflicts(
            "node",
            "NODE_VERSION_CONFLICT",
            "Node.js 跨配置文件版本约束冲突",
            &node_decls,
            &mut issues,
        );
        if uses_electron_or_pw {
            for (src, ver_str) in &node_decls {
                if let Some((maj, _, _)) = parse_semver_tuple(ver_str)
                    && maj < 18
                {
                    issues.push(MirrorCompatIssueDto {
                        code: "NODE_ABI_INCOMPATIBLE".into(),
                        severity: "error".into(),
                        ecosystem: "node".into(),
                        title: "过旧 Node 版本与 Electron / Playwright 二进制不兼容".into(),
                        detail: format!(
                            "{src} 声明 Node {ver_str} (<18)，与新版 Playwright / Electron 预编译镜像所需 Node >=18 存在 ABI 冲突。"
                        ),
                        conflicting_items: vec![src.clone()],
                        recommended_fix: Some("建议升级至 Node 20 LTS 或 22 LTS（`wpmmcc-dev runtime install node --version 20`）。".into()),
                    });
                }
            }
        }

        // Cross-file Python version conflict + PyTorch CUDA host compatibility
        check_version_pair_conflicts(
            "python",
            "PYTHON_VERSION_CONFLICT",
            "Python 跨配置文件版本约束冲突",
            &py_decls,
            &mut issues,
        );
        if uses_pytorch && !cuda_decls.is_empty() {
            let distinct_cuda: BTreeSet<&str> = cuda_decls.iter().map(|(_, c)| c.as_str()).collect();
            if distinct_cuda.len() > 1 {
                issues.push(MirrorCompatIssueDto {
                    code: "CUDA_VARIANT_CONFLICT".into(),
                    severity: "error".into(),
                    ecosystem: "pytorch".into(),
                    title: "多个依赖文件声明了冲突的 PyTorch CUDA 版本".into(),
                    detail: format!("检测到混用的 PyTorch CUDA 变体: {cuda_decls:?}"),
                    conflicting_items: cuda_decls.iter().map(|(f, c)| format!("{f}:{c}")).collect(),
                    recommended_fix: Some(format!("统一使用与宿主兼容的 `{recommended_cuda_tag}` 源。")),
                });
            }
        }
        if uses_pytorch
            && recommended_cuda_tag == "cpu"
            && (host_os == "macos" || host_os == "darwin" || input.hardware.is_some())
        {
            issues.push(MirrorCompatIssueDto {
                code: "PYTORCH_CUDA_HOST_MISMATCH".into(),
                severity: "info".into(),
                ecosystem: "pytorch".into(),
                title: "已根据宿主硬件将 PyTorch 索引自动路由至非 CUDA 兼容源".into(),
                detail: format!(
                    "当前宿主为 `{host_os}/{host_arch}`（无 NVIDIA CUDA GPU 信号），继续使用 `cu124` Linux CUDA 轮子仓会导致无法加速或找不到兼容 wheel，已自动切换推荐使用 `cpu`/标准源。"
                ),
                conflicting_items: vec![format!("{host_os}/{host_arch}")],
                recommended_fix: recommended_env_overrides.get("TORCH_CUDA_INDEX_URL").cloned(),
            });
        }

        // Rust edition 2024 vs rust-toolchain.toml conflict
        if let (Some(cargo_toml), Some(tc_toml)) = (
            read_bounded_project_file(root, "Cargo.toml"),
            read_bounded_project_file(root, "rust-toolchain.toml"),
        ) {
            let edition = extract_quoted_toml_or_ini_value(&cargo_toml, "edition");
            let channel = extract_quoted_toml_or_ini_value(&tc_toml, "channel");
            if let (Some(ed), Some(ch)) = (edition, channel) {
                detected_runtimes.insert("rust(edition)".into(), ed.into());
                detected_runtimes.insert("rust(toolchain)".into(), ch.into());
                if ed == "2024"
                    && let Some(tup) = parse_semver_tuple(ch)
                    && tup < (1, 85, 0)
                {
                    issues.push(MirrorCompatIssueDto {
                        code: "RUST_EDITION_TOOLCHAIN_CONFLICT".into(),
                        severity: "error".into(),
                        ecosystem: "rust".into(),
                        title: "Rust edition = \"2024\" 与 rust-toolchain 版本不兼容".into(),
                        detail: format!(
                            "Cargo.toml 声明 edition = \"2024\"，需要 Rust >= 1.85.0，但 rust-toolchain.toml 锁定为 `{ch}`。"
                        ),
                        conflicting_items: vec![format!("edition={ed}"), format!("channel={ch}")],
                        recommended_fix: Some("将 rust-toolchain.toml channel 升级到 `1.85.0` 或 `stable`。".into()),
                    });
                }
            }
        }

        // Java JDK 21 vs Gradle wrapper < 8.5 conflict
        if let Some(gw_props) = read_bounded_project_file(root, "gradle/wrapper/gradle-wrapper.properties")
            && let Some(gradle_ver) = extract_gradle_wrapper_version(&gw_props)
        {
            detected_runtimes.insert("gradle(wrapper)".into(), gradle_ver.clone());
            let pom_or_gradle = read_bounded_project_file(root, "build.gradle")
                .or_else(|| read_bounded_project_file(root, "build.gradle.kts"))
                .unwrap_or_default();
            let wants_jdk21 = pom_or_gradle.contains("VERSION_21")
                || pom_or_gradle.contains("JavaLanguageVersion.of(21)")
                || base_images.iter().any(|i| i.contains("temurin:21") || i.contains("openjdk:21"));
            if wants_jdk21
                && let Some(g_tup) = parse_semver_tuple(&gradle_ver)
                && g_tup < (8, 5, 0)
            {
                issues.push(MirrorCompatIssueDto {
                    code: "JAVA_GRADLE_JDK_MISMATCH".into(),
                    severity: "error".into(),
                    ecosystem: "java".into(),
                    title: "JDK 21 与 Gradle < 8.5 存在字节码兼容冲突".into(),
                    detail: format!(
                        "检测到项目使用 JDK 21，但 gradle-wrapper.properties 版本为 `{gradle_ver}`（Gradle 8.5 起才完整支持 Java 21 运行与编译）。"
                    ),
                    conflicting_items: vec!["JDK 21".into(), format!("Gradle {gradle_ver}")],
                    recommended_fix: Some("将 Gradle Wrapper 升级到 8.5+（推荐 8.10+）或将 JDK 降至 17。".into()),
                });
            }
        }

        // Compose service & capability host-arch / version tag conflict inspection
        for cmp_rel in ["deploy/docker-compose.yml", "docker-compose.yml"] {
            if let Some(cmp_raw) = read_bounded_project_file(root, cmp_rel) {
                analyze_compose_service_compat(
                    &cmp_raw,
                    &host_arch,
                    use_cn,
                    manifest.as_ref(),
                    &mut issues,
                );
            }
        }
    }

    // Circuit-breaker telemetry advisory
    let tripped_urls: Vec<String> = health
        .endpoints
        .iter()
        .filter(|(_, ep)| ep.cooldown_until_unix.is_some_and(|u| u > now))
        .map(|(url, ep)| {
            format!(
                "{url} (cooldown {}s: {})",
                ep.cooldown_until_unix.unwrap_or(now).saturating_sub(now),
                ep.last_error.as_deref().unwrap_or("unavailable")
            )
        })
        .collect();
    if !tripped_urls.is_empty() {
        issues.push(MirrorCompatIssueDto {
            code: "MIRROR_ENDPOINT_TRIPPED".into(),
            severity: "warn".into(),
            ecosystem: "mirrors".into(),
            title: "存在正在熔断冷却中的镜像节点（已自动切换备用源）".into(),
            detail: format!("受影响节点: {}", tripped_urls.join("; ")),
            conflicting_items: tripped_urls,
            recommended_fix: Some("如需重测恢复节点状态，可执行 `wpmmcc-dev mirror-route --probe`。".into()),
        });
    }

    // Optional live cross-mirror version drift check
    if input.check_remote
        && let Some(ref mf) = manifest
    {
        check_remote_mirror_drift(
            mf,
            &effective_region,
            use_cn,
            input.target_tool,
            input.target_version,
            &mut issues,
        )
        .await;
    }

    let healthy = !issues.iter().any(|i| i.severity == "error");
    MirrorCompatReport {
        project_dir: input.project_dir.map(|p| p.to_string_lossy().into_owned()),
        effective_region,
        host_os,
        host_arch,
        recommended_cuda_tag,
        detected_runtimes,
        issues,
        recommended_env_overrides,
        remote_drift_checked: input.check_remote,
        healthy,
    }
}

fn is_concrete_version(raw: &str) -> bool {
    let t = raw.trim();
    !t.starts_with(['>', '<', '^', '~'])
        && !t.contains([' ', ','])
        && parse_semver_tuple(t).is_some()
}

fn check_version_pair_conflicts(
    ecosystem: &str,
    code: &str,
    title: &str,
    decls: &[(String, String)],
    issues: &mut Vec<MirrorCompatIssueDto>,
) {
    if decls.len() < 2 {
        return;
    }
    let mut seen_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();
    for (i, (src_a, ver_a)) in decls.iter().enumerate() {
        if !is_concrete_version(ver_a) {
            continue;
        }
        for (j, (src_b, ver_b)) in decls.iter().enumerate() {
            if i == j {
                continue;
            }
            let key = if i < j { (i, j) } else { (j, i) };
            if seen_pairs.contains(&key) {
                continue;
            }
            let incompatible = if is_concrete_version(ver_b) {
                !version_matches_constraint(ver_a, ver_b) && !version_matches_constraint(ver_b, ver_a)
            } else {
                !version_matches_constraint(ver_a, ver_b)
            };
            if incompatible {
                seen_pairs.insert(key);
                issues.push(MirrorCompatIssueDto {
                    code: code.to_string(),
                    severity: "error".into(),
                    ecosystem: ecosystem.to_string(),
                    title: title.to_string(),
                    detail: format!(
                        "`{src_a}` 声明版本 `{ver_a}` 与 `{src_b}` 声明版本 `{ver_b}` 互不兼容。"
                    ),
                    conflicting_items: vec![format!("{src_a}:{ver_a}"), format!("{src_b}:{ver_b}")],
                    recommended_fix: Some("对齐项目配置文件与 Dockerfile 中的主版本号，或按兼容版本使用 `runtime install --version` 安装对应隔离版本。".into()),
                });
            }
        }
    }
}

fn extract_gradle_wrapper_version(props: &str) -> Option<String> {
    for line in props.lines() {
        let t = line.trim();
        if let Some(url) = t.strip_prefix("distributionUrl=")
            && let Some(idx) = url.find("gradle-")
        {
            let rest = &url[idx + "gradle-".len()..];
            let ver = rest
                .split(['-', '_'])
                .next()
                .unwrap_or("")
                .trim();
            if parse_semver_tuple(ver).is_some() {
                return Some(ver.to_string());
            }
        }
    }
    None
}

fn analyze_compose_service_compat(
    compose_raw: &str,
    host_arch: &str,
    use_cn: bool,
    manifest: Option<&MirrorsManifest>,
    issues: &mut Vec<MirrorCompatIssueDto>,
) {
    let caps: Vec<CapabilityAtom> = parse_and_validate_capability_catalog(EMBEDDED_CAPABILITY_CATALOG_JSON)
        .map(|c| c.capabilities)
        .unwrap_or_default();
    let norm_arch = match host_arch.trim().to_ascii_lowercase().as_str() {
        "aarch64" | "arm64" => "arm64",
        _ => "amd64",
    };

    let mut seen_repos: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for line in compose_raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with('#') || !trimmed.starts_with("image:") {
            continue;
        }
        let img = trimmed
            .trim_start_matches("image:")
            .trim()
            .trim_matches('"')
            .trim_matches('\'')
            .to_string();
        if img.is_empty() || img.contains("${") {
            continue;
        }
        let repo_no_tag = img.split('@').next().unwrap_or(&img);
        let repo_name = match (repo_no_tag.rfind('/'), repo_no_tag.rfind(':')) {
            (Some(s), Some(c)) if c > s => &repo_no_tag[..c],
            (None, Some(c)) => &repo_no_tag[..c],
            _ => repo_no_tag,
        };
        let short_repo = repo_name.rsplit('/').next().unwrap_or(repo_name).to_string();
        if let Some(tag) = image_tag_version(&img) {
            seen_repos
                .entry(short_repo.clone())
                .or_default()
                .push((img.clone(), tag.to_string()));
        }

        // Check arch verification against capability-catalog.json
        if let Some(cap) = caps.iter().find(|c| c.image == img)
            && !cap.host_arch_verified.is_empty()
            && !cap.host_arch_verified.iter().any(|a| a == norm_arch)
        {
            issues.push(MirrorCompatIssueDto {
                code: "CONTAINER_ARCH_MISMATCH".into(),
                severity: "warn".into(),
                ecosystem: "containers".into(),
                title: format!("容器镜像 `{}` 未列出对当前架构 `{norm_arch}` 的原生支持", cap.display_name),
                detail: format!(
                    "能力 `{}` 已验证架构 {:?}，在 `{norm_arch}` 上可能需要 QEMU/Rosetta 模拟或替换轻量替代镜像 `{}`。",
                    cap.capability_id,
                    cap.host_arch_verified,
                    cap.lightweight_alternative.as_deref().unwrap_or("无")
                ),
                conflicting_items: vec![img.clone(), norm_arch.into()],
                recommended_fix: cap.lightweight_alternative.clone(),
            });
        }

        if use_cn
            && let Some(mf) = manifest
            && img.starts_with("lscr.io/")
            && mf
                .layers
                .containers
                .prefix_mirror_candidates_cn
                .get("lscr.io")
                .is_some_and(|c| c.len() <= 1)
        {
            issues.push(MirrorCompatIssueDto {
                code: "SINGLE_PROXY_CONTAINER_WARNING".into(),
                severity: "info".into(),
                ecosystem: "containers".into(),
                title: "lscr.io 当前仅配置单节点国内代理".into(),
                detail: format!(
                    "镜像 `{img}` 通过 `lscr.m.daocloud.io` 代理，若失败将自动回退直连或启用网络代理。"
                ),
                conflicting_items: vec![img],
                recommended_fix: None,
            });
        }
    }

    for (repo, refs) in seen_repos {
        let distinct_tags: BTreeSet<&str> = refs.iter().map(|(_, t)| t.as_str()).collect();
        if distinct_tags.len() > 1 {
            issues.push(MirrorCompatIssueDto {
                code: "COMPOSE_SERVICE_VERSION_CONFLICT".into(),
                severity: "warn".into(),
                ecosystem: "containers".into(),
                title: format!("Compose 中 `{repo}` 存在多版本混用"),
                detail: format!("同项目混用了不同版本标签: {:?}", refs),
                conflicting_items: refs.into_iter().map(|(i, _)| i).collect(),
                recommended_fix: Some("建议统一同项目内基础服务镜像版本以避免数据卷与协议不兼容。".into()),
            });
        }
    }
}

async fn check_remote_mirror_drift(
    manifest: &MirrorsManifest,
    effective_region: &str,
    use_cn: bool,
    target_tool: Option<&str>,
    target_version: Option<&str>,
    issues: &mut Vec<MirrorCompatIssueDto>,
) {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_secs(6))
        .user_agent("wpmmcc-compat-probe/1.0")
        .build()
    else {
        return;
    };
    let tool = target_tool.unwrap_or("").trim().to_ascii_lowercase();
    if tool == "node" || tool == "go" {
        if let Err(err) = smart_resolve_mirror_resource(&SmartResolveRequest {
            kind: "runtime".into(),
            query: tool.clone(),
            version: target_version.map(ToOwned::to_owned),
            preset: effective_region.to_string(),
            target_os: None,
            target_arch: None,
            cuda: None,
            override_path: None,
        })
        .await
        {
            issues.push(MirrorCompatIssueDto {
                code: "MIRROR_REMOTE_RESOLVE_FAILED".into(),
                severity: "warn".into(),
                ecosystem: tool,
                title: "目标运行时的远程镜像索引查询失败".into(),
                detail: err.to_string(),
                conflicting_items: vec![],
                recommended_fix: Some("请检查网络连接或切换镜像区域预设后重试。".into()),
            });
        }
    } else if use_cn {
        // Cross-check PyPI package metadata sync lag between TUNA and Aliyun on `pip` / `uv`
        let cands = manifest
            .layers
            .package_manager_candidates
            .get("cn")
            .and_then(|m| m.get("PIP_INDEX_URL"))
            .cloned()
            .unwrap_or_default();
        if cands.len() >= 2 {
            let pkg = target_tool
                .filter(|s| !s.is_empty())
                .unwrap_or("uv");
            let url_a = pypi_json_endpoint_from_simple(&cands[0], pkg);
            let url_b = pypi_json_endpoint_from_simple(&cands[1], pkg);
            let (ra, rb) = tokio::join!(
                client.get(&url_a).send(),
                client.get(&url_b).send()
            );
            let va = match ra {
                Ok(r) if r.status().is_success() => r
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|j| j.pointer("/info/version").and_then(|v| v.as_str()).map(ToOwned::to_owned)),
                _ => None,
            };
            let vb = match rb {
                Ok(r) if r.status().is_success() => r
                    .json::<serde_json::Value>()
                    .await
                    .ok()
                    .and_then(|j| j.pointer("/info/version").and_then(|v| v.as_str()).map(ToOwned::to_owned)),
                _ => None,
            };
            if let (Some(a), Some(b)) = (va, vb)
                && a != b
            {
                issues.push(MirrorCompatIssueDto {
                    code: "MIRROR_SYNC_DRIFT".into(),
                    severity: "info".into(),
                    ecosystem: "pypi".into(),
                    title: format!("检测到不同 PyPI 镜像间存在 `{pkg}` 同步时间差"),
                    detail: format!("{} -> `{a}` vs {} -> `{b}`", cands[0], cands[1]),
                    conflicting_items: vec![format!("{}={a}", cands[0]), format!("{}={b}", cands[1])],
                    recommended_fix: Some("若遇到 lockfile 找不到最新版或哈希校验失败，等待 5-15 分钟同步或使用 `global` 直连。".into()),
                });
            }
        }
    }
    let _ = is_mirror_tripped;
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};
    use tokio::net::TcpListener;

    async fn spawn_mock_srv(router: Router) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });
        format!("http://{addr}")
    }

    #[test]
    fn version_constraint_parser_and_node_go_shasums_selectors_work() {
        assert!(version_matches_constraint("v20.19.5", "20"));
        assert!(version_matches_constraint("v20.19.5", ">=20 <22"));
        assert!(!version_matches_constraint("v18.20.4", ">=20"));
        assert!(version_matches_constraint("go1.23.4", "1.23"));
        assert!(version_matches_constraint("1.86.0", ">=1.85.0"));

        let node_idx = r#"[
          {"version":"v22.14.0","lts":"Jod","files":["darwin-arm64","linux-x64","win-x64"]},
          {"version":"v20.19.5","lts":"Iron","files":["darwin-arm64","linux-x64","win-x64"]},
          {"version":"v23.5.0","lts":false,"files":["darwin-arm64","linux-x64"]}
        ]"#;
        let (tag, fname, is_lts) =
            parse_node_index_and_select(node_idx, Some("20"), "darwin", "arm64").unwrap();
        assert_eq!(tag, "v20.19.5");
        assert_eq!(fname, "node-v20.19.5-darwin-arm64.tar.gz");
        assert!(is_lts);

        let shasums = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  node-v20.19.5-darwin-arm64.tar.gz\n";
        assert_eq!(
            parse_shasums256_for_filename(shasums, "node-v20.19.5-darwin-arm64.tar.gz").as_deref(),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );

        let go_json = r#"[
          {"version":"go1.23.4","stable":true,"files":[
            {"filename":"go1.23.4.linux-amd64.tar.gz","os":"linux","arch":"amd64","sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","kind":"archive"}
          ]},
          {"version":"go1.24.0","stable":true,"files":[
            {"filename":"go1.24.0.linux-amd64.tar.gz","os":"linux","arch":"amd64","sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","kind":"archive"}
          ]}
        ]"#;
        let (gver, gf, gsha) =
            parse_go_dl_json_and_select(go_json, Some("1.23"), "linux", "amd64").unwrap();
        assert_eq!(gver, "go1.23.4");
        assert_eq!(gf, "go1.23.4.linux-amd64.tar.gz");
        assert_eq!(
            gsha,
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        );
    }

    #[tokio::test]
    async fn smart_resolve_pypi_npm_and_pytorch_cuda_awareness_work() {
        let app = Router::new()
            .route(
                "/pypi/fastapi/json",
                get(|| async {
                    serde_json::json!({
                        "info": { "version": "0.115.6", "requires_python": ">=3.8" },
                        "releases": {
                            "0.114.0": [{
                                "packagetype": "bdist_wheel",
                                "url": "https://files.example.cn/fastapi-0.114.0.whl",
                                "digests": { "sha256": "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc" }
                            }],
                            "0.115.6": [{
                                "packagetype": "bdist_wheel",
                                "url": "https://files.example.cn/fastapi-0.115.6.whl",
                                "digests": { "sha256": "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd" }
                            }]
                        }
                    })
                    .to_string()
                }),
            )
            .route(
                "/next",
                get(|| async {
                    serde_json::json!({
                        "dist-tags": { "latest": "15.2.0" },
                        "versions": {
                            "14.2.5": { "dist": { "tarball": "https://npm.example.cn/next-14.2.5.tgz", "shasum": "abc" }, "engines": { "node": ">=18.17.0" } },
                            "15.2.0": { "dist": { "tarball": "https://npm.example.cn/next-15.2.0.tgz", "shasum": "def" }, "engines": { "node": ">=18.18.0" } }
                        }
                    })
                    .to_string()
                }),
            );
        let base = spawn_mock_srv(app).await;
        let dir = crate::temp_dir("smart-resolve-mock");
        let manifest_path = dir.join("mirrors.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "2.2",
                "layers": {
                    "binaries": {},
                    "containers": {},
                    "package_managers": {
                        "cn": {
                            "PIP_INDEX_URL": format!("{base}/simple"),
                            "NPM_CONFIG_REGISTRY": base
                        }
                    },
                    "package_manager_candidates": {
                        "cn": {
                            "PIP_INDEX_URL": [format!("{base}/simple")],
                            "NPM_CONFIG_REGISTRY": [base]
                        }
                    },
                    "pytorch_wheels": {
                        "cn": {
                            "cpu": ["https://mirrors.aliyun.com/pytorch-wheels/cpu/"],
                            "cu124": ["https://mirrors.aliyun.com/pytorch-wheels/cu124/"]
                        }
                    }
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let py_res = smart_resolve_mirror_resource(&SmartResolveRequest {
            kind: "pypi".into(),
            query: "fastapi".into(),
            version: Some("0.114".into()),
            preset: "china_mainland".into(),
            override_path: Some(manifest_path.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(py_res.resolved_version.as_deref(), Some("0.114.0"));
        assert_eq!(
            py_res.sha256.as_deref(),
            Some("cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc")
        );

        let npm_res = smart_resolve_mirror_resource(&SmartResolveRequest {
            kind: "npm".into(),
            query: "next".into(),
            version: Some("14".into()),
            preset: "china_mainland".into(),
            override_path: Some(manifest_path.clone()),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(npm_res.resolved_version.as_deref(), Some("14.2.5"));

        // PyTorch selector routes macOS / cpu cleanly instead of broken cu124 Linux wheel URL
        let torch_mac = smart_resolve_mirror_resource(&SmartResolveRequest {
            kind: "pytorch".into(),
            query: "torch".into(),
            preset: "china_mainland".into(),
            target_os: Some("macos".into()),
            target_arch: Some("arm64".into()),
            override_path: Some(manifest_path),
            ..Default::default()
        })
        .await
        .unwrap();
        assert_eq!(torch_mac.resolved_version.as_deref(), Some("cpu"));
        assert!(torch_mac.resolved_url.unwrap().contains("/cpu/"));

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn compatibility_analyzer_detects_cross_file_conflicts_and_distro_mismatches() {
        let dir = crate::temp_dir("compat-conflicts");
        fs::write(dir.join(".nvmrc"), "16.20.0\n").unwrap();
        fs::write(
            dir.join("package.json"),
            r#"{"name":"app","engines":{"node":">=20.0.0"},"dependencies":{"electron":"^33.0.0"}}"#,
        )
        .unwrap();
        fs::write(dir.join(".python-version"), "3.9\n").unwrap();
        fs::write(
            dir.join("pyproject.toml"),
            "[project]\nname=\"ai\"\nrequires-python=\">=3.11\"\ndependencies=[\"torch\"]\n",
        )
        .unwrap();
        fs::write(
            dir.join("requirements.txt"),
            "torch==2.5.1+cu118\ntorchvision==0.20.1+cu124\n",
        )
        .unwrap();
        fs::write(
            dir.join("Cargo.toml"),
            "[package]\nname=\"svc\"\nversion=\"0.1.0\"\nedition=\"2024\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("rust-toolchain.toml"),
            "[toolchain]\nchannel = \"1.78.0\"\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join("gradle/wrapper")).unwrap();
        fs::write(
            dir.join("gradle/wrapper/gradle-wrapper.properties"),
            "distributionUrl=https\\://services.gradle.org/distributions/gradle-7.6-bin.zip\n",
        )
        .unwrap();
        fs::write(
            dir.join("build.gradle"),
            "java { toolchain { languageVersion = JavaLanguageVersion.of(21) } }\n",
        )
        .unwrap();
        fs::write(
            dir.join("Dockerfile"),
            "FROM ubuntu:24.04\nARG APT_MIRROR\nRUN apt-get update\n",
        )
        .unwrap();

        let report = analyze_mirror_compatibility(CompatCheckInput {
            project_dir: Some(&dir),
            preset: "china_mainland",
            override_path: None,
            hardware: None,
            target_tool: None,
            target_version: None,
            check_remote: false,
        })
        .await;

        assert!(!report.healthy);
        let codes: BTreeSet<&str> = report.issues.iter().map(|i| i.code.as_str()).collect();
        for expected in [
            "NODE_VERSION_CONFLICT",
            "NODE_ABI_INCOMPATIBLE",
            "PYTHON_VERSION_CONFLICT",
            "CUDA_VARIANT_CONFLICT",
            "RUST_EDITION_TOOLCHAIN_CONFLICT",
            "JAVA_GRADLE_JDK_MISMATCH",
            "DISTRO_MIRROR_MISMATCH",
        ] {
            assert!(
                codes.contains(expected),
                "expected conflict code {expected} in {codes:?}"
            );
        }
        assert!(report.recommended_env_overrides.contains_key("WPMMCC_UBUNTU_MIRROR"));

        let _ = fs::remove_dir_all(dir);
    }
}
