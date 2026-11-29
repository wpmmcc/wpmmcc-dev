//! Private runtime binary manager, 2-second concurrent mirror race, Range resumable
//! downloads with SHA256 verification, Zip-Slip-safe offline `.tar.gz` imports, and scoped env.

pub mod signed_registry;

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

use flate2::read::GzDecoder;
use futures::StreamExt;
use reqwest::header::{RANGE, HeaderValue};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tar::{Archive, Header};
use thiserror::Error;
use tokio::task::JoinSet;
use wpmmcc_protocol::{
    MirrorProbe, MirrorRaceResult, RuntimeCatalogItem, RuntimeInstallReport,
};

const EMBEDDED_MIRRORS_JSON: &str = include_str!("../../../registry/mirrors.json");

#[derive(Debug, Error)]
pub enum RuntimeError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("HTTP error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("Invalid mirror manifest: {0}")]
    Manifest(String),
    #[error("SHA256 checksum mismatch: expected {expected}, got {actual}")]
    ChecksumMismatch { expected: String, actual: String },
    #[error("Offline archive safety violation: {0}")]
    UnsafeArchiveEntry(String),
    #[error("Download failed with HTTP status {0}")]
    BadStatus(u16),
}

#[derive(Debug, Clone, Deserialize)]
pub struct MirrorsManifest {
    pub schema_version: String,
    pub layers: MirrorLayers,
    #[serde(default)]
    pub catalog: Vec<CatalogRuntimeEntry>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct CatalogRuntimeEntry {
    pub tool_id: String,
    pub display_name: String,
    pub version: String,
    pub binary_name: String,
    pub archive_format: String,
    pub install_strategy: String,
    pub official: String,
    pub cn_mirror: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct MirrorLayers {
    pub binaries: BTreeMap<String, BinaryMirrorSet>,
    pub package_managers: BTreeMap<String, BTreeMap<String, String>>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct BinaryMirrorSet {
    pub official: String,
    pub cn_mirror: String,
}

/// Load `registry/mirrors.json` from an optional override path, falling back to embedded defaults.
pub fn load_mirrors_manifest(override_path: Option<&Path>) -> Result<MirrorsManifest, RuntimeError> {
    let raw = match override_path {
        Some(p) if p.is_file() => fs::read_to_string(p)?,
        _ => EMBEDDED_MIRRORS_JSON.to_string(),
    };
    serde_json::from_str(&raw).map_err(|e| RuntimeError::Manifest(e.to_string()))
}

/// Race candidate mirrors concurrently using HTTP HEAD within `timeout_ms` (default 2000ms).
pub async fn race_mirrors(
    preset: &str,
    candidates: &[(String, String)],
    timeout_ms: u64,
) -> MirrorRaceResult {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(200)))
        .build()
        .unwrap_or_default();

    let mut set = JoinSet::new();
    for (name, url) in candidates {
        let client = client.clone();
        let name = name.clone();
        let url = url.clone();
        set.spawn(async move {
            let started = Instant::now();
            match client.head(&url).send().await {
                Ok(resp) => {
                    let latency = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
                    let status = resp.status();
                    // Treat 2xx/3xx/404-on-HEAD-base-path? Strictly accept 2xx/3xx as healthy.
                    let ok = status.is_success() || status.is_redirection();
                    MirrorProbe {
                        name,
                        url,
                        ok,
                        latency_ms: latency,
                        error: (!ok).then(|| format!("HTTP {}", status.as_u16())),
                    }
                }
                Err(err) => MirrorProbe {
                    name,
                    url,
                    ok: false,
                    latency_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
                    error: Some(err.to_string()),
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
    let winner = tested.iter().find(|p| p.ok);

    MirrorRaceResult {
        preset: preset.to_string(),
        winner_url: winner.map(|p| p.url.clone()),
        latency_ms: winner.map(|p| p.latency_ms).unwrap_or(0),
        tested,
    }
}

/// Race default mirror candidates defined in `mirrors.json` for a given preset (`auto`, `china_mainland`, `global`).
pub async fn race_default_mirrors(preset: &str, override_path: Option<&Path>) -> MirrorRaceResult {
    let Ok(manifest) = load_mirrors_manifest(override_path) else {
        return MirrorRaceResult {
            preset: preset.to_string(),
            winner_url: None,
            latency_ms: 0,
            tested: vec![],
        };
    };

    let mut candidates = Vec::new();
    if let Some(caddy) = manifest.layers.binaries.get("caddy") {
        match preset {
            "china_mainland" => candidates.push(("cn_mirror".to_string(), caddy.cn_mirror.clone())),
            "global" => candidates.push(("official".to_string(), caddy.official.clone())),
            _ => {
                candidates.push(("cn_mirror".to_string(), caddy.cn_mirror.clone()));
                candidates.push(("official".to_string(), caddy.official.clone()));
            }
        }
    }
    if let Some(pm) = manifest.layers.package_managers.get("cn")
        && preset != "global"
        && let Some(npm) = pm.get("NPM_CONFIG_REGISTRY")
    {
        candidates.push(("npmmirror_cn".to_string(), npm.clone()));
    }
    if let Some(pm) = manifest.layers.package_managers.get("official")
        && preset != "china_mainland"
        && let Some(npm) = pm.get("NPM_CONFIG_REGISTRY")
    {
        candidates.push(("npmjs_official".to_string(), npm.clone()));
    }

    race_mirrors(preset, &candidates, 2000).await
}

/// Download `url` into `dest` using `<dest>.part`, HTTP Range resume, and strict SHA256 verification.
/// Deletes `.part` immediately if SHA256 does not match.
pub async fn download_verified_resumable(
    url: &str,
    dest: &Path,
    expected_sha256: &str,
) -> Result<PathBuf, RuntimeError> {
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)?;
    }
    let part_path = PathBuf::from(format!("{}.part", dest.display()));
    let existing_len = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);

    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;

    let mut req = client.get(url);
    if existing_len > 0 {
        let range_val = format!("bytes={existing_len}-");
        if let Ok(hv) = HeaderValue::from_str(&range_val) {
            req = req.header(RANGE, hv);
        }
    }

    let resp = req.send().await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(RuntimeError::BadStatus(status.as_u16()));
    }

    // Only append when server honors partial content (206); otherwise restart cleanly.
    let mut file = if existing_len > 0 && status.as_u16() == 206 {
        OpenOptions::new().append(true).open(&part_path)?
    } else {
        File::create(&part_path)?
    };

    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        file.write_all(&bytes)?;
    }
    file.sync_all()?;
    drop(file);

    let actual = sha256_file(&part_path)?;
    if !actual.eq_ignore_ascii_case(expected_sha256.trim()) {
        let _ = fs::remove_file(&part_path);
        return Err(RuntimeError::ChecksumMismatch {
            expected: expected_sha256.to_lowercase(),
            actual,
        });
    }

    fs::rename(&part_path, dest)?;
    Ok(dest.to_path_buf())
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

/// Build non-polluting in-memory environment overrides (`PATH`, `NO_PROXY`, and package mirrors).
pub fn build_scoped_env(
    runtimes_dir: &Path,
    bin_dir: &Path,
    region_preset: &str,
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

    if let Ok(manifest) = load_mirrors_manifest(None) {
        let pm_key = if region_preset == "china_mainland" {
            "cn"
        } else {
            "official"
        };
        if let Some(vars) = manifest.layers.package_managers.get(pm_key) {
            for (k, v) in vars {
                env_map.insert(k.clone(), v.clone());
            }
        }
    }

    env_map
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

/// List supported managed runtimes together with managed and system installation paths.
pub fn list_runtime_catalog(
    runtimes_dir: &Path,
    bin_dir: &Path,
    override_path: Option<&Path>,
) -> Vec<RuntimeCatalogItem> {
    let Ok(manifest) = load_mirrors_manifest(override_path) else {
        return vec![];
    };
    manifest
        .catalog
        .into_iter()
        .map(|entry| {
            let exe = exe_name(&entry.binary_name);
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

            RuntimeCatalogItem {
                tool_id: entry.tool_id,
                display_name: entry.display_name,
                version: entry.version,
                installed,
                managed_path,
                system_path,
                archive_format: entry.archive_format,
                download_url_official: resolve_catalog_url(&entry.official),
                download_url_cn: resolve_catalog_url(&entry.cn_mirror),
                install_strategy: entry.install_strategy,
            }
        })
        .collect()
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
    let clean_tool = tool_id.trim().to_ascii_lowercase();
    let manifest = load_mirrors_manifest(override_manifest)?;
    let entry = manifest
        .catalog
        .into_iter()
        .find(|e| e.tool_id == clean_tool)
        .ok_or_else(|| RuntimeError::Manifest(format!("未知的托管运行时工具: {tool_id}")))?;

    let exe = exe_name(&entry.binary_name);
    let version_dir = runtimes_dir.join(&entry.tool_id).join(&entry.version);
    let target_bin = bin_dir.join(&exe);

    if offline_archive.is_none()
        && source_url.is_none()
        && target_bin.is_file()
    {
        let sha = sha256_file(&target_bin)?;
        let len = fs::metadata(&target_bin)?.len().min(u32::MAX as u64) as u32;
        return Ok(RuntimeInstallReport {
            tool_id: entry.tool_id,
            version: entry.version,
            source_url: "local-cache".to_string(),
            installed_path: target_bin.to_string_lossy().to_string(),
            sha256: sha,
            bytes_written: len,
            reused_existing: true,
        });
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
        if let Some(exp) = expected_sha256
            && !sha.eq_ignore_ascii_case(exp.trim())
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
        let chosen_url = if let Some(explicit) = source_url.filter(|s| !s.trim().is_empty()) {
            explicit.trim().to_string()
        } else {
            let official = resolve_catalog_url(&entry.official);
            let cn = resolve_catalog_url(&entry.cn_mirror);
            let candidates = match preset {
                "china_mainland" => vec![("cn_mirror".to_string(), cn), ("official".to_string(), official)],
                "global" => vec![("official".to_string(), official), ("cn_mirror".to_string(), cn)],
                _ => vec![("cn_mirror".to_string(), cn), ("official".to_string(), official)],
            };
            let race = race_mirrors(preset, &candidates, 2000).await;
            race.winner_url.unwrap_or(candidates[0].1.clone())
        };

        let dl_dest = version_dir.join(format!(
            "{}-{}.download",
            entry.tool_id, entry.version
        ));
        if let Some(exp) = expected_sha256.filter(|s| !s.trim().is_empty()) {
            download_verified_resumable(&chosen_url, &dl_dest, exp).await?;
        } else {
            download_unverified_with_resume(&chosen_url, &dl_dest).await?;
        }
        let sha = sha256_file(&dl_dest)?;
        (chosen_url, dl_dest, sha)
    };

    let archive_name_lower = archive_path
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let is_tgz = archive_name_lower.ends_with(".tar.gz")
        || archive_name_lower.ends_with(".tgz")
        || (offline_archive.is_none()
            && (entry.archive_format == "tar.gz" || entry.archive_format == "tgz"));

    if is_tgz {
        import_offline_tar_gz(&archive_path, &version_dir, None)?;
    } else {
        fs::copy(&archive_path, version_dir.join(&exe))?;
    }

    let installed_exe = find_executable_recursive(&version_dir, &exe).ok_or_else(|| {
        RuntimeError::Manifest(format!(
            "安装完成但未在 {} 中找到可执行文件 `{exe}`",
            version_dir.display()
        ))
    })?;

    ensure_executable_perms(&installed_exe)?;
    fs::copy(&installed_exe, &target_bin)?;
    ensure_executable_perms(&target_bin)?;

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
    let tmp = output_path.with_extension("tar.gz.tmp");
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
    fs::rename(&tmp, output_path)?;
    Ok(fs::metadata(output_path)?.len().min(u32::MAX as u64) as u32)
}

async fn download_unverified_with_resume(url: &str, dest: &Path) -> Result<(), RuntimeError> {
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(60))
        .build()?;
    let resp = client.get(url).send().await?;
    let status = resp.status();
    if !status.is_success() {
        return Err(RuntimeError::BadStatus(status.as_u16()));
    }
    let mut file = File::create(dest)?;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let bytes = chunk?;
        file.write_all(&bytes)?;
    }
    file.sync_all()?;
    Ok(())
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

fn ensure_executable_perms(_path: &Path) -> Result<(), RuntimeError> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(_path, fs::Permissions::from_mode(0o755))?;
    }
    Ok(())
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
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-rt-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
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

    #[test]
    fn catalog_lists_all_six_runtimes_and_detects_installed_managed_binary() {
        let dir = temp_dir("catalog");
        let runtimes_dir = dir.join("runtimes");
        let bin_dir = dir.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let fake_uv = bin_dir.join(exe_name("uv"));
        fs::write(&fake_uv, b"uv-bin").unwrap();

        let catalog = list_runtime_catalog(&runtimes_dir, &bin_dir, None);
        assert_eq!(catalog.len(), 6);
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
}
