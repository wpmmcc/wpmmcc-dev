//! 5-check offline release preflight gate and standard self-contained delivery bundler (DOC-09).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use regex::Regex;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use wpmmcc_protocol::{
    DeployHistoryRecord, DeployHistoryReport, PreflightFinding, ReleasePreflightReport,
    WpmmccProject,
};

const ANY_DEPTH_SKIP_DIRS: &[&str] = &[
    ".git",
    ".wpmmcc-dev",
    "node_modules",
    "target",
    ".venv",
    "venv",
    "__pycache__",
    ".next",
    ".nuxt",
    ".turbo",
    ".pytest_cache",
    ".mypy_cache",
];

const ROOT_ONLY_SKIP_DIRS: &[&str] = &[
    "board",
    "issues",
    "specs",
    "knowledge",
    "decisions",
    "changes",
    "standards",
    "releases",
    "dist",
    ".agents",
];

const MAX_RELEASE_BACKUPS: usize = 5;

const SKIP_APP_FILES: &[&str] = &[
    "wpmmcc.json",
    ".template-lock.json",
    ".syncignore",
    "AGENTS.md",
];

fn should_skip_dir(root: &Path, parent_dir: &Path, name: &str) -> bool {
    ANY_DEPTH_SKIP_DIRS.contains(&name)
        || (parent_dir == root && ROOT_ONLY_SKIP_DIRS.contains(&name))
}

fn is_symlink_path(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false)
}

/// Derive a deterministic, globally collision-free, lowercase ASCII deploy slug (`<= 57` chars)
/// used consistently for Compose `name:`, Docker image prefixes, release archive filenames,
/// `release-manifest.json`, and `DEPLOY.md`.
pub fn effective_deploy_slug(project: &WpmmccProject) -> String {
    let mut clean = String::new();
    let mut last_dash = false;
    for ch in project.slug.chars() {
        let low = ch.to_ascii_lowercase();
        if low.is_ascii_lowercase() || low.is_ascii_digit() {
            clean.push(low);
            last_dash = false;
        } else if low == '-' && !clean.is_empty() && !last_dash {
            clean.push('-');
            last_dash = true;
        }
    }
    let trimmed_clean = clean.trim_matches('-');
    let base = if trimmed_clean.is_empty() {
        "wpmmcc".to_string()
    } else {
        trimmed_clean.to_string()
    };

    let alnum: String = project
        .project_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .map(|c| c.to_ascii_lowercase())
        .collect();
    let tail8 = if alnum.len() >= 8 {
        &alnum[alnum.len() - 8..]
    } else if !alnum.is_empty() {
        &alnum
    } else {
        "00000000"
    };

    let expected_suffix = format!("-{tail8}");
    if base.ends_with(&expected_suffix) && base.len() <= 64 {
        return base;
    }

    let prefix_slice = if base.len() > 48 {
        &base[..48]
    } else {
        base.as_str()
    };
    let prefix = prefix_slice.trim_matches('-');
    let prefix = if prefix.is_empty() { "wpmmcc" } else { prefix };
    format!("{prefix}-{tail8}")
}

/// Strictly parse a SemVer release directory name (`v<major>.<minor>.<patch>[-prerelease][+build]`).
/// Rejects unrelated directories such as `vendor-tools` or `v1.2`.
pub fn parse_strict_semver_dir(dir_name: &str) -> Option<(u64, u64, u64, String)> {
    let rest = dir_name.strip_prefix('v')?;
    parse_strict_semver_value(rest)
}

fn parse_strict_semver_value(raw: &str) -> Option<(u64, u64, u64, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let split_idx = trimmed.find(['-', '+']);
    let (core, suffix) = match split_idx {
        Some(idx) => (&trimmed[..idx], Some(&trimmed[idx..])),
        None => (trimmed, None),
    };
    let parts: Vec<&str> = core.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    for p in &parts {
        if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
    }
    let major = parts[0].parse::<u64>().ok()?;
    let minor = parts[1].parse::<u64>().ok()?;
    let patch = parts[2].parse::<u64>().ok()?;

    if let Some(suf) = suffix {
        let body = &suf[1..];
        if body.is_empty()
            || !body
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+'))
            || body.starts_with('.')
            || body.ends_with('.')
            || body.contains("..")
        {
            return None;
        }
    }

    Some((major, minor, patch, trimmed.to_string()))
}

fn backup_corrupt_history_file(project_root: &Path, history_path: &Path) -> Result<PathBuf, String> {
    let meta_dir = project_root.join(".wpmmcc-dev");
    fs::create_dir_all(&meta_dir).map_err(|e| format!("创建 .wpmmcc-dev 目录失败: {e}"))?;
    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let mut backup_path = meta_dir.join(format!("export-history.corrupt-{ts}.bak"));
    let mut suffix = 1u32;
    while backup_path.exists() {
        backup_path = meta_dir.join(format!("export-history.corrupt-{ts}-{suffix}.bak"));
        suffix += 1;
    }
    fs::rename(history_path, &backup_path).map_err(|e| {
        format!(
            "备份损坏的导出历史文件至 `{}` 失败: {e}",
            backup_path.display()
        )
    })?;
    Ok(backup_path)
}

fn write_export_history_atomic(
    project_root: &Path,
    records: &[DeployHistoryRecord],
) -> Result<(), String> {
    let meta_dir = project_root.join(".wpmmcc-dev");
    fs::create_dir_all(&meta_dir).map_err(|e| format!("创建 .wpmmcc-dev 目录失败: {e}"))?;
    let history_path = meta_dir.join("export-history.json");
    let ts = Utc::now().timestamp_nanos_opt().unwrap_or(0);
    let tmp_path = meta_dir.join(format!(".export-history.{ts}.{}.tmp", std::process::id()));
    let payload = serde_json::to_string_pretty(records)
        .map_err(|e| format!("序列化导出历史失败: {e}"))?
        + "\n";
    {
        let mut f = File::create(&tmp_path)
            .map_err(|e| format!("创建导出历史临时文件失败: {e}"))?;
        f.write_all(payload.as_bytes())
            .map_err(|e| format!("写入导出历史临时文件失败: {e}"))?;
        f.sync_all()
            .map_err(|e| format!("落盘导出历史临时文件失败: {e}"))?;
    }
    fs::rename(&tmp_path, &history_path).map_err(|e| format!("原子提交导出历史失败: {e}"))?;
    Ok(())
}

/// Atomically append a local delivery export record to `.wpmmcc-dev/export-history.json`.
/// If the existing JSON file is corrupted, backs it up to `.wpmmcc-dev/export-history.corrupt-<ts>.bak`
/// and returns a recovery warning instead of silently wiping data.
pub fn append_export_history(
    project_root: &Path,
    rec: &DeployHistoryRecord,
) -> Result<Option<String>, String> {
    let history_path = project_root.join(".wpmmcc-dev/export-history.json");
    let mut warning: Option<String> = None;
    let mut records: Vec<DeployHistoryRecord> = if history_path.is_file() {
        match fs::read_to_string(&history_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<DeployHistoryRecord>>(&raw).ok())
        {
            Some(list) => list,
            None => {
                let bak = backup_corrupt_history_file(project_root, &history_path)?;
                warning = Some(format!(
                    "检测到损坏的 .wpmmcc-dev/export-history.json，已自动备份至 `{}` 并重建历史记录",
                    bak.display()
                ));
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    records.push(rec.clone());
    const MAX_HISTORY_RECORDS: usize = 200;
    if records.len() > MAX_HISTORY_RECORDS {
        let drop_n = records.len() - MAX_HISTORY_RECORDS;
        records.drain(0..drop_n);
    }
    write_export_history_atomic(project_root, &records)?;
    Ok(warning)
}

/// Read `.wpmmcc-dev/export-history.json` (with corrupt-file backup recovery) and scan
/// `releases/v*` using strict SemVer filtering to compute `existing_versions` and `suggested_next_version`.
pub fn read_export_history_with_recovery(project_root: &Path) -> DeployHistoryReport {
    let history_path = project_root.join(".wpmmcc-dev/export-history.json");
    let mut corrupt_backup_warning: Option<String> = None;
    let history: Vec<DeployHistoryRecord> = if history_path.is_file() {
        match fs::read_to_string(&history_path)
            .ok()
            .and_then(|raw| serde_json::from_str::<Vec<DeployHistoryRecord>>(&raw).ok())
        {
            Some(list) => list,
            None => {
                match backup_corrupt_history_file(project_root, &history_path) {
                    Ok(bak) => {
                        corrupt_backup_warning = Some(format!(
                            "检测到损坏的 .wpmmcc-dev/export-history.json，已备份至 `{}` 并以空历史恢复",
                            bak.display()
                        ));
                    }
                    Err(e) => {
                        corrupt_backup_warning = Some(format!(
                            "检测到损坏的 .wpmmcc-dev/export-history.json（备份失败：{e}）"
                        ));
                    }
                }
                Vec::new()
            }
        }
    } else {
        Vec::new()
    };

    let mut semver_dirs: Vec<(u64, u64, u64, String)> = Vec::new();
    let releases_root = project_root.join("releases");
    if releases_root.is_dir()
        && let Ok(entries) = fs::read_dir(&releases_root)
    {
        for entry in entries.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            if !ft.is_dir() || ft.is_symlink() {
                continue;
            }
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(parsed) = parse_strict_semver_dir(&name) {
                semver_dirs.push(parsed);
            }
        }
    }
    semver_dirs.sort_by(|a, b| (a.0, a.1, a.2, &a.3).cmp(&(b.0, b.1, b.2, &b.3)));

    let mut existing_versions = Vec::new();
    let mut seen_versions = BTreeSet::new();
    let mut max_triple: Option<(u64, u64, u64)> = None;

    for (maj, min, pat, ver_str) in &semver_dirs {
        if seen_versions.insert(ver_str.clone()) {
            existing_versions.push(ver_str.clone());
        }
        let triple = (*maj, *min, *pat);
        if max_triple.is_none_or(|cur| triple > cur) {
            max_triple = Some(triple);
        }
    }
    for rec in &history {
        let stripped = rec.version.trim().trim_start_matches('v');
        if let Some((maj, min, pat, _)) = parse_strict_semver_value(stripped) {
            let triple = (maj, min, pat);
            if max_triple.is_none_or(|cur| triple > cur) {
                max_triple = Some(triple);
            }
        }
    }

    let suggested_next_version = match max_triple {
        Some((maj, min, pat)) => format!("{maj}.{min}.{}", pat.saturating_add(1)),
        None => "1.0.0".to_string(),
    };

    DeployHistoryReport {
        history,
        existing_versions,
        suggested_next_version,
        corrupt_backup_warning,
    }
}

/// Run the 5 offline safety checks before producing a production delivery bundle.
pub fn run_release_preflight(project_root: &Path) -> ReleasePreflightReport {
    let mut findings = Vec::new();
    scan_dir(project_root, project_root, &mut findings);
    scan_open_issues_and_board(project_root, &mut findings);

    if !project_root.join(".env.prod.example").is_file() {
        findings.push(PreflightFinding {
            severity: "warning".to_string(),
            rule: "ENV_EXAMPLE_MISSING".to_string(),
            file: ".env.prod.example".to_string(),
            line: None,
            message: "尚未发现 .env.prod.example，打包时将自动生成标准模板。".to_string(),
        });
    }

    let compose_candidate = project_root.join("docker-compose.prod.yml");
    if compose_candidate.is_file()
        && let Ok(text) = fs::read_to_string(&compose_candidate)
    {
        if !text.contains("restart:") {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_MISSING_RESTART".to_string(),
                file: "docker-compose.prod.yml".to_string(),
                line: None,
                message: "建议在生产编排中添加 restart: unless-stopped。".to_string(),
            });
        }
        if !text.contains("healthcheck:") {
            findings.push(PreflightFinding {
                severity: "warning".to_string(),
                rule: "COMPOSE_MISSING_HEALTHCHECK".to_string(),
                file: "docker-compose.prod.yml".to_string(),
                line: None,
                message: "建议在生产编排中声明 healthcheck 探活节点。".to_string(),
            });
        }
    }

    let error_count = findings.iter().filter(|f| f.severity == "error").count() as u32;
    let warning_count = findings.iter().filter(|f| f.severity == "warning").count() as u32;

    ReleasePreflightReport {
        passed: error_count == 0,
        error_count,
        warning_count,
        findings,
    }
}

/// Generate a standalone `<project>/releases/v<version>/` bundle after passing preflight.
pub fn prepare_release_bundle(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
) -> Result<serde_json::Value, String> {
    let clean_ver = version.trim().trim_start_matches('v');
    if clean_ver.is_empty()
        || !clean_ver
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_')
    {
        return Err("无效的发布版本号格式".to_string());
    }

    let preflight = run_release_preflight(project_root);
    if !preflight.passed {
        return Err(format!(
            "发版安全体检未通过（发现 {} 个高危阻断项），请先清理敏感密钥或硬编码地址",
            preflight.error_count
        ));
    }

    let deploy_slug = effective_deploy_slug(project);
    let plan = detect_deployment_plan(project_root, project, clean_ver)?;
    let env_vars = scan_required_env_vars(project_root);

    let release_dir = project_root.join("releases").join(format!("v{clean_ver}"));
    let prior_archive = project_root
        .join("releases")
        .join(format!("{deploy_slug}-v{clean_ver}-delivery.tar.gz"));
    let backup_dir = if release_dir.exists() {
        Some(backup_prior_release_bundle(
            project_root,
            &release_dir,
            &prior_archive,
            clean_ver,
        )?)
    } else {
        None
    };

    let deploy_dir = release_dir.join("deploy");
    let app_dir = release_dir.join("app");
    // Only recreate managed paths so extra user-placed files in `releases/v<ver>/` survive!
    if app_dir.exists() {
        fs::remove_dir_all(&app_dir).map_err(|e| e.to_string())?;
    }
    if deploy_dir.exists() {
        fs::remove_dir_all(&deploy_dir).map_err(|e| e.to_string())?;
    }
    for managed in [".env.prod.example", "release-manifest.json"] {
        let p = release_dir.join(managed);
        if p.exists() {
            let _ = fs::remove_file(&p);
        }
    }
    fs::create_dir_all(&deploy_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;

    copy_clean_app_tree(project_root, project_root, &app_dir)?;
    if plan.include_dist_dir {
        let dist_src = project_root.join("dist");
        if dist_src.is_dir() {
            let dist_dst = app_dir.join("dist");
            fs::create_dir_all(&dist_dst).map_err(|e| e.to_string())?;
            copy_clean_app_tree(project_root, &dist_src, &app_dir)?;
        }
    }

    let env_example_src = project_root.join(".env.prod.example");
    if env_example_src.is_file() {
        let existing_env = fs::read_to_string(&env_example_src).map_err(|e| e.to_string())?;
        let merged_env = merge_env_prod_example(&existing_env, &env_vars);
        fs::write(release_dir.join(".env.prod.example"), merged_env).map_err(|e| e.to_string())?;
    } else {
        let env_example = render_env_prod_example(&env_vars);
        fs::write(release_dir.join(".env.prod.example"), env_example)
            .map_err(|e| e.to_string())?;
    }

    if let Some(ref dockerfile) = plan.dockerfile {
        fs::write(deploy_dir.join("Dockerfile"), dockerfile).map_err(|e| e.to_string())?;
    }
    for (filename, content) in &plan.extra_deploy_files {
        fs::write(deploy_dir.join(filename), content).map_err(|e| e.to_string())?;
    }
    fs::write(deploy_dir.join("docker-compose.prod.yml"), &plan.compose_prod)
        .map_err(|e| e.to_string())?;

    // N-07: Generate executable offline secret bootstrap script `deploy/init-env.sh` (`0o755`).
    let init_env_path = deploy_dir.join("init-env.sh");
    fs::write(&init_env_path, render_init_env_sh()).map_err(|e| e.to_string())?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&init_env_path, fs::Permissions::from_mode(0o755))
            .map_err(|e| e.to_string())?;
    }

    let caddy_src = project_root.join("deploy/Caddyfile");
    if caddy_src.is_file() {
        fs::copy(&caddy_src, deploy_dir.join("Caddyfile")).map_err(|e| e.to_string())?;
    }

    let deploy_md = render_deploy_md(project, clean_ver, plan.health_check_path);
    fs::write(release_dir.join("DEPLOY.md"), deploy_md).map_err(|e| e.to_string())?;

    let required_env_json: Vec<serde_json::Value> = env_vars
        .iter()
        .map(|v| {
            serde_json::json!({
                "key": v.key,
                "secret": v.secret
            })
        })
        .collect();

    let manifest = serde_json::json!({
        "schema_version": "1.0",
        "project_id": project.project_id,
        "project_slug": project.slug,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "version": clean_ver,
        "profile": project.profile.as_str(),
        "runtime_kind": plan.runtime_kind,
        "created_at": Utc::now().to_rfc3339(),
        "required_env_keys": required_env_json,
        "deploy_entry": {
            "compose_file": "deploy/docker-compose.prod.yml",
            "init_env_script": "deploy/init-env.sh",
            "health_check_path": plan.health_check_path,
            "expect_status": 200
        }
    });
    let manifest_str = serde_json::to_string_pretty(&manifest).map_err(|e| e.to_string())? + "\n";
    let manifest_sha = sha256_hex(manifest_str.as_bytes());
    fs::write(release_dir.join("release-manifest.json"), &manifest_str)
        .map_err(|e| e.to_string())?;

    Ok(serde_json::json!({
        "version": clean_ver,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "release_dir": release_dir.to_string_lossy(),
        "manifest_sha256": manifest_sha,
        "runtime_kind": plan.runtime_kind,
        "backup_dir": backup_dir.as_ref().map(|p| p.to_string_lossy().to_string()),
        "preflight": preflight
    }))
}

/// Enforce release preflight, refresh `releases/v<version>/`, pack it into a standalone
/// `releases/<deploy_slug>-v<version>-delivery.tar.gz` archive with SHA-256 checksum,
/// and atomically record the export in `.wpmmcc-dev/export-history.json`.
pub fn export_release_archive(
    project_root: &Path,
    project: &WpmmccProject,
    version: &str,
) -> Result<serde_json::Value, String> {
    let bundle = prepare_release_bundle(project_root, project, version)?;
    let clean_ver = bundle["version"]
        .as_str()
        .unwrap_or_else(|| version.trim().trim_start_matches('v'))
        .to_string();
    let deploy_slug = effective_deploy_slug(project);

    let releases_root = project_root.join("releases");
    let release_dir = releases_root.join(format!("v{clean_ver}"));
    let archive_name = format!("{deploy_slug}-v{clean_ver}-delivery.tar.gz");
    let archive_path = releases_root.join(&archive_name);
    let tmp_path = releases_root.join(format!(".{archive_name}.tmp"));

    {
        let out_file = File::create(&tmp_path).map_err(|e| format!("创建交付归档文件失败: {e}"))?;
        let encoder = GzEncoder::new(out_file, Compression::default());
        let mut builder = tar::Builder::new(encoder);

        for entry in WalkDir::new(&release_dir)
            .follow_links(false)
            .sort_by_file_name()
        {
            let entry = entry.map_err(|e| format!("遍历交付目录失败: {e}"))?;
            if entry.depth() == 0 || entry.file_type().is_symlink() || !entry.file_type().is_file()
            {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if fname == ".env" || (fname.starts_with(".env.") && !fname.ends_with(".example")) {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&release_dir)
                .map_err(|e| e.to_string())?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if rel_posix == "deploy/init-env.sh" {
                let data = fs::read(entry.path())
                    .map_err(|e| format!("读取交付脚本 `{rel_posix}` 失败: {e}"))?;
                let mut header = tar::Header::new_gnu();
                header.set_size(data.len() as u64);
                header.set_mode(0o755);
                header.set_mtime(Utc::now().timestamp().max(0) as u64);
                header.set_cksum();
                builder
                    .append_data(&mut header, &rel_posix, data.as_slice())
                    .map_err(|e| format!("写入可执行脚本 `{rel_posix}` 失败: {e}"))?;
            } else {
                builder
                    .append_path_with_name(entry.path(), &rel_posix)
                    .map_err(|e| format!("写入交付归档条目 `{rel_posix}` 失败: {e}"))?;
            }
        }

        let encoder = builder
            .into_inner()
            .map_err(|e| format!("封装 tar 交付归档失败: {e}"))?;
        encoder
            .finish()
            .map_err(|e| format!("完成 gzip 交付压缩流失败: {e}"))?;
    }

    fs::rename(&tmp_path, &archive_path).map_err(|e| format!("提交交付归档失败: {e}"))?;
    let archive_data = fs::read(&archive_path).map_err(|e| format!("读取交付归档失败: {e}"))?;
    let archive_bytes = archive_data.len() as u64;
    let sha256 = sha256_hex(&archive_data);

    let history_rec = DeployHistoryRecord {
        timestamp: Utc::now().to_rfc3339(),
        version: clean_ver.clone(),
        archive_path: archive_path.to_string_lossy().to_string(),
        sha256: sha256.clone(),
        bundle_dir: release_dir.to_string_lossy().to_string(),
        compose_project_name: deploy_slug.clone(),
    };
    let history_warning = append_export_history(project_root, &history_rec)?;

    Ok(serde_json::json!({
        "version": clean_ver,
        "exported": true,
        "deploy_slug": deploy_slug,
        "compose_project_name": deploy_slug,
        "release_dir": release_dir.to_string_lossy(),
        "archive_path": archive_path.to_string_lossy(),
        "archive_bytes": archive_bytes,
        "sha256": sha256,
        "backup_dir": bundle["backup_dir"],
        "preflight": bundle["preflight"],
        "history_warning": history_warning,
        "note": "L3 人类授权导出已通过"
    }))
}

fn scan_dir(root: &Path, dir: &Path, findings: &mut Vec<PreflightFinding>) {
    static SECRET_RE: OnceLock<Vec<(&'static str, Regex)>> = OnceLock::new();
    static LOCAL_URL_RE: OnceLock<Regex> = OnceLock::new();

    let secrets = SECRET_RE.get_or_init(|| {
        vec![
            ("SECRET_API_KEY", Regex::new(r"sk-[A-Za-z0-9_-]{12,}").unwrap()),
            ("SECRET_GH_TOKEN", Regex::new(r"ghp_[A-Za-z0-9]{12,}").unwrap()),
            ("SECRET_AWS_KEY", Regex::new(r"AKIA[0-9A-Z]{16}").unwrap()),
            (
                "SECRET_PRIVATE_KEY",
                Regex::new(r"-----BEGIN [A-Z ]*PRIVATE KEY-----").unwrap(),
            ),
        ]
    });
    let local_url_re = LOCAL_URL_RE
        .get_or_init(|| Regex::new(r"https?://(localhost|127\.0\.0\.1)(:\d+)?").unwrap());

    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if should_skip_dir(root, dir, &name) {
                continue;
            }
            scan_dir(root, &path, findings);
            continue;
        }
        if !ft.is_file() {
            continue;
        }

        let rel = path
            .strip_prefix(root)
            .unwrap_or(&path)
            .to_string_lossy()
            .replace('\\', "/");

        if name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example")) {
            findings.push(PreflightFinding {
                severity: "error".to_string(),
                rule: "REAL_ENV_FILE_PRESENT".to_string(),
                file: rel,
                line: None,
                message: "检测到真实 .env 文件，打包交付时将自动剥离，请勿将真实密钥写入代码。".to_string(),
            });
            continue;
        }

        let Ok(content) = fs::read_to_string(&path) else {
            continue;
        };
        for (idx, line) in content.lines().enumerate() {
            let line_no = (idx + 1) as u32;
            for (rule, re) in secrets {
                if re.is_match(line) {
                    findings.push(PreflightFinding {
                        severity: "error".to_string(),
                        rule: (*rule).to_string(),
                        file: rel.clone(),
                        line: Some(line_no),
                        message: "源码中检测到疑似敏感密钥/私钥明文，请抽离至环境变量。".to_string(),
                    });
                }
            }
            if !rel.ends_with(".md")
                && !rel.ends_with(".toml")
                && rel != "wpmmcc.json"
                && local_url_re.is_match(line)
            {
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "HARDCODED_LOCAL_URL".to_string(),
                    file: rel.clone(),
                    line: Some(line_no),
                    message: "检测到硬编码本地地址，建议改由环境变量注入以便上线部署。".to_string(),
                });
            }
        }
    }
}

fn scan_open_issues_and_board(project_root: &Path, findings: &mut Vec<PreflightFinding>) {
    let issues_dir = project_root.join("issues");
    if issues_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&issues_dir)
    {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let status = val
                .get("status")
                .and_then(|v| v.as_str())
                .unwrap_or("open");
            if !status.eq_ignore_ascii_case("closed") {
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("issue.json");
                let issue_id = val
                    .get("issue_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(fname);
                let title = val
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("未命名问题");
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "OPEN_ISSUES_REMAINING".to_string(),
                    file: format!("issues/{fname}"),
                    line: None,
                    message: format!("仍有未关闭问题 {issue_id}（{status}）：{title}，建议发版前确认验收。"),
                });
            }
        }
    }

    let board_dir = project_root.join("board");
    if board_dir.is_dir()
        && let Ok(entries) = fs::read_dir(&board_dir)
    {
        let mut paths: Vec<_> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if path.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(raw) = fs::read_to_string(&path) else {
                continue;
            };
            let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
                continue;
            };
            let column = val
                .get("column")
                .and_then(|v| v.as_str())
                .unwrap_or("todo");
            if !column.eq_ignore_ascii_case("done") {
                let fname = path
                    .file_name()
                    .and_then(|s| s.to_str())
                    .unwrap_or("card.json");
                let card_id = val
                    .get("card_id")
                    .and_then(|v| v.as_str())
                    .unwrap_or(fname);
                let title = val
                    .get("title")
                    .and_then(|v| v.as_str())
                    .unwrap_or("未命名卡片");
                findings.push(PreflightFinding {
                    severity: "warning".to_string(),
                    rule: "UNVERIFIED_BOARD_CARDS".to_string(),
                    file: format!("board/{fname}"),
                    line: None,
                    message: format!("看板任务 {card_id} 尚未完成验收（当前列：{column}）：{title}。"),
                });
            }
        }
    }
}

fn copy_dir_recursive_no_symlinks(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir_all(dst).map_err(|e| e.to_string())?;
    let Ok(entries) = fs::read_dir(src) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let src_path = entry.path();
        let dst_path = dst.join(entry.file_name());
        if ft.is_dir() {
            copy_dir_recursive_no_symlinks(&src_path, &dst_path)?;
        } else if ft.is_file() {
            fs::copy(&src_path, &dst_path).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

fn backup_prior_release_bundle(
    project_root: &Path,
    release_dir: &Path,
    prior_archive: &Path,
    clean_ver: &str,
) -> Result<PathBuf, String> {
    let backups_root = project_root.join(".wpmmcc-dev/artifacts/release-backups");
    fs::create_dir_all(&backups_root).map_err(|e| e.to_string())?;

    let ts = Utc::now().format("%Y%m%d%H%M%S%3f");
    let mut backup_dir = backups_root.join(format!("v{clean_ver}-{ts}"));
    let mut suffix = 1u32;
    while backup_dir.exists() {
        backup_dir = backups_root.join(format!("v{clean_ver}-{ts}-{suffix}"));
        suffix += 1;
    }
    fs::create_dir_all(&backup_dir).map_err(|e| e.to_string())?;

    let prior_manifest: Option<serde_json::Value> =
        fs::read_to_string(release_dir.join("release-manifest.json"))
            .ok()
            .and_then(|raw| serde_json::from_str(&raw).ok());

    copy_dir_recursive_no_symlinks(release_dir, &backup_dir.join("bundle"))?;

    let mut archive_size = 0u64;
    let mut archive_sha256 = None;
    let mut copied_archive_name = None;
    if prior_archive.is_file() && !is_symlink_path(prior_archive) {
        if let Ok(bytes) = fs::read(prior_archive) {
            archive_size = bytes.len() as u64;
            archive_sha256 = Some(sha256_hex(&bytes));
        }
        if let Some(fname) = prior_archive.file_name().and_then(|s| s.to_str()) {
            fs::copy(prior_archive, backup_dir.join(fname)).map_err(|e| e.to_string())?;
            copied_archive_name = Some(fname.to_string());
        }
    }

    let record = serde_json::json!({
        "schema_version": "1.0",
        "version": clean_ver,
        "backed_up_at": Utc::now().to_rfc3339(),
        "prior_archive_name": copied_archive_name,
        "prior_archive_bytes": archive_size,
        "prior_archive_sha256": archive_sha256,
        "prior_manifest": prior_manifest,
    });
    let payload = serde_json::to_string_pretty(&record).map_err(|e| e.to_string())? + "\n";
    fs::write(backup_dir.join("backup-manifest.json"), payload).map_err(|e| e.to_string())?;

    // Prune older backup directories, retaining only the latest MAX_RELEASE_BACKUPS.
    if let Ok(entries) = fs::read_dir(&backups_root) {
        let mut dirs: Vec<PathBuf> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                (ft.is_dir() && !ft.is_symlink()).then_some(e.path())
            })
            .collect();
        dirs.sort_by_key(|p| {
            let mtime = fs::metadata(p)
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                .map(|d| d.as_nanos())
                .unwrap_or(0);
            let name = p
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("")
                .to_string();
            (mtime, name)
        });
        if dirs.len() > MAX_RELEASE_BACKUPS {
            for old in &dirs[..dirs.len() - MAX_RELEASE_BACKUPS] {
                let _ = fs::remove_dir_all(old);
            }
        }
    }

    Ok(backup_dir)
}

fn copy_clean_app_tree(root: &Path, dir: &Path, out_app: &Path) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let Ok(ft) = entry.file_type() else {
            continue;
        };
        if ft.is_symlink() {
            continue;
        }
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if ft.is_dir() {
            if should_skip_dir(root, dir, &name) {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            fs::create_dir_all(out_app.join(rel)).map_err(|e| e.to_string())?;
            copy_clean_app_tree(root, &path, out_app)?;
        } else if ft.is_file() {
            if SKIP_APP_FILES.contains(&name.as_str())
                || name == ".env"
                || (name.starts_with(".env.") && !name.ends_with(".example"))
            {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            fs::copy(&path, out_app.join(rel)).map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

struct DeploymentPlan {
    runtime_kind: &'static str,
    dockerfile: Option<String>,
    extra_deploy_files: Vec<(&'static str, String)>,
    compose_prod: String,
    health_check_path: &'static str,
    include_dist_dir: bool,
}

#[derive(Debug, Clone)]
struct RequiredEnvVar {
    key: String,
    default_value: Option<String>,
    secret: bool,
}

fn compose_defines_service(raw: &str, service_name: &str) -> bool {
    let target = format!("{service_name}:");
    let mut in_services = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = line.len() - line.trim_start_matches(' ').len();
        if indent == 0 {
            in_services = trimmed == "services:";
        } else if in_services && indent == 2 && trimmed == target {
            return true;
        }
    }
    false
}

fn extract_compose_env_default(raw: &str, var_name: &str, fallback: &str) -> String {
    let needle = format!("${{{var_name}:-");
    if let Some(start) = raw.find(&needle) {
        let rest = &raw[start + needle.len()..];
        if let Some(end) = rest.find('}') {
            let val = rest[..end].trim();
            if !val.is_empty() && !val.contains("${") {
                return val.to_string();
            }
        }
    }
    fallback.to_string()
}

fn extract_compose_password_var(raw: &str) -> String {
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("POSTGRES_PASSWORD:")
            && let Some(start) = trimmed.find("${")
        {
            let rest = &trimmed[start + 2..];
            let var: String = rest
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || *c == '_')
                .collect();
            if !var.is_empty() {
                return var;
            }
        }
    }
    "PG_PASS".to_string()
}

fn find_monorepo_python_api_entry(project_root: &Path) -> Option<String> {
    for candidate in [
        "services/api/server.py",
        "services/api/store_api.py",
        "services/api/main.py",
        "services/api/app.py",
    ] {
        if project_root.join(candidate).is_file() {
            return Some(candidate.to_string());
        }
    }
    if let Ok(entries) = fs::read_dir(project_root.join("services/api")) {
        let mut py_files: Vec<String> = entries
            .flatten()
            .filter_map(|e| {
                let ft = e.file_type().ok()?;
                if !ft.is_file() || ft.is_symlink() {
                    return None;
                }
                let name = e.file_name().to_string_lossy().to_string();
                name.ends_with(".py").then(|| format!("services/api/{name}"))
            })
            .collect();
        py_files.sort();
        if let Some(first) = py_files.into_iter().next() {
            return Some(first);
        }
    }
    None
}

enum MonorepoApiStack {
    Python,
    Node,
    Go,
}

fn detect_monorepo_api_stack(project_root: &Path) -> Result<MonorepoApiStack, String> {
    let api_dir = project_root.join("services/api");
    let has_py_manifest =
        api_dir.join("pyproject.toml").is_file() || api_dir.join("requirements.txt").is_file();
    if has_py_manifest {
        return Ok(MonorepoApiStack::Python);
    }
    if api_dir.join("package.json").is_file() {
        return Ok(MonorepoApiStack::Node);
    }
    if api_dir.join("go.mod").is_file() {
        return Ok(MonorepoApiStack::Go);
    }
    if find_monorepo_python_api_entry(project_root).is_some() {
        return Ok(MonorepoApiStack::Python);
    }
    Err(
        "Monorepo services/api 未检测到受支持的语言依赖或启动入口（package.json / pyproject.toml / requirements.txt / go.mod），请补充后再打包"
            .to_string(),
    )
}

fn build_monorepo_fullstack_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
    existing_compose: &str,
    web_subdir: &str,
) -> Result<DeploymentPlan, String> {
    let stack = detect_monorepo_api_stack(project_root)?;
    let ns = effective_deploy_slug(project);
    let declared_runtimes = extract_workspace_runtimes(project_root);

    let (api_dockerfile, api_healthcheck) = match stack {
        MonorepoApiStack::Python => {
            let python_ver = declared_runtimes
                .get("python")
                .map(String::as_str)
                .unwrap_or("3.12");
            let api_entry = find_monorepo_python_api_entry(project_root)
                .unwrap_or_else(|| "services/api/server.py".to_string());
            let root_req = project_root.join("requirements.txt").is_file();
            let api_req = project_root.join("services/api/requirements.txt").is_file();
            let root_pyproj = project_root.join("pyproject.toml").is_file();
            let api_pyproj = project_root.join("services/api/pyproject.toml").is_file();

            let deps_text = format!(
                "{}\n{}\n{}\n{}",
                fs::read_to_string(project_root.join("requirements.txt")).unwrap_or_default(),
                fs::read_to_string(project_root.join("services/api/requirements.txt"))
                    .unwrap_or_default(),
                fs::read_to_string(project_root.join("pyproject.toml")).unwrap_or_default(),
                fs::read_to_string(project_root.join("services/api/pyproject.toml"))
                    .unwrap_or_default(),
            )
            .to_ascii_lowercase();
            let is_asgi = deps_text.contains("fastapi") || deps_text.contains("uvicorn");

            let install_step = if root_req {
                "RUN pip install --no-cache-dir -r requirements.txt\n"
            } else if api_req {
                "RUN pip install --no-cache-dir -r services/api/requirements.txt\n"
            } else if root_pyproj {
                "RUN pip install --no-cache-dir .\n"
            } else if api_pyproj {
                "RUN pip install --no-cache-dir ./services/api\n"
            } else {
                ""
            };

            let api_cmd = if is_asgi {
                let asgi_target = derive_asgi_target(project_root, Some(api_entry.as_str()));
                format!(
                    "CMD [\"sh\", \"-c\", \"uvicorn {asgi_target} --host 0.0.0.0 --port ${{PORT:-8080}}\"]"
                )
            } else {
                format!("CMD [\"python3\", {api_entry:?}]")
            };

            let df = format!(
                "# Generated by wpmmcc-dev (monorepo-api-python / {profile})\nFROM python:{python_ver}-slim\nWORKDIR /app\nCOPY app/ /app/\n{install_step}RUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV PYTHONUNBUFFERED=1\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\n{api_cmd}\n",
                profile = project.profile.as_str(),
            );
            let hc = r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)\""]"#;
            (df, hc)
        }
        MonorepoApiStack::Node => {
            let node_ver = declared_runtimes
                .get("node")
                .map(String::as_str)
                .unwrap_or("20");
            let pkg_path = project_root.join("services/api/package.json");
            let pkg: serde_json::Value = fs::read_to_string(&pkg_path)
                .ok()
                .and_then(|s| serde_json::from_str(&s).ok())
                .unwrap_or_else(|| serde_json::json!({}));
            let scripts = pkg.get("scripts").and_then(|v| v.as_object());
            let has_build = scripts.is_some_and(|s| s.contains_key("build"));
            let has_start = scripts.is_some_and(|s| s.contains_key("start"));
            let main_field = pkg
                .get("main")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());

            let build_step = if has_build {
                "RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi\nRUN npm run build\n"
            } else {
                "RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi\n"
            };

            let api_cmd = if has_start {
                "CMD [\"npm\", \"run\", \"start\"]".to_string()
            } else if let Some(main_js) = main_field {
                format!("CMD [\"node\", {main_js:?}]")
            } else if let Some(found_js) = ["server.js", "index.js", "dist/index.js"]
                .into_iter()
                .find(|rel| project_root.join("services/api").join(rel).is_file())
            {
                format!("CMD [\"node\", {found_js:?}]")
            } else {
                "CMD [\"npm\", \"start\"]".to_string()
            };

            let df = format!(
                "# Generated by wpmmcc-dev (monorepo-api-node / {profile})\nFROM node:{node_ver}-alpine\nWORKDIR /app\nCOPY app/services/api/ /app/\n{build_step}RUN chown -R node:node /app\nENV NODE_ENV=production\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER node\n{api_cmd}\n",
                profile = project.profile.as_str(),
            );
            let hc = r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/health').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#;
            (df, hc)
        }
        MonorepoApiStack::Go => {
            let build_pkg = if project_root.join("services/api/cmd/api/main.go").is_file() {
                "./cmd/api"
            } else if project_root.join("services/api/cmd/server/main.go").is_file() {
                "./cmd/server"
            } else {
                "."
            };
            let df = format!(
                "# Generated by wpmmcc-dev (monorepo-api-go / {profile})\nFROM golang:1.22-alpine AS builder\nWORKDIR /src\nCOPY app/services/api/ /src/\nRUN go mod download && CGO_ENABLED=0 GOOS=linux go build -o /out/api {build_pkg}\n\nFROM alpine:3.20\nWORKDIR /app\nRUN adduser -D -u 10001 appuser\nCOPY --from=builder /out/api /usr/local/bin/api\nRUN chown -R appuser:appuser /app\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\nCMD [\"/usr/local/bin/api\"]\n",
                profile = project.profile.as_str(),
            );
            let hc = r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:${PORT:-8080}/health >/dev/null 2>&1 || exit 1"]"#;
            (df, hc)
        }
    };

    let nginx_conf = render_fullstack_nginx_conf();
    let web_dockerfile = format!(
        "# Generated by wpmmcc-dev (monorepo-web-nginx / {profile})\nFROM nginx:1.27-alpine\nRUN sed -i 's|/run/nginx.pid|/tmp/nginx.pid|g' /etc/nginx/nginx.conf && chown -R nginx:nginx /var/cache/nginx /var/log/nginx /etc/nginx/conf.d /usr/share/nginx/html\nCOPY deploy/nginx.conf /etc/nginx/conf.d/default.conf\nCOPY app/{web_subdir}/ /usr/share/nginx/html/\nEXPOSE 8080\nUSER nginx\n",
        profile = project.profile.as_str(),
    );

    let pg_db_default = extract_compose_env_default(existing_compose, "POSTGRES_DB", "app_main");
    let pg_user_default =
        extract_compose_env_default(existing_compose, "POSTGRES_USER", "app_user");
    let pg_pass_var = extract_compose_password_var(existing_compose);

    let compose = format!(
        "name: {ns}\nservices:\n  postgres:\n    image: docker.io/library/postgres:16-alpine\n    restart: unless-stopped\n    environment:\n      POSTGRES_DB: ${{POSTGRES_DB:-{pg_db_default}}}\n      POSTGRES_USER: ${{POSTGRES_USER:-{pg_user_default}}}\n      POSTGRES_PASSWORD: ${{{pg_pass_var}:?configure {pg_pass_var} in .env}}\n    volumes:\n      - postgres_data:/var/lib/postgresql/data\n    healthcheck:\n      test: [\"CMD-SHELL\", \"pg_isready -U ${{POSTGRES_USER:-{pg_user_default}}} -d ${{POSTGRES_DB:-{pg_db_default}}}\"]\n      interval: 5s\n      timeout: 3s\n      retries: 8\n  api:\n    image: {ns}-api:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.api\n    restart: unless-stopped\n    depends_on:\n      postgres:\n        condition: service_healthy\n    environment:\n      HOST: \"0.0.0.0\"\n      BIND_HOST: \"0.0.0.0\"\n      PORT: \"8080\"\n      DATABASE_URL: \"postgresql://${{POSTGRES_USER:-{pg_user_default}}}:${{{pg_pass_var}:?configure {pg_pass_var} in .env}}@postgres:5432/${{POSTGRES_DB:-{pg_db_default}}}\"\n    expose:\n      - \"8080\"\n    healthcheck:\n      test: {api_healthcheck}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n  web:\n    image: {ns}-web:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.web\n    restart: unless-stopped\n    ports:\n      - \"${{APP_PORT:-8080}}:8080\"\n    depends_on:\n      api:\n        condition: service_healthy\n    healthcheck:\n      test: [\"CMD-SHELL\", \"wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1\"]\n      interval: 30s\n      timeout: 5s\n      retries: 3\nvolumes:\n  postgres_data:\n"
    );

    Ok(DeploymentPlan {
        runtime_kind: "monorepo-fullstack",
        dockerfile: None,
        extra_deploy_files: vec![
            ("Dockerfile.api", api_dockerfile),
            ("Dockerfile.web", web_dockerfile),
            ("nginx.conf", nginx_conf),
        ],
        compose_prod: compose,
        health_check_path: "/health",
        include_dist_dir: false,
    })
}

fn detect_deployment_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
) -> Result<DeploymentPlan, String> {
    let compose_ns = effective_deploy_slug(project);

    // 1. Existing `deploy/docker-compose.yml` -> upgrade monorepo DB-only compose into full Web+API+Postgres
    //    production bundle (N-13 / R4-04), or adapt project name, build contexts, image tags, and relative mounts.
    let deploy_compose = project_root.join("deploy/docker-compose.yml");
    if deploy_compose.is_file() {
        let compose_raw = fs::read_to_string(&deploy_compose).map_err(|e| e.to_string())?;
        let monorepo_web_dir = if project_root.join("apps/web").is_dir() {
            Some("apps/web")
        } else if project_root.join("apps/portal").is_dir() {
            Some("apps/portal")
        } else {
            None
        };
        if let Some(web_dir) = monorepo_web_dir
            && project_root.join("services/api").is_dir()
            && !compose_defines_service(&compose_raw, "web")
            && !compose_defines_service(&compose_raw, "api")
        {
            return build_monorepo_fullstack_plan(
                project_root,
                project,
                clean_ver,
                &compose_raw,
                web_dir,
            );
        }

        let adapted =
            adapt_deploy_compose_for_prod(&compose_raw, project_root, &compose_ns, clean_ver);
        let existing_df = read_existing_dockerfile(project_root);
        return Ok(DeploymentPlan {
            runtime_kind: "existing-compose",
            dockerfile: existing_df,
            extra_deploy_files: Vec::new(),
            compose_prod: adapted,
            health_check_path: "/",
            include_dist_dir: false,
        });
    }

    // 2. Root `docker-compose.yml` / `compose.yml` / `compose.yaml` -> adapt for prod.
    for candidate in ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"] {
        let path = project_root.join(candidate);
        if path.is_file() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let adapted =
                adapt_root_compose_for_prod(&raw, project_root, &compose_ns, clean_ver);
            let existing_df = read_existing_dockerfile(project_root);
            return Ok(DeploymentPlan {
                runtime_kind: "root-compose",
                dockerfile: existing_df,
                extra_deploy_files: Vec::new(),
                compose_prod: adapted,
                health_check_path: "/",
                include_dist_dir: false,
            });
        }
    }

    // 3. Project provides its own `Dockerfile` / `deploy/Dockerfile`.
    if let Some(df) = read_existing_dockerfile(project_root) {
        let compose = render_compose_prod(
            project,
            clean_ver,
            "../app",
            "../deploy/Dockerfile",
            8080,
            r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:${APP_PORT:-8080}/health >/dev/null 2>&1 || wget -qO- http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || curl -fsS http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || exit 1"]"#,
        );
        return Ok(DeploymentPlan {
            runtime_kind: "custom-dockerfile",
            dockerfile: Some(df),
            extra_deploy_files: Vec::new(),
            compose_prod: compose,
            health_check_path: "/health",
            include_dist_dir: false,
        });
    }

    let declared_runtimes = extract_workspace_runtimes(project_root);

    // 4. Node.js / Next.js / Astro / Express / Strapi / Fullstack (`package.json`).
    for subdir in ["", "web", "apps/web"] {
        let pkg_path = if subdir.is_empty() {
            project_root.join("package.json")
        } else {
            project_root.join(subdir).join("package.json")
        };
        if pkg_path.is_file() {
            return Ok(build_node_plan(
                project,
                clean_ver,
                &pkg_path,
                subdir,
                &declared_runtimes,
            ));
        }
    }

    // 5. Python / FastAPI / HTTP service / Script (`pyproject.toml`, `requirements.txt`, or recognized `.py`).
    if let Some(plan) = detect_python_plan(project_root, project, clean_ver, &declared_runtimes) {
        return Ok(plan);
    }

    // 6. Rust binary (`Cargo.toml`).
    let cargo_toml = project_root.join("Cargo.toml");
    if cargo_toml.is_file() {
        return Ok(build_rust_plan(project, clean_ver, &cargo_toml));
    }

    // 7. Static HTML / Web (`index.html`, `public/index.html`, `web/index.html`, `dist/index.html`, etc.).
    for static_sub in ["", "public", "web", "dist", "apps/web", "apps/portal"] {
        let index_path = if static_sub.is_empty() {
            project_root.join("index.html")
        } else {
            project_root.join(static_sub).join("index.html")
        };
        if index_path.is_file() {
            return Ok(build_static_nginx_plan(project, clean_ver, static_sub));
        }
    }

    // 8. Honest rejection: NEVER fabricate fake `echo ... running` or `CMD true` bundles!
    Err(
        "项目缺少可执行的生产入口或部署声明（未找到 Dockerfile、docker-compose.yml、package.json、pyproject.toml/requirements.txt/main.py 或 index.html），请先补全应用入口或 deploy/docker-compose.yml 后再生成交付包"
            .to_string(),
    )
}

fn read_existing_dockerfile(project_root: &Path) -> Option<String> {
    for rel in ["deploy/Dockerfile", "Dockerfile"] {
        let p = project_root.join(rel);
        if p.is_file()
            && let Ok(raw) = fs::read_to_string(&p)
            && !raw.trim().is_empty()
        {
            return Some(raw);
        }
    }
    None
}

fn has_top_level_compose_name(raw: &str) -> bool {
    raw.lines().any(|line| {
        !line.starts_with(' ')
            && !line.starts_with('\t')
            && line.trim_start().starts_with("name:")
    })
}

fn rewrite_compose_volume_line(line: &str, project_root: &Path, src_prefix: &str) -> String {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];

    // Short syntax: `- ../path:/container[:mode]` or `- "../path:/container"`
    if let Some(after_dash) = trimmed.strip_prefix("- ") {
        let item_ws_stripped = after_dash.trim_start();
        let dash_pad = &after_dash[..after_dash.len() - item_ws_stripped.len()];
        let (quote, inner, suffix) = if let Some(rest) = item_ws_stripped.strip_prefix('"')
            && let Some(end_q) = rest.find('"')
        {
            ("\"", &rest[..end_q], &rest[end_q..])
        } else if let Some(rest) = item_ws_stripped.strip_prefix('\'')
            && let Some(end_q) = rest.find('\'')
        {
            ("'", &rest[..end_q], &rest[end_q..])
        } else {
            ("", item_ws_stripped, "")
        };

        if let Some(after_prefix) = inner.strip_prefix(src_prefix)
            && let Some((host_subpath, container_rest)) = after_prefix.split_once(':')
            && should_rewrite_bind_subpath(project_root, host_subpath)
        {
            return format!(
                "{indent}- {dash_pad}{quote}../app/{host_subpath}:{container_rest}{suffix}"
            );
        }
    }

    // Long syntax: `source: ../path`
    if let Some(after_source) = trimmed.strip_prefix("source:") {
        let val_ws = after_source.trim_start();
        let pad = &after_source[..after_source.len() - val_ws.len()];
        let (quote, inner, suffix) = if let Some(rest) = val_ws.strip_prefix('"')
            && let Some(end_q) = rest.find('"')
        {
            ("\"", &rest[..end_q], &rest[end_q..])
        } else if let Some(rest) = val_ws.strip_prefix('\'')
            && let Some(end_q) = rest.find('\'')
        {
            ("'", &rest[..end_q], &rest[end_q..])
        } else {
            ("", val_ws.trim_end(), "")
        };

        if let Some(after_prefix) = inner.strip_prefix(src_prefix)
            && should_rewrite_bind_subpath(project_root, after_prefix)
        {
            return format!("{indent}source:{pad}{quote}../app/{after_prefix}{suffix}");
        }
    }

    line.to_string()
}

fn should_rewrite_bind_subpath(project_root: &Path, subpath: &str) -> bool {
    let clean = subpath.trim();
    if clean.is_empty()
        || clean.starts_with('/')
        || clean.starts_with("app/")
        || clean == "app"
        || clean.starts_with("deploy/")
        || clean == "deploy"
        || clean.starts_with(".env")
        || clean.contains("..")
    {
        return false;
    }
    project_root.join(clean).exists()
}

fn normalize_image_service_component(raw_svc_name: &str) -> String {
    let unquoted = raw_svc_name.trim().trim_matches('"').trim_matches('\'');
    let cleaned: String = unquoted
        .chars()
        .map(|c| c.to_ascii_lowercase())
        .filter(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(*c, '.' | '_' | '-'))
        .collect();
    let trimmed = cleaned.trim_matches(|c| matches!(c, '.' | '_' | '-'));
    if trimmed.is_empty() {
        "service".to_string()
    } else {
        trimmed.to_string()
    }
}

fn short_hash_u16(input: &str) -> u16 {
    let digest = Sha256::digest(input.as_bytes());
    u16::from_be_bytes([digest[0], digest[1]])
}

fn allocate_unique_image_service_name(
    raw_svc_name: &str,
    seen_normalized: &mut BTreeSet<String>,
) -> String {
    let norm = normalize_image_service_component(raw_svc_name);
    if seen_normalized.insert(norm.clone()) {
        return norm;
    }
    let base_hash = short_hash_u16(raw_svc_name);
    let mut candidate = format!("{norm}-{base_hash:04x}");
    let mut attempt = 1u16;
    while !seen_normalized.insert(candidate.clone()) {
        let rehash = short_hash_u16(&format!("{raw_svc_name}#{attempt}"));
        candidate = format!("{norm}-{rehash:04x}");
        attempt = attempt.wrapping_add(1);
    }
    candidate
}

fn rewrite_compose_build_path_value(val_raw: &str, compose_rel_dir: &str) -> Option<String> {
    let trimmed = val_raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let (quote, inner, suffix) = if let Some(rest) = trimmed.strip_prefix('"')
        && let Some(end_q) = rest.find('"')
    {
        ("\"", &rest[..end_q], &rest[end_q..])
    } else if let Some(rest) = trimmed.strip_prefix('\'')
        && let Some(end_q) = rest.find('\'')
    {
        ("'", &rest[..end_q], &rest[end_q..])
    } else {
        let code = trimmed.split('#').next().unwrap_or(trimmed).trim();
        let comment = &trimmed[code.len()..];
        ("", code, comment)
    };

    if inner.is_empty()
        || inner.starts_with('/')
        || inner.starts_with('\\')
        || inner.contains("://")
        || inner.starts_with("git@")
        || inner.starts_with('$')
        || (inner.len() >= 2
            && inner.as_bytes()[0].is_ascii_alphabetic()
            && inner.as_bytes()[1] == b':')
    {
        return None;
    }

    // Resolve `inner` relative to `app/<compose_rel_dir>` inside the project root,
    // then express it relative to `releases/v<ver>/deploy/`.
    let mut resolved: Vec<&str> = compose_rel_dir
        .split(['/', '\\'])
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    for seg in inner.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                resolved.pop()?;
            }
            other => resolved.push(other),
        }
    }

    let rewritten = if resolved.is_empty() {
        "../app".to_string()
    } else {
        format!("../app/{}", resolved.join("/"))
    };
    Some(format!("{quote}{rewritten}{suffix}"))
}

fn rewrite_compose_build_line(line: &str, key: &str, compose_rel_dir: &str) -> String {
    let trimmed = line.trim_start();
    let indent = &line[..line.len() - trimmed.len()];
    let prefix = format!("{key}:");
    if let Some(after_key) = trimmed.strip_prefix(&prefix) {
        let val_ws = after_key.trim_start();
        let pad = &after_key[..after_key.len() - val_ws.len()];
        if let Some(new_val) = rewrite_compose_build_path_value(val_ws, compose_rel_dir) {
            return format!("{indent}{key}:{pad}{new_val}");
        }
    }
    line.to_string()
}

fn adapt_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
    compose_rel_dir: &str,
) -> String {
    let volume_src_prefix = if compose_rel_dir.is_empty() {
        "./"
    } else {
        "../"
    };
    let lines: Vec<&str> = raw.lines().collect();
    let mut out = String::with_capacity(raw.len() + 192);
    if !has_top_level_compose_name(raw) {
        out.push_str(&format!("name: {compose_ns}\n"));
    }

    let mut in_services = false;
    let mut in_volumes = false;
    let mut volumes_indent = 0usize;
    let mut in_build = false;
    let mut build_indent = 0usize;
    let mut seen_image_services: BTreeSet<String> = BTreeSet::new();

    for (idx, raw_line) in lines.iter().enumerate() {
        let mut line = (*raw_line).replace(".env.prod.example", "../.env");
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed_owned = line.trim().to_string();
        let trimmed = trimmed_owned.as_str();

        if !trimmed.is_empty() && !trimmed.starts_with('#') {
            if indent == 0 {
                in_services = trimmed == "services:";
                in_volumes = false;
                in_build = false;
            } else {
                if in_volumes && indent <= volumes_indent {
                    in_volumes = false;
                }
                if in_build && indent <= build_indent {
                    in_build = false;
                }
            }
        }

        if in_services && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if in_volumes {
                line = rewrite_compose_volume_line(&line, project_root, volume_src_prefix);
            } else if in_build && trimmed.starts_with("context:") {
                line = rewrite_compose_build_line(&line, "context", compose_rel_dir);
            } else if indent == 4 && trimmed.starts_with("build:") && trimmed != "build:" {
                line = rewrite_compose_build_line(&line, "build", compose_rel_dir);
            }
        }

        out.push_str(&line);
        out.push('\n');

        if in_services && !trimmed.is_empty() && !trimmed.starts_with('#') {
            if indent == 4 && trimmed == "volumes:" {
                in_volumes = true;
                volumes_indent = indent;
            } else if indent == 4 && trimmed == "build:" {
                in_build = true;
                build_indent = indent;
            } else if indent == 2 && trimmed.ends_with(':') {
                in_volumes = false;
                in_build = false;
                let svc_name = trimmed.trim_end_matches(':').trim();
                // N-12: NEVER blanket-inject `env_file: ../.env` into services that rely on `environment:`.
                // N-28 & R4-03: Add lowercase collision-safe versioned `image:` tags on services with `build:` that lack `image:`.
                let mut svc_has_image = false;
                let mut svc_has_build = false;
                for next_line in &lines[idx + 1..] {
                    let next_trim = next_line.trim();
                    if next_trim.is_empty() || next_trim.starts_with('#') {
                        continue;
                    }
                    let next_indent = next_line.len() - next_line.trim_start_matches(' ').len();
                    if next_indent <= 2 {
                        break;
                    }
                    if next_indent == 4 && next_trim.starts_with("image:") {
                        svc_has_image = true;
                    }
                    if next_indent == 4 && next_trim.starts_with("build:") {
                        svc_has_build = true;
                    }
                }
                if svc_has_build && !svc_has_image && !svc_name.is_empty() {
                    let safe_svc =
                        allocate_unique_image_service_name(svc_name, &mut seen_image_services);
                    out.push_str(&format!("    image: {compose_ns}-{safe_svc}:{clean_ver}\n"));
                }
            }
        }
    }

    out
}

fn adapt_deploy_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
) -> String {
    adapt_compose_for_prod(raw, project_root, compose_ns, clean_ver, "deploy")
}

fn adapt_root_compose_for_prod(
    raw: &str,
    project_root: &Path,
    compose_ns: &str,
    clean_ver: &str,
) -> String {
    adapt_compose_for_prod(raw, project_root, compose_ns, clean_ver, "")
}

fn is_safe_runtime_image_version(ver: &str) -> bool {
    let trimmed = ver.trim();
    if trimmed.is_empty() || trimmed.len() > 16 {
        return false;
    }
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.is_empty() || parts.len() > 3 {
        return false;
    }
    parts
        .iter()
        .all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()))
}

fn strip_toml_inline_comment(line: &str) -> &str {
    let mut in_double = false;
    let mut in_single = false;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if in_double {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_double = false;
            }
            continue;
        }
        if in_single {
            if ch == '\'' {
                in_single = false;
            }
            continue;
        }
        match ch {
            '"' => in_double = true,
            '\'' => in_single = true,
            '#' => return &line[..idx],
            _ => {}
        }
    }
    line
}

fn parse_toml_string_value(raw: &str) -> Option<&str> {
    let t = raw.trim();
    t.strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .or_else(|| t.strip_prefix('\'').and_then(|s| s.strip_suffix('\'')))
}

fn extract_workspace_runtimes(project_root: &Path) -> BTreeMap<String, String> {
    let mut runtimes = BTreeMap::new();
    let Ok(raw) = fs::read_to_string(project_root.join("workspace.toml")) else {
        return runtimes;
    };

    let mut record = |key: &str, raw_val: &str| {
        let k = key.trim();
        if !matches!(k, "python" | "node") {
            return;
        }
        if let Some(val) = parse_toml_string_value(raw_val)
            && is_safe_runtime_image_version(val)
        {
            runtimes
                .entry(k.to_string())
                .or_insert_with(|| val.trim().to_string());
        }
    };

    let mut in_runtimes_table = false;
    for raw_line in raw.lines() {
        let line = strip_toml_inline_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let header = line.trim_start_matches('[').trim_end_matches(']').trim();
            in_runtimes_table = header == "runtimes" || header.ends_with(".runtimes");
            continue;
        }
        let Some((lhs, rhs)) = line.split_once('=') else {
            continue;
        };
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if in_runtimes_table {
            record(lhs, rhs);
        } else if let Some(rt_key) = lhs.strip_prefix("runtimes.") {
            record(rt_key, rhs);
        } else if lhs == "runtimes" && rhs.starts_with('{') && rhs.ends_with('}') {
            let inner = &rhs[1..rhs.len() - 1];
            for entry in inner.split(',') {
                if let Some((ek, ev)) = entry.split_once('=') {
                    record(ek, ev);
                }
            }
        }
    }

    runtimes
}

fn build_node_plan(
    project: &WpmmccProject,
    clean_ver: &str,
    pkg_path: &Path,
    subdir: &str,
    declared_runtimes: &BTreeMap<String, String>,
) -> DeploymentPlan {
    let pkg: serde_json::Value = fs::read_to_string(pkg_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| serde_json::json!({}));

    let scripts = pkg.get("scripts").and_then(|v| v.as_object());
    let has_build = scripts.is_some_and(|s| s.contains_key("build"));
    let has_start = scripts.is_some_and(|s| s.contains_key("start"));
    let has_preview = scripts.is_some_and(|s| s.contains_key("preview"));
    let main_field = pkg
        .get("main")
        .and_then(|v| v.as_str())
        .map(str::trim)
        .filter(|s| !s.is_empty());

    let copy_src = if subdir.is_empty() {
        "app/".to_string()
    } else {
        format!("app/{subdir}/")
    };

    let build_step = if has_build {
        "RUN if [ -f package-lock.json ]; then npm ci; else npm install; fi\nRUN npm run build\n"
    } else {
        "RUN if [ -f package-lock.json ]; then npm ci --omit=dev; else npm install --omit=dev; fi\n"
    };

    let cmd_line = if has_start {
        "CMD [\"npm\", \"run\", \"start\"]".to_string()
    } else if let Some(main_js) = main_field {
        format!("CMD [\"node\", {main_js:?}]")
    } else if has_preview {
        "CMD [\"npm\", \"run\", \"preview\", \"--\", \"--host\", \"0.0.0.0\", \"--port\", \"8080\"]"
            .to_string()
    } else {
        "CMD [\"npm\", \"start\"]".to_string()
    };

    let node_ver = declared_runtimes
        .get("node")
        .map(String::as_str)
        .unwrap_or("22");
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (node / {profile})\nFROM node:{node_ver}-alpine\nWORKDIR /app\nCOPY {copy_src} /app/\n{build_step}RUN chown -R node:node /app\nENV NODE_ENV=production\nENV PORT=8080\nEXPOSE 8080\nUSER node\n{cmd_line}\n",
        profile = project.profile.as_str(),
    );

    let healthcheck = r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#;
    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "node",
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: false,
    }
}

fn derive_asgi_target(project_root: &Path, found_entry: Option<&str>) -> String {
    static ASGI_APP_RE: OnceLock<Regex> = OnceLock::new();
    let re = ASGI_APP_RE.get_or_init(|| {
        Regex::new(r"(?m)^\s*([A-Za-z_][A-Za-z0-9_]*)\s*(?::[^=]+)?=\s*(?:FastAPI|Starlette)\s*\(")
            .unwrap()
    });

    let Some(entry) = found_entry else {
        return "main:app".to_string();
    };
    let module_path = entry
        .trim()
        .strip_suffix(".py")
        .unwrap_or(entry.trim())
        .replace(['/', '\\'], ".");
    let module_path = if module_path.is_empty() {
        "main".to_string()
    } else {
        module_path
    };
    let app_var = fs::read_to_string(project_root.join(entry))
        .ok()
        .and_then(|src| re.captures(&src).map(|c| c[1].to_string()))
        .unwrap_or_else(|| "app".to_string());
    format!("{module_path}:{app_var}")
}

fn render_fullstack_nginx_conf() -> String {
    r#"server {
    listen 8080;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    location = /health {
        proxy_pass http://api:8080/health;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location /api/ {
        proxy_pass http://api:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }
}
"#
    .to_string()
}

fn render_static_nginx_conf() -> String {
    r#"server {
    listen 8080;
    server_name _;

    root /usr/share/nginx/html;
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }
}
"#
    .to_string()
}

fn detect_python_plan(
    project_root: &Path,
    project: &WpmmccProject,
    clean_ver: &str,
    declared_runtimes: &BTreeMap<String, String>,
) -> Option<DeploymentPlan> {
    let has_pyproject = project_root.join("pyproject.toml").is_file();
    let has_requirements = project_root.join("requirements.txt").is_file();
    let entry_candidates = [
        "main.py",
        "app.py",
        "server.py",
        "api/server.py",
        "api/admin_api.py",
        "services/api/server.py",
        "services/api/store_api.py",
        "src/main.py",
        "src/app.py",
        "src/mcp_tool_server.py",
        "src/rag_demo.py",
        "src/etl.py",
    ];
    let found_entry = entry_candidates
        .iter()
        .copied()
        .find(|rel| project_root.join(rel).is_file());

    if !has_pyproject && !has_requirements && found_entry.is_none() {
        return None;
    }

    let deps_text = format!(
        "{}\n{}",
        fs::read_to_string(project_root.join("requirements.txt")).unwrap_or_default(),
        fs::read_to_string(project_root.join("pyproject.toml")).unwrap_or_default()
    )
    .to_ascii_lowercase();
    let is_asgi = deps_text.contains("fastapi") || deps_text.contains("uvicorn");

    let install_step = if has_requirements {
        "RUN pip install --no-cache-dir -r requirements.txt\n"
    } else if has_pyproject {
        "RUN pip install --no-cache-dir .\n"
    } else {
        ""
    };

    let (cmd_line, is_http, health_path) = if is_asgi {
        let asgi_target = derive_asgi_target(project_root, found_entry);
        (
            format!(
                "CMD [\"sh\", \"-c\", \"uvicorn {asgi_target} --host 0.0.0.0 --port ${{PORT:-8080}}\"]"
            ),
            true,
            "/health",
        )
    } else {
        let entry = found_entry.unwrap_or("main.py");
        let looks_http = entry.contains("server")
            || entry.contains("api")
            || entry == "app.py"
            || fs::read_to_string(project_root.join(entry))
                .map(|s| s.contains("HTTPServer") || s.contains("uvicorn") || s.contains("Flask"))
                .unwrap_or(false);
        (
            format!("CMD [\"python3\", {entry:?}]"),
            looks_http,
            if looks_http { "/health" } else { "/" },
        )
    };

    let python_ver = declared_runtimes
        .get("python")
        .map(String::as_str)
        .unwrap_or("3.12");
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (python / {profile})\nFROM python:{python_ver}-slim\nWORKDIR /app\nCOPY app/ /app/\n{install_step}RUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV PYTHONUNBUFFERED=1\nENV HOST=0.0.0.0\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\n{cmd_line}\n",
        profile = project.profile.as_str(),
    );

    let healthcheck = if is_http {
        if health_path == "/health" {
            r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/health', timeout=3)\" || python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/', timeout=3)\""]"#.to_string()
        } else {
            r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('PORT', '8080'); urllib.request.urlopen(f'http://127.0.0.1:{p}/', timeout=3)\""]"#.to_string()
        }
    } else {
        let entry = found_entry.unwrap_or("main.py");
        format!(
            r#"["CMD-SHELL", "python3 -c \"import pathlib, sys; sys.exit(0 if pathlib.Path('/app/{entry}').is_file() else 1)\""]"#
        )
    };

    let has_fullstack_web = project_root.join("web/index.html").is_file()
        && found_entry.is_some_and(|e| e.starts_with("api/") || e.starts_with("services/api/"));
    if has_fullstack_web {
        let nginx_conf = render_fullstack_nginx_conf();
        let web_dockerfile = format!(
            "# Generated by wpmmcc-dev (fullstack-web-nginx / {profile})\nFROM nginx:1.27-alpine\nRUN sed -i 's|/run/nginx.pid|/tmp/nginx.pid|g' /etc/nginx/nginx.conf && chown -R nginx:nginx /var/cache/nginx /var/log/nginx /etc/nginx/conf.d /usr/share/nginx/html\nCOPY deploy/nginx.conf /etc/nginx/conf.d/default.conf\nCOPY app/web/ /usr/share/nginx/html/\nEXPOSE 8080\nUSER nginx\n",
            profile = project.profile.as_str(),
        );
        let ns = effective_deploy_slug(project);
        let compose = format!(
            "name: {ns}\nservices:\n  web:\n    image: {ns}-web:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile.web\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    ports:\n      - \"${{APP_PORT:-8080}}:8080\"\n    depends_on:\n      api:\n        condition: service_healthy\n    healthcheck:\n      test: [\"CMD-SHELL\", \"wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1\"]\n      interval: 30s\n      timeout: 5s\n      retries: 3\n  api:\n    image: {ns}-api:{clean_ver}\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    environment:\n      PORT: \"8080\"\n      APP_PORT: \"8080\"\n    expose:\n      - \"8080\"\n    healthcheck:\n      test: {healthcheck}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n"
        );
        return Some(DeploymentPlan {
            runtime_kind: "python-fullstack",
            dockerfile: Some(dockerfile),
            extra_deploy_files: vec![
                ("nginx.conf", nginx_conf),
                ("Dockerfile.web", web_dockerfile),
            ],
            compose_prod: compose,
            health_check_path: "/health",
            include_dist_dir: false,
        });
    }

    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        &healthcheck,
    );

    Some(DeploymentPlan {
        runtime_kind: if is_asgi { "python-asgi" } else { "python" },
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: health_path,
        include_dist_dir: false,
    })
}

fn build_rust_plan(
    project: &WpmmccProject,
    clean_ver: &str,
    cargo_toml: &Path,
) -> DeploymentPlan {
    let raw = fs::read_to_string(cargo_toml).unwrap_or_default();
    let bin_name = extract_cargo_pkg_name(&raw).unwrap_or_else(|| project.slug.clone());

    let dockerfile = format!(
        "# Generated by wpmmcc-dev (rust / {profile})\nFROM rust:1-slim AS builder\nWORKDIR /src\nCOPY app/ /src/\nRUN cargo build --release\n\nFROM debian:bookworm-slim\nWORKDIR /app\nCOPY --from=builder /src/target/release/{bin_name} /usr/local/bin/{bin_name}\nRUN useradd -r -u 10001 -m appuser && chown -R appuser:appuser /app\nENV APP_ENV=production\nENV PORT=8080\nEXPOSE 8080\nUSER appuser\nCMD [\"/usr/local/bin/{bin_name}\"]\n",
        profile = project.profile.as_str(),
    );
    let healthcheck =
        r#"["CMD-SHELL", "bash -c 'exec 3<>/dev/tcp/127.0.0.1/${PORT:-8080}' || exit 1"]"#;
    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "rust",
        dockerfile: Some(dockerfile),
        extra_deploy_files: Vec::new(),
        compose_prod: compose,
        health_check_path: "/health",
        include_dist_dir: false,
    }
}

fn extract_cargo_pkg_name(cargo_toml: &str) -> Option<String> {
    static NAME_RE: OnceLock<Regex> = OnceLock::new();
    let re = NAME_RE.get_or_init(|| Regex::new(r#"(?m)^\s*name\s*=\s*"([A-Za-z0-9_-]+)""#).unwrap());
    re.captures(cargo_toml).map(|c| c[1].to_string())
}

fn build_static_nginx_plan(
    project: &WpmmccProject,
    clean_ver: &str,
    static_sub: &str,
) -> DeploymentPlan {
    let copy_src = if static_sub.is_empty() {
        "app/".to_string()
    } else {
        format!("app/{static_sub}/")
    };
    let nginx_conf = render_static_nginx_conf();
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (static-nginx / {profile})\nFROM nginx:1.27-alpine\nRUN sed -i 's|/run/nginx.pid|/tmp/nginx.pid|g' /etc/nginx/nginx.conf && chown -R nginx:nginx /var/cache/nginx /var/log/nginx /etc/nginx/conf.d /usr/share/nginx/html\nCOPY deploy/nginx.conf /etc/nginx/conf.d/default.conf\nCOPY {copy_src} /usr/share/nginx/html/\nEXPOSE 8080\nUSER nginx\n",
        profile = project.profile.as_str(),
    );
    let healthcheck =
        r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:8080/ >/dev/null 2>&1 || exit 1"]"#;
    let compose = render_compose_prod(
        project,
        clean_ver,
        "..",
        "deploy/Dockerfile",
        8080,
        healthcheck,
    );

    DeploymentPlan {
        runtime_kind: "static-nginx",
        dockerfile: Some(dockerfile),
        extra_deploy_files: vec![("nginx.conf", nginx_conf)],
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: static_sub == "dist",
    }
}

fn render_compose_prod(
    project: &WpmmccProject,
    clean_ver: &str,
    context: &str,
    dockerfile: &str,
    container_port: u16,
    healthcheck_test: &str,
) -> String {
    let ns = effective_deploy_slug(project);
    format!(
        "name: {ns}\nservices:\n  {ns}:\n    image: {ns}:{clean_ver}\n    build:\n      context: {context}\n      dockerfile: {dockerfile}\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    ports:\n      - \"${{APP_PORT:-8080}}:{container_port}\"\n    healthcheck:\n      test: {healthcheck_test}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n"
    )
}

fn default_value_for_env_key(key: &str) -> Option<String> {
    match key {
        "PORT" | "APP_PORT" => Some("8080".to_string()),
        "APP_ENV" => Some("production".to_string()),
        _ => None,
    }
}

fn scan_required_env_vars(project_root: &Path) -> Vec<RequiredEnvVar> {
    static COMPOSE_VAR_RE: OnceLock<Regex> = OnceLock::new();
    static SRC_ENV_RE: OnceLock<Vec<Regex>> = OnceLock::new();

    let compose_re = COMPOSE_VAR_RE.get_or_init(|| {
        Regex::new(r"\$\{([A-Z][A-Z0-9_]{1,})(?:(:-|:\?)([^}]*))?\}").unwrap()
    });
    let src_res = SRC_ENV_RE.get_or_init(|| {
        vec![
            Regex::new(r#"os\.environ\.get\(\s*["']([A-Z][A-Z0-9_]{1,})["']"#).unwrap(),
            Regex::new(r#"os\.environ\[\s*["']([A-Z][A-Z0-9_]{1,})["']\s*\]"#).unwrap(),
            Regex::new(r#"os\.getenv\(\s*["']([A-Z][A-Z0-9_]{1,})["']"#).unwrap(),
            Regex::new(r#"process\.env\.([A-Z][A-Z0-9_]{1,})"#).unwrap(),
            Regex::new(r#"process\.env\[\s*["']([A-Z][A-Z0-9_]{1,})["']\s*\]"#).unwrap(),
            Regex::new(r#"env::var\(\s*"([A-Z][A-Z0-9_]{1,})""#).unwrap(),
        ]
    });

    let mut map: BTreeMap<String, RequiredEnvVar> = BTreeMap::new();
    let mut record = |key: &str, default_val: Option<String>| {
        if key.starts_with("WPMMCC_PORT_")
            || key == "WPMMCC_PORT"
            || key == "BIND_HOST"
            || key == "PORT"
        {
            return;
        }
        let secret = is_likely_secret_key(key);
        let eff_default = if secret {
            None
        } else {
            default_val.or_else(|| default_value_for_env_key(key))
        };
        map.entry(key.to_string())
            .and_modify(|existing| {
                if existing.default_value.is_none() && !secret {
                    existing.default_value = eff_default.clone();
                }
            })
            .or_insert_with(|| RequiredEnvVar {
                key: key.to_string(),
                default_value: eff_default,
                secret,
            });
    };

    // 1. Existing `.env.prod.example` / `.env.example` (skipping symlinks)
    for env_file in [".env.prod.example", ".env.example"] {
        let p = project_root.join(env_file);
        if !is_symlink_path(&p)
            && let Ok(raw) = fs::read_to_string(&p)
        {
            for line in raw.lines() {
                let t = line.trim();
                if t.is_empty() || t.starts_with('#') {
                    continue;
                }
                if let Some((k, v)) = t.split_once('=') {
                    let key = k.trim();
                    if !key.is_empty()
                        && key
                            .chars()
                            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
                    {
                        let val = v.trim();
                        record(key, (!val.is_empty()).then(|| val.to_string()));
                    }
                }
            }
        }
    }

    // 2. Compose files (skipping symlinks)
    for compose_rel in [
        "deploy/docker-compose.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ] {
        let p = project_root.join(compose_rel);
        if !is_symlink_path(&p)
            && let Ok(raw) = fs::read_to_string(&p)
        {
            for cap in compose_re.captures_iter(&raw) {
                let key = &cap[1];
                let op = cap.get(2).map(|m| m.as_str());
                let def = if op == Some(":-") {
                    cap.get(3)
                        .map(|m| m.as_str().trim())
                        .filter(|s| !s.is_empty() && !s.contains("${"))
                        .map(ToString::to_string)
                } else {
                    None
                };
                record(key, def);
            }
        }
    }

    // 3. Project source files (skipping all symlinks & skipping governance dirs only at project root)
    for entry in WalkDir::new(project_root)
        .follow_links(false)
        .into_iter()
        .filter_entry(|e| {
            if e.file_type().is_symlink() {
                return false;
            }
            if e.depth() > 0 && e.file_type().is_dir() {
                let name = e.file_name().to_string_lossy();
                if ANY_DEPTH_SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
                if e.depth() == 1 && ROOT_ONLY_SKIP_DIRS.contains(&name.as_ref()) {
                    return false;
                }
            }
            true
        })
    {
        let Ok(entry) = entry else { continue };
        if entry.file_type().is_symlink() || !entry.file_type().is_file() {
            continue;
        }
        let ext = entry
            .path()
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if !matches!(ext, "py" | "js" | "ts" | "tsx" | "jsx" | "mjs" | "cjs" | "rs") {
            continue;
        }
        if let Ok(raw) = fs::read_to_string(entry.path()) {
            for re in src_res {
                for cap in re.captures_iter(&raw) {
                    record(&cap[1], None);
                }
            }
        }
    }

    record("APP_ENV", Some("production".to_string()));
    record("APP_PORT", Some("8080".to_string()));

    map.into_values().collect()
}

fn is_likely_secret_key(key: &str) -> bool {
    let upper = key.to_ascii_uppercase();
    if matches!(upper.as_str(), "APP_ENV" | "APP_PORT" | "PORT" | "PUBLIC_URL" | "SITE_BASE_URL") {
        return false;
    }
    upper.contains("PASS")
        || upper.contains("SECRET")
        || upper.contains("KEY")
        || upper.contains("TOKEN")
        || upper.contains("AUTH")
        || upper.contains("PRIVATE")
        || upper.contains("CREDENTIAL")
}

fn merge_env_prod_example(existing: &str, vars: &[RequiredEnvVar]) -> String {
    let mut present_keys: BTreeSet<String> = BTreeSet::new();
    for line in existing.lines() {
        let t = line.trim();
        if t.is_empty() || t.starts_with('#') {
            continue;
        }
        if let Some((k, _)) = t.split_once('=') {
            let key = k.trim();
            if !key.is_empty() {
                present_keys.insert(key.to_string());
            }
        }
    }

    let mut out = existing.to_string();
    let mut appended_header = false;
    for var in vars {
        if present_keys.contains(&var.key) {
            continue;
        }
        if !out.is_empty() && !out.ends_with('\n') {
            out.push('\n');
        }
        if !appended_header {
            out.push_str("# 以下必填变量由 wpmmcc-dev 发版扫描自动补齐\n");
            appended_header = true;
        }
        if var.secret {
            out.push_str(&format!(
                "# {} 为敏感凭据，请在部署环境安全填写\n{}=\n",
                var.key, var.key
            ));
        } else {
            let val = var.default_value.as_deref().unwrap_or("");
            out.push_str(&format!("{}={val}\n", var.key));
        }
    }
    out
}

fn render_env_prod_example(vars: &[RequiredEnvVar]) -> String {
    let mut out = String::from(
        "# 生产环境变量模板（请复制为 .env 并填写真实值后部署，绝勿提交真实密钥到 Git）\n",
    );
    for var in vars {
        if var.secret {
            out.push_str(&format!("# {} 为敏感凭据，请在部署环境安全填写\n{}=\n", var.key, var.key));
        } else {
            let val = var.default_value.as_deref().unwrap_or("");
            out.push_str(&format!("{}={val}\n", var.key));
        }
    }
    out
}

fn render_init_env_sh() -> &'static str {
    r#"#!/bin/sh
set -eu

SCRIPT_DIR="$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)"
BUNDLE_DIR="$(dirname -- "$SCRIPT_DIR")"
cd "$BUNDLE_DIR"

if [ ! -f ".env" ]; then
  if [ ! -f ".env.prod.example" ]; then
    echo "[error] 缺少 .env.prod.example 模板文件" >&2
    exit 1
  fi
  cp .env.prod.example .env
  echo "[init] 已从 .env.prod.example 复制生成 .env"
else
  echo "[init] 检测到已有 .env，将保留已填写的值并仅补齐空的内部随机密钥"
fi

chmod 600 .env

gen_secret() {
  if command -v openssl >/dev/null 2>&1; then
    openssl rand -hex 16
  elif [ -r /dev/urandom ]; then
    od -An -N16 -tx1 /dev/urandom | tr -d ' \n'
  else
    date +%s%N 2>/dev/null || date +%s
  fi
}

is_auto_internal_secret() {
  case "$1" in
    *_PASS|*_PASSWORD|JWT_SECRET|SESSION_SECRET)
      return 0
      ;;
    *)
      return 1
      ;;
  esac
}

TMP_ENV=".env.init.tmp.$$"
: > "$TMP_ENV"
chmod 600 "$TMP_ENV"

PENDING_KEYS=""
AUTO_FILLED=0

while IFS= read -r line || [ -n "$line" ]; do
  case "$line" in
    ""|\#*)
      printf '%s\n' "$line" >> "$TMP_ENV"
      ;;
    *=*)
      key="${line%%=*}"
      val="${line#*=}"
      clean_key="$(printf '%s' "$key" | tr -d ' \t\r')"
      clean_val="$(printf '%s' "$val" | tr -d ' \t\r')"
      if [ -z "$clean_val" ]; then
        if is_auto_internal_secret "$clean_key"; then
          secret_val="$(gen_secret)"
          printf '%s=%s\n' "$clean_key" "$secret_val" >> "$TMP_ENV"
          echo "[auto] 已生成随机内部密钥: $clean_key"
          AUTO_FILLED=$((AUTO_FILLED + 1))
        else
          printf '%s=\n' "$clean_key" >> "$TMP_ENV"
          if [ -z "$PENDING_KEYS" ]; then
            PENDING_KEYS="$clean_key"
          else
            PENDING_KEYS="$PENDING_KEYS, $clean_key"
          fi
        fi
      else
        printf '%s\n' "$line" >> "$TMP_ENV"
      fi
      ;;
    *)
      printf '%s\n' "$line" >> "$TMP_ENV"
      ;;
  esac
done < .env

mv "$TMP_ENV" .env
chmod 600 .env

echo "[ok] .env 权限已收紧为 600（自动生成内部密钥 ${AUTO_FILLED} 项）"
if [ -n "$PENDING_KEYS" ]; then
  echo "[action] 以下外部密钥仍为空，请先编辑 .env 填写后再启动容器："
  echo "  $PENDING_KEYS"
  echo "填写完成后执行："
  echo "  docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
else
  echo "[ready] 所有必填环境变量已就绪，可执行以下命令启动服务："
  echo "  docker compose -f deploy/docker-compose.prod.yml --env-file .env up -d --build"
fi
"#
}

fn render_deploy_md(project: &WpmmccProject, version: &str, health_check_path: &str) -> String {
    let ns = effective_deploy_slug(project);
    let health_path = if health_check_path.starts_with('/') {
        health_check_path.to_string()
    } else {
        format!("/{health_check_path}")
    };
    format!(
        "# {name} (v{version}) 部署与运行指南\n\n\
## 1. 服务器最低要求\n\
- CPU：1 核及以上；内存：1 GB 及以上；开放端口：80 / 443 / 8080。\n\
- 已安装 Docker Engine + Docker Compose v2 插件（或 1Panel / 宝塔面板 / Coolify / Dokploy）。\n\n\
## 2. 上线前准备清单\n\
- 在交付包解压目录下优先运行离线密钥初始化脚本（自动生成 `.env`、收紧 `chmod 600 .env` 并为内部数据库/缓存/JWT 密码生成高熵随机值）：\n\
```bash\n\
sh deploy/init-env.sh\n\
```\n\
- 若需手动初始化，也可执行以下备用命令并填写真实密钥：\n\
```bash\n\
cp .env.prod.example .env && chmod 600 .env\n\
```\n\
- 若 `init-env.sh` 提示仍有未填写的外部第三方 API Key，请编辑 `.env` 补齐后再启动。\n\n\
## 3. 快速启动命令（标准 Linux Docker Compose / 1Panel / 宝塔面板 / Coolify / Dokploy）\n\
### 3.1 标准 Linux Docker Compose\n\
1. 上传并解压离线交付包 `{ns}-v{version}-delivery.tar.gz` 至服务器目录（例如 `/srv/{ns}/releases/v{version}`）；\n\
2. 运行 `sh deploy/init-env.sh` 初始化 `.env`，确认外部密钥已填写完整；\n\
3. 启动并构建容器：\n\
```bash\n\
docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --build\n\
```\n\
### 3.2 1Panel 面板离线导入\n\
1. 在 1Panel「主机 -> 文件」上传 `{ns}-v{version}-delivery.tar.gz` 并解压至 `/opt/1panel/apps/{ns}/v{version}`；\n\
2. 打开面板终端进入解压目录执行 `sh deploy/init-env.sh`；\n\
3. 进入「容器 -> 编排 -> 创建编排」，选择路径模式指向 `deploy/docker-compose.prod.yml`，加载同级 `.env` 后启动。\n\
### 3.3 宝塔面板离线导入\n\
1. 在宝塔面板「文件」上传并解压 `{ns}-v{version}-delivery.tar.gz` 至 `/www/wwwroot/{ns}/v{version}`；\n\
2. 在终端执行 `sh deploy/init-env.sh` 生成并检查 `.env`；\n\
3. 进入「Docker -> Compose -> 添加 Compose 项目」，选择 `deploy/docker-compose.prod.yml` 并启动服务。\n\
### 3.4 Coolify / Dokploy 导入\n\
1. 新建 Docker Compose 类型应用，上传/同步本交付目录并指定编排文件路径为 `deploy/docker-compose.prod.yml`；\n\
2. 将 `.env.prod.example` 中的变量（或本地 `sh deploy/init-env.sh` 生成的值）粘贴至面板 Environment Variables；\n\
3. 点击 Deploy 完成离线构建与上线。\n\n\
## 4. 首次运行验证方法\n\
- 执行健康检查确认返回 HTTP 200：\n\
```bash\n\
curl -i \"http://127.0.0.1:${{APP_PORT:-8080}}{health_path}\"\n\
```\n\
- 线上浏览器访问 `{health_path}` 返回正常响应即表示运行健康。\n\n\
## 5. 数据备份与版本回滚\n\
- 升级前请先备份 `.env` 与持久化数据卷；\n\
- 本次发布镜像已按统一部署标识 `{ns}` 与版本号打标（`{ns}:{version}` 或 `{ns}-<service>:{version}`），如需回滚至上一版本 `<prev>`，切换回上一版编排文件重新拉起即可：\n\
```bash\n\
docker compose --env-file .env -f releases/v<prev>/deploy/docker-compose.prod.yml up -d\n\
```\n\n\
## 6. 常见报错速查\n\
- 端口被占用：修改 `.env` 中的 `APP_PORT` 后重新执行 `docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d`。\n\
- 缺少必填环境变量：重新执行 `sh deploy/init-env.sh` 查看尚未填写的外部密钥项。\n",
        name = project.name,
    )
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use wpmmcc_protocol::{ProjectMode, ProjectProfile};

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-del-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    fn sample_project() -> WpmmccProject {
        WpmmccProject {
            schema_version: "1.0".into(),
            project_id: "proj_del".into(),
            slug: "shop-web".into(),
            name: "电商演示".into(),
            profile: ProjectProfile::Web,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".into(),
            created_at: Utc::now().to_rfc3339(),
            spec_frozen: true,
        }
    }

    #[test]
    fn preflight_detects_secret_and_local_url_and_blocks_bundle() {
        let dir = temp_dir("dirty");
        fs::write(
            dir.join("app.py"),
            "API_KEY = 'sk-testsecretkey1234567890abcd'\nURL = 'http://localhost:8080'\n",
        )
        .unwrap();

        let report = run_release_preflight(&dir);
        assert!(!report.passed);
        assert_eq!(report.error_count, 1);
        assert!(report.findings.iter().any(|f| f.rule == "SECRET_API_KEY"));
        assert!(report.findings.iter().any(|f| f.rule == "HARDCODED_LOCAL_URL"));

        let err = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap_err();
        assert!(err.contains("未通过"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn clean_project_builds_standard_bundle_and_excludes_secrets_dir() {
        let dir = temp_dir("clean");
        fs::write(dir.join("index.html"), "<h1>Clean App</h1>").unwrap();
        fs::write(dir.join(".env.prod.example"), "APP_PORT=8080\n").unwrap();
        fs::create_dir_all(dir.join(".wpmmcc-dev")).unwrap();
        fs::write(dir.join(".wpmmcc-dev/internal.txt"), "internal").unwrap();

        let bundle = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        assert!(bundle["manifest_sha256"].as_str().is_some());

        let rel = dir.join("releases/v1.0.0");
        assert!(rel.join("release-manifest.json").is_file());
        assert!(rel.join("DEPLOY.md").is_file());
        assert!(rel.join("deploy/docker-compose.prod.yml").is_file());
        assert!(rel.join("app/index.html").is_file());
        assert!(!rel.join("app/.wpmmcc-dev").exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn export_release_archive_creates_valid_tar_gz_and_preserves_custom_compose() {
        use flate2::read::GzDecoder;
        use std::io::Read;

        let dir = temp_dir("export-tgz");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::create_dir_all(dir.join("wp-content/themes/wpmmcc-starter")).unwrap();
        fs::create_dir_all(dir.join("wp-content/plugins")).unwrap();
        fs::write(
            dir.join("wp-content/themes/wpmmcc-starter/index.php"),
            "<?php echo 'hello';\n",
        )
        .unwrap();
        let custom_compose = "services:\n  wordpress:\n    image: docker.io/library/wordpress:php8.3-apache\n    restart: unless-stopped\n    environment:\n      WORDPRESS_DB_PASSWORD: ${WP_DB_PASS:?missing WP_DB_PASS}\n    volumes:\n      - ../wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter\n      - ../wp-content/plugins:/var/www/html/wp-content/plugins\n      - wp_uploads:/var/www/html/wp-content/uploads\n  mariadb:\n    image: docker.io/library/mariadb:11\n    restart: unless-stopped\n    environment:\n      MARIADB_ROOT_PASSWORD: ${WP_DB_ROOT_PASS:?missing WP_DB_ROOT_PASS}\n";
        let custom_caddy = ":8080 {\n  reverse_proxy wordpress:80\n}\n";
        let custom_env = "APP_ENV=production\nWORDPRESS_DB_NAME=custom_wp\n";
        fs::write(dir.join("deploy/docker-compose.yml"), custom_compose).unwrap();
        fs::write(dir.join("deploy/Caddyfile"), custom_caddy).unwrap();
        fs::write(dir.join(".env.prod.example"), custom_env).unwrap();

        let res = export_release_archive(&dir, &sample_project(), "v2.1.0").unwrap();
        assert_eq!(res["version"], "2.1.0");
        assert_eq!(res["exported"], true);
        assert_eq!(res["note"], "L3 人类授权导出已通过");
        assert!(res["archive_bytes"].as_u64().unwrap() > 0);
        assert_eq!(res["sha256"].as_str().unwrap().len(), 64);

        let archive_path = PathBuf::from(res["archive_path"].as_str().unwrap());
        assert!(archive_path.is_file());
        assert!(
            archive_path
                .file_name()
                .unwrap()
                .to_string_lossy()
                .ends_with("shop-web-projdel-v2.1.0-delivery.tar.gz")
        );

        let file = File::open(&archive_path).unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(file));
        let mut entries = std::collections::BTreeMap::new();
        let mut modes = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let mode = e.header().mode().unwrap_or(0);
            modes.insert(path.clone(), mode);
            let mut body = String::new();
            let _ = e.read_to_string(&mut body);
            entries.insert(path, body);
        }

        let adapted_compose = entries
            .get("deploy/docker-compose.prod.yml")
            .expect("docker-compose.prod.yml missing");
        assert!(
            adapted_compose.starts_with("name: shop-web-projdel\n"),
            "missing project name: {adapted_compose}"
        );
        // N-07: init-env.sh must exist in tar with executable 0o755 mode
        assert!(entries.contains_key("deploy/init-env.sh"));
        assert_eq!(modes.get("deploy/init-env.sh").copied(), Some(0o755));
        // N-12: Do NOT blanket-inject `env_file: ../.env` into WordPress/MariaDB services so WP never receives WP_DB_ROOT_PASS!
        assert!(
            !adapted_compose.contains("env_file:"),
            "must not blanket-inject env_file into compose services: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains(
                "- ../app/wp-content/themes/wpmmcc-starter:/var/www/html/wp-content/themes/wpmmcc-starter"
            ),
            "expected rewritten theme bind mount: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains("- ../app/wp-content/plugins:/var/www/html/wp-content/plugins"),
            "expected rewritten plugins bind mount: {adapted_compose}"
        );
        assert!(
            adapted_compose.contains("- wp_uploads:/var/www/html/wp-content/uploads"),
            "named volume must stay unchanged: {adapted_compose}"
        );
        assert_eq!(
            entries.get("deploy/Caddyfile").map(String::as_str),
            Some(custom_caddy)
        );
        let merged_env = entries
            .get(".env.prod.example")
            .expect(".env.prod.example missing");
        assert!(merged_env.contains("APP_ENV=production"));
        assert!(merged_env.contains("WORDPRESS_DB_NAME=custom_wp"));
        assert!(merged_env.contains("WP_DB_PASS="), "merged_env={merged_env}");
        assert!(
            merged_env.contains("WP_DB_ROOT_PASS="),
            "merged_env={merged_env}"
        );
        assert!(entries.contains_key("release-manifest.json"));
        assert!(entries.contains_key("DEPLOY.md"));
        assert!(entries.contains_key("app/wp-content/themes/wpmmcc-starter/index.php"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn empty_project_init_skeleton_is_honestly_rejected_without_fake_dockerfile() {
        let dir = temp_dir("empty-skeleton");
        fs::write(dir.join("wpmmcc.json"), "{\"schema_version\":\"1.0\"}").unwrap();
        fs::write(dir.join("workspace.toml"), "schema_version = \"1.0\"\nprofile = \"web\"\n").unwrap();
        fs::write(dir.join("run.json"), "{\"schema_version\":\"1.0\",\"targets\":[]}").unwrap();
        fs::write(dir.join(".env.prod.example"), "APP_PORT=8080\n").unwrap();
        fs::write(dir.join("AGENTS.md"), "# AGENTS\n").unwrap();

        let err = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap_err();
        assert!(
            err.contains("项目缺少可执行的生产入口或部署声明"),
            "unexpected error: {err}"
        );
        assert!(!dir.join("releases/v1.0.0").exists());
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn node_project_generates_real_dockerfile_env_file_and_healthcheck() {
        let dir = temp_dir("node-app");
        fs::write(
            dir.join("package.json"),
            r#"{"name":"shop-web","scripts":{"build":"vite build","start":"node server.js"}}"#,
        )
        .unwrap();
        fs::write(
            dir.join("server.js"),
            "const db = process.env.DATABASE_URL;\nconst sec = process.env.JWT_SECRET;\nconsole.log(Boolean(db), Boolean(sec));\n",
        )
        .unwrap();

        let res = prepare_release_bundle(&dir, &sample_project(), "1.2.0").unwrap();
        assert_eq!(res["runtime_kind"], "node");

        let rel = dir.join("releases/v1.2.0");
        let df = fs::read_to_string(rel.join("deploy/Dockerfile")).unwrap();
        assert!(df.contains("FROM node:22-alpine"), "df={df}");
        assert!(df.contains("RUN npm run build"), "df={df}");
        assert!(df.contains("CMD [\"npm\", \"run\", \"start\"]"), "df={df}");
        assert!(!df.contains("echo shop-web running"));
        assert!(!df.contains("COPY ../app"));

        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.contains("- ../.env\n"), "compose={compose}");
        assert!(!compose.contains(".env.prod.example"), "compose={compose}");
        assert!(!compose.contains("[\"CMD\", \"true\"]"), "compose={compose}");
        assert!(compose.contains("node -e"), "compose={compose}");

        let env_example = fs::read_to_string(rel.join(".env.prod.example")).unwrap();
        assert!(env_example.contains("DATABASE_URL="), "env={env_example}");
        assert!(env_example.contains("JWT_SECRET="), "env={env_example}");

        let manifest: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(rel.join("release-manifest.json")).unwrap())
                .unwrap();
        let keys = manifest["required_env_keys"].as_array().unwrap();
        assert!(keys.iter().any(|k| k["key"] == "JWT_SECRET" && k["secret"] == true));
        assert!(keys.iter().any(|k| k["key"] == "DATABASE_URL"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn python_fastapi_static_nginx_rust_and_root_compose_generate_real_bundles() {
        // 1. Python FastAPI
        let py_dir = temp_dir("py-fastapi");
        fs::write(py_dir.join("requirements.txt"), "fastapi==0.115.0\nuvicorn==0.32.0\n").unwrap();
        fs::write(
            py_dir.join("main.py"),
            "import os\nKEY = os.environ.get('OPENAI_API_KEY')\n",
        )
        .unwrap();
        let py_res = prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(py_res["runtime_kind"], "python-asgi");
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("FROM python:3.12-slim"));
        assert!(py_df.contains("pip install --no-cache-dir -r requirements.txt"));
        assert!(py_df.contains("uvicorn main:app"));
        let py_compose =
            fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(py_compose.contains("- ../.env\n"));
        assert!(py_compose.contains("urllib.request.urlopen"));
        assert!(!py_compose.contains("[\"CMD\", \"true\"]"));
        let py_env = fs::read_to_string(py_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(py_env.contains("OPENAI_API_KEY="));
        let _ = fs::remove_dir_all(py_dir);

        // 2. Static HTML (nginx)
        let st_dir = temp_dir("static-html");
        fs::write(st_dir.join("index.html"), "<h1>Hello</h1>").unwrap();
        let st_res = prepare_release_bundle(&st_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(st_res["runtime_kind"], "static-nginx");
        let st_df = fs::read_to_string(st_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(st_df.contains("FROM nginx:1.27-alpine"));
        assert!(st_df.contains("/usr/share/nginx/html/"));
        let st_compose =
            fs::read_to_string(st_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(st_compose.contains("- ../.env\n"));
        assert!(st_compose.contains("wget -qO-"));
        assert!(!st_compose.contains("[\"CMD\", \"true\"]"));
        let _ = fs::remove_dir_all(st_dir);

        // 3. Rust multi-stage
        let rs_dir = temp_dir("rust-app");
        fs::write(
            rs_dir.join("Cargo.toml"),
            "[package]\nname = \"my-service\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        fs::create_dir_all(rs_dir.join("src")).unwrap();
        fs::write(rs_dir.join("src/main.rs"), "fn main() {}\n").unwrap();
        let rs_res = prepare_release_bundle(&rs_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(rs_res["runtime_kind"], "rust");
        let rs_df = fs::read_to_string(rs_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(rs_df.contains("FROM rust:1-slim AS builder"));
        assert!(rs_df.contains("FROM debian:bookworm-slim"));
        assert!(rs_df.contains("/usr/local/bin/my-service"));
        let _ = fs::remove_dir_all(rs_dir);

        // 4. Root docker-compose.yml (N-12: preserves explicit env_file rewrite without blanket injection)
        let rc_dir = temp_dir("root-compose");
        fs::write(
            rc_dir.join("docker-compose.yml"),
            "services:\n  api:\n    image: nginx:1.27-alpine\n    env_file:\n      - .env.prod.example\n    environment:\n      API_TOKEN: ${API_TOKEN:?missing}\n",
        )
        .unwrap();
        let rc_res = prepare_release_bundle(&rc_dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(rc_res["runtime_kind"], "root-compose");
        let rc_compose =
            fs::read_to_string(rc_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(rc_compose.contains("env_file:\n      - ../.env\n"), "rc_compose={rc_compose}");
        let rc_env = fs::read_to_string(rc_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(rc_env.contains("API_TOKEN="), "rc_env={rc_env}");
        let _ = fs::remove_dir_all(rc_dir);
    }

    #[test]
    fn r17_dockerfile_honors_declared_workspace_runtimes_and_rejects_unsafe_versions() {
        // 1. Python declared via `[services.runtimes]` table -> FROM python:3.11-slim
        let py_dir = temp_dir("r17-py-ver");
        fs::write(
            py_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"api\"\n\n[[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"uv\"\n\n[services.runtimes]\npython = \"3.11\"\n",
        )
        .unwrap();
        fs::write(py_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("FROM python:3.11-slim\n"), "py_df={py_df}");
        let _ = fs::remove_dir_all(py_dir);

        // 2. Node declared via inline `runtimes = { node = "20" }` -> FROM node:20-alpine
        let node_dir = temp_dir("r17-node-ver");
        fs::write(
            node_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"web\"\nlabel = \"Web\"\nprovider = \"mise\"\nruntimes = { node = \"20\" }\n",
        )
        .unwrap();
        fs::write(
            node_dir.join("package.json"),
            r#"{"name":"web","scripts":{"start":"node index.js"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&node_dir, &sample_project(), "1.0.0").unwrap();
        let node_df =
            fs::read_to_string(node_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(node_df.contains("FROM node:20-alpine\n"), "node_df={node_df}");
        let _ = fs::remove_dir_all(node_dir);

        // 3. Unsafe version string in workspace.toml -> ignored, falls back to safe default 3.12
        let bad_dir = temp_dir("r17-unsafe-ver");
        fs::write(
            bad_dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"s\"\nlabel = \"S\"\nprovider = \"uv\"\nruntimes.python = \"3.11-slim; rm -rf /\"\n",
        )
        .unwrap();
        fs::write(bad_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&bad_dir, &sample_project(), "1.0.0").unwrap();
        let bad_df = fs::read_to_string(bad_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(bad_df.contains("FROM python:3.12-slim\n"), "bad_df={bad_df}");
        let _ = fs::remove_dir_all(bad_dir);
    }

    #[test]
    fn d1_d3_d8_d9_d10_fullstack_governance_exclusions_preflight_and_backup() {
        // 1. Fullstack web/index.html + services/api/server.py with custom FastAPI variable
        let fs_dir = temp_dir("d3-fullstack");
        fs::create_dir_all(fs_dir.join("web")).unwrap();
        fs::create_dir_all(fs_dir.join("services/api")).unwrap();
        fs::write(fs_dir.join("web/index.html"), "<h1>Fullstack UI</h1>").unwrap();
        fs::write(fs_dir.join("requirements.txt"), "fastapi==0.115.0\nuvicorn==0.32.0\n").unwrap();
        fs::write(
            fs_dir.join("services/api/server.py"),
            "from fastapi import FastAPI\napi_app = FastAPI(title='Demo')\n",
        )
        .unwrap();

        // Add governance dirs & files that must be excluded from app/ (D9)
        for gdir in [
            "issues",
            "board",
            "decisions",
            "knowledge",
            "specs",
            "changes",
            ".agents",
        ] {
            fs::create_dir_all(fs_dir.join(gdir)).unwrap();
            fs::write(fs_dir.join(gdir).join("meta.txt"), "meta").unwrap();
        }
        fs::write(
            fs_dir.join("issues/ISS-001.json"),
            r#"{"issue_id":"ISS-001","status":"open","title":"Fix bug"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("issues/ISS-002.json"),
            r#"{"issue_id":"ISS-002","status":"closed","title":"Done bug"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("board/TASK-001.json"),
            r#"{"card_id":"TASK-001","column":"testing","title":"Pending card"}"#,
        )
        .unwrap();
        fs::write(
            fs_dir.join("board/TASK-002.json"),
            r#"{"card_id":"TASK-002","column":"done","title":"Done card"}"#,
        )
        .unwrap();
        for gfile in ["wpmmcc.json", ".template-lock.json", ".syncignore", "AGENTS.md"] {
            fs::write(fs_dir.join(gfile), "governance").unwrap();
        }

        // Preflight warns on open issues and unverified board cards without blocking
        let preflight = run_release_preflight(&fs_dir);
        assert!(preflight.passed);
        assert!(
            preflight
                .findings
                .iter()
                .any(|f| f.rule == "OPEN_ISSUES_REMAINING" && f.file == "issues/ISS-001.json")
        );
        assert!(
            !preflight
                .findings
                .iter()
                .any(|f| f.file == "issues/ISS-002.json")
        );
        assert!(
            preflight
                .findings
                .iter()
                .any(|f| f.rule == "UNVERIFIED_BOARD_CARDS" && f.file == "board/TASK-001.json")
        );
        assert!(
            !preflight
                .findings
                .iter()
                .any(|f| f.file == "board/TASK-002.json")
        );

        let res = prepare_release_bundle(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(res["runtime_kind"], "python-fullstack");

        let rel = fs_dir.join("releases/v2.0.0");
        let api_df = fs::read_to_string(rel.join("deploy/Dockerfile")).unwrap();
        assert!(
            api_df.contains("uvicorn services.api.server:api_app"),
            "api_df={api_df}"
        );
        let web_df = fs::read_to_string(rel.join("deploy/Dockerfile.web")).unwrap();
        assert!(web_df.contains("FROM nginx:1.27-alpine"));
        assert!(web_df.contains("COPY app/web/ /usr/share/nginx/html/"));
        let nginx_conf = fs::read_to_string(rel.join("deploy/nginx.conf")).unwrap();
        assert!(nginx_conf.contains("proxy_pass http://api:8080/health"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080;"));

        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: shop-web-projdel\n"), "compose={compose}");
        assert!(compose.contains("image: shop-web-projdel-web:2.0.0"), "compose={compose}");
        assert!(compose.contains("image: shop-web-projdel-api:2.0.0"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.web"));
        assert!(compose.contains("dockerfile: deploy/Dockerfile"));
        assert!(compose.contains("/health"), "compose={compose}");

        let deploy_md = fs::read_to_string(rel.join("DEPLOY.md")).unwrap();
        assert!(deploy_md.contains("sh deploy/init-env.sh"));
        assert!(deploy_md.contains("cp .env.prod.example .env"));
        assert!(deploy_md.contains("1Panel") && deploy_md.contains("宝塔面板") && deploy_md.contains("Coolify") && deploy_md.contains("Dokploy"));
        assert!(deploy_md.contains("docker compose --env-file .env -f deploy/docker-compose.prod.yml up -d --build"));
        assert!(deploy_md.contains("/health"));
        assert!(deploy_md.contains("releases/v<prev>/deploy/docker-compose.prod.yml"));

        // Verify governance dirs/files excluded from app/ (D9)
        for gdir in [
            "issues",
            "board",
            "decisions",
            "knowledge",
            "specs",
            "changes",
            ".agents",
        ] {
            assert!(!rel.join("app").join(gdir).exists(), "{gdir} leaked into app/");
        }
        for gfile in ["wpmmcc.json", ".template-lock.json", ".syncignore", "AGENTS.md"] {
            assert!(!rel.join("app").join(gfile).exists(), "{gfile} leaked into app/");
        }

        // N-14: Place a user-owned file in releases/v2.0.0/, export archive, then re-prepare same version:
        // user file survives, export includes preflight, and real tree + archive backup is created!
        let user_note = rel.join("custom-ops-note.txt");
        fs::write(&user_note, "keep me across rebuilds").unwrap();

        let exp = export_release_archive(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(exp["exported"], true);
        assert_eq!(exp["preflight"]["passed"], true);
        assert_eq!(
            fs::read_to_string(&user_note).unwrap(),
            "keep me across rebuilds",
            "user file in releases/v2.0.0/ must survive export"
        );

        let re_prep = prepare_release_bundle(&fs_dir, &sample_project(), "2.0.0").unwrap();
        assert_eq!(
            fs::read_to_string(&user_note).unwrap(),
            "keep me across rebuilds",
            "user file in releases/v2.0.0/ must survive same-version re-prepare"
        );
        let bk_dir_str = re_prep["backup_dir"]
            .as_str()
            .expect("re-prepare must record backup_dir");
        let bk_dir = PathBuf::from(bk_dir_str);
        assert!(bk_dir.is_dir());
        assert!(bk_dir.join("bundle/release-manifest.json").is_file());
        assert!(bk_dir.join("shop-web-projdel-v2.0.0-delivery.tar.gz").is_file());
        let bk_raw = fs::read_to_string(bk_dir.join("backup-manifest.json")).unwrap();
        assert!(bk_raw.contains("\"version\": \"2.0.0\""));
        assert!(bk_raw.contains("prior_archive_sha256"));
        let _ = fs::remove_dir_all(fs_dir);

        // 2. Vite preview node app passes `--port 8080` and tags image (D1 & D10)
        let vite_dir = temp_dir("d10-vite");
        fs::write(
            vite_dir.join("package.json"),
            r#"{"name":"vite-app","scripts":{"build":"vite build","preview":"vite preview"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&vite_dir, &sample_project(), "1.5.0").unwrap();
        let vite_df = fs::read_to_string(vite_dir.join("releases/v1.5.0/deploy/Dockerfile")).unwrap();
        assert!(
            vite_df.contains(
                r#"CMD ["npm", "run", "preview", "--", "--host", "0.0.0.0", "--port", "8080"]"#
            ),
            "vite_df={vite_df}"
        );
        let vite_compose =
            fs::read_to_string(vite_dir.join("releases/v1.5.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(vite_compose.starts_with("name: shop-web-projdel\n"));
        assert!(vite_compose.contains("image: shop-web-projdel:1.5.0"));
        let _ = fs::remove_dir_all(vite_dir);

        // 3. Root compose rewrites `./<subpath>:/...` -> `../app/<subpath>:/...` and adds `name:` (D2)
        let rc_dir = temp_dir("d2-root-compose");
        fs::create_dir_all(rc_dir.join("static")).unwrap();
        fs::write(rc_dir.join("static/hello.txt"), "hi").unwrap();
        fs::write(
            rc_dir.join("docker-compose.yml"),
            "services:\n  web:\n    image: nginx:1.27-alpine\n    volumes:\n      - ./static:/usr/share/nginx/html:ro\n",
        )
        .unwrap();
        prepare_release_bundle(&rc_dir, &sample_project(), "1.0.0").unwrap();
        let rc_compose =
            fs::read_to_string(rc_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(rc_compose.starts_with("name: shop-web-projdel\n"), "rc_compose={rc_compose}");
        assert!(
            rc_compose.contains("- ../app/static:/usr/share/nginx/html:ro"),
            "rc_compose={rc_compose}"
        );
        let _ = fs::remove_dir_all(rc_dir);
    }

    #[test]
    fn n11_chinese_fallback_slug_derives_unique_compose_namespace_from_project_id() {
        let mut p1 = sample_project();
        p1.slug = "纯中文项目".into();
        p1.project_id = "proj_0192abcd1234".into();

        let mut p2 = sample_project();
        p2.slug = "纯中文项目".into();
        p2.project_id = "proj_0192abcd5678".into();

        let ns1 = effective_deploy_slug(&p1);
        let ns2 = effective_deploy_slug(&p2);
        assert_eq!(ns1, "wpmmcc-abcd1234");
        assert_eq!(ns2, "wpmmcc-abcd5678");
        assert_ne!(ns1, ns2);

        let dir = temp_dir("n11-ns");
        fs::write(dir.join("index.html"), "<h1>你好</h1>").unwrap();
        prepare_release_bundle(&dir, &p1, "1.0.0").unwrap();
        let compose =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: wpmmcc-abcd1234\n"), "compose={compose}");
        assert!(compose.contains("image: wpmmcc-abcd1234:1.0.0"), "compose={compose}");
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n13_monorepo_db_only_compose_generates_complete_web_api_postgres_prod_bundle() {
        let dir = temp_dir("n13-monorepo");
        fs::create_dir_all(dir.join("apps/web")).unwrap();
        fs::create_dir_all(dir.join("services/api")).unwrap();
        fs::create_dir_all(dir.join("deploy")).unwrap();

        fs::write(dir.join("apps/web/index.html"), "<h1>Monorepo Web</h1>").unwrap();
        fs::write(
            dir.join("services/api/server.py"),
            "import http.server, os\nPORT = int(os.environ.get('PORT', '8080'))\nHOST = os.environ.get('BIND_HOST', '127.0.0.1')\n",
        )
        .unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  postgres:\n    image: docker.io/library/postgres:16-alpine\n    environment:\n      POSTGRES_DB: ${POSTGRES_DB:-app_main}\n      POSTGRES_USER: ${POSTGRES_USER:-app_user}\n      POSTGRES_PASSWORD: ${PG_PASS:?missing PG_PASS}\n",
        )
        .unwrap();

        let res = prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(res["runtime_kind"], "monorepo-fullstack");

        let rel = dir.join("releases/v1.0.0");
        let compose = fs::read_to_string(rel.join("deploy/docker-compose.prod.yml")).unwrap();
        assert!(compose.starts_with("name: shop-web-projdel\n"), "compose={compose}");
        assert!(compose.contains("  postgres:\n"), "compose={compose}");
        assert!(compose.contains("  api:\n"), "compose={compose}");
        assert!(compose.contains("  web:\n"), "compose={compose}");
        assert!(compose.contains("postgres_data:/var/lib/postgresql/data"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.api"), "compose={compose}");
        assert!(compose.contains("dockerfile: deploy/Dockerfile.web"), "compose={compose}");
        assert!(compose.contains("\"${APP_PORT:-8080}:8080\""), "compose={compose}");
        assert!(!compose.contains("env_file:"), "postgres must not receive blanket env_file");

        let api_df = fs::read_to_string(rel.join("deploy/Dockerfile.api")).unwrap();
        assert!(api_df.contains("FROM python:3.12-slim"));
        assert!(api_df.contains("USER appuser"));
        assert!(api_df.contains("ENV HOST=0.0.0.0"));
        assert!(api_df.contains("ENV BIND_HOST=0.0.0.0"));
        assert!(api_df.contains("ENV PORT=8080"));
        assert!(api_df.contains("CMD [\"python3\", \"services/api/server.py\"]"));

        let web_df = fs::read_to_string(rel.join("deploy/Dockerfile.web")).unwrap();
        assert!(web_df.contains("FROM nginx:1.27-alpine"));
        assert!(web_df.contains("USER nginx"));
        assert!(web_df.contains("EXPOSE 8080"));
        assert!(web_df.contains("COPY app/apps/web/ /usr/share/nginx/html/"));

        let nginx_conf = fs::read_to_string(rel.join("deploy/nginx.conf")).unwrap();
        assert!(nginx_conf.contains("listen 8080;"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080/health;"));
        assert!(nginx_conf.contains("proxy_pass http://api:8080;"));

        // N-19: `PORT` referenced in server.py MUST NOT emit an empty `PORT=` line!
        let env_example = fs::read_to_string(rel.join(".env.prod.example")).unwrap();
        assert!(
            !env_example.lines().any(|l| l.trim() == "PORT="),
            "must never emit empty PORT= in .env.prod.example:\n{env_example}"
        );
        assert!(env_example.contains("PG_PASS="));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n14_n18_n19_n25_n28_n30_backup_pruning_nested_dirs_symlinks_build_rewrite_and_non_root_users()
    {
        // 1. N-14: Backup pruning retains at most 5 backups
        let bk_dir = temp_dir("n14-prune");
        fs::write(bk_dir.join("index.html"), "<h1>Hi</h1>").unwrap();
        for _ in 0..8 {
            prepare_release_bundle(&bk_dir, &sample_project(), "1.0.0").unwrap();
        }
        let backups: Vec<_> = fs::read_dir(bk_dir.join(".wpmmcc-dev/artifacts/release-backups"))
            .unwrap()
            .flatten()
            .collect();
        assert_eq!(backups.len(), MAX_RELEASE_BACKUPS, "must prune to 5 backups");
        let _ = fs::remove_dir_all(bk_dir);

        // 2. N-18 & N-25: Nested `src/board/`, `src/issues/`, `src/specs/`, `src/dist/` MUST be copied,
        //    while root governance dirs and ALL symlinks are skipped!
        let tree_dir = temp_dir("n18-n25-tree");
        let outside_secret = temp_dir("n25-outside");
        fs::write(outside_secret.join("secret.txt"), "API_KEY = 'sk-outside1234567890abcd'\n")
            .unwrap();
        fs::create_dir_all(tree_dir.join("src/board")).unwrap();
        fs::create_dir_all(tree_dir.join("src/issues")).unwrap();
        fs::create_dir_all(tree_dir.join("src/specs")).unwrap();
        fs::create_dir_all(tree_dir.join("src/dist")).unwrap();
        fs::create_dir_all(tree_dir.join("board")).unwrap();
        fs::write(tree_dir.join("board/TASK-1.json"), "{}").unwrap();
        fs::write(tree_dir.join("src/board/kanban.js"), "export const x = process.env.PORT;\n")
            .unwrap();
        fs::write(tree_dir.join("src/issues/list.js"), "export const y = 1;\n").unwrap();
        fs::write(tree_dir.join("src/specs/schema.js"), "export const z = 2;\n").unwrap();
        fs::write(tree_dir.join("src/dist/bundle.js"), "console.log(1);\n").unwrap();
        fs::write(tree_dir.join("index.html"), "<h1>App</h1>").unwrap();

        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                outside_secret.join("secret.txt"),
                tree_dir.join("leaked_link.py"),
            )
            .unwrap();
            std::os::unix::fs::symlink(&outside_secret, tree_dir.join("outside_dir_link")).unwrap();
        }

        // Preflight & bundle MUST NOT follow symlinks to outside_secret!
        let pf = run_release_preflight(&tree_dir);
        assert!(pf.passed, "symlinked external secret must not be followed: {:?}", pf.findings);
        prepare_release_bundle(&tree_dir, &sample_project(), "1.0.0").unwrap();

        let app_out = tree_dir.join("releases/v1.0.0/app");
        assert!(app_out.join("src/board/kanban.js").is_file());
        assert!(app_out.join("src/issues/list.js").is_file());
        assert!(app_out.join("src/specs/schema.js").is_file());
        assert!(app_out.join("src/dist/bundle.js").is_file());
        assert!(!app_out.join("board").exists(), "root board/ must still be skipped");
        assert!(!app_out.join("leaked_link.py").exists(), "file symlink must be skipped");
        assert!(!app_out.join("outside_dir_link").exists(), "dir symlink must be skipped");

        // N-19: default_value_for_env_key("PORT") == Some("8080") and no empty PORT= emitted
        assert_eq!(default_value_for_env_key("PORT").as_deref(), Some("8080"));
        let env_txt = fs::read_to_string(tree_dir.join("releases/v1.0.0/.env.prod.example")).unwrap();
        assert!(!env_txt.lines().any(|l| l.trim() == "PORT="));

        // N-30: static-nginx Dockerfile uses unprivileged USER nginx on port 8080
        let st_df = fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(st_df.contains("USER nginx"));
        assert!(st_df.contains("EXPOSE 8080"));
        let st_ng = fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/nginx.conf")).unwrap();
        assert!(st_ng.contains("listen 8080;"));
        let st_cmp =
            fs::read_to_string(tree_dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(st_cmp.contains("\"${APP_PORT:-8080}:8080\""));
        assert!(st_cmp.contains("http://127.0.0.1:8080/"));

        let _ = fs::remove_dir_all(tree_dir);
        let _ = fs::remove_dir_all(outside_secret);

        // 3. N-28: adapt_compose_for_prod rewrites `build:` / `context:` and adds versioned `image:` tags
        let bdir = temp_dir("n28-build");
        fs::write(
            bdir.join("docker-compose.yml"),
            "services:\n  api:\n    build: .\n  worker:\n    build: ./worker\n  web:\n    build:\n      context: ./web\n      dockerfile: Dockerfile\n  db:\n    image: postgres:16-alpine\n",
        )
        .unwrap();
        prepare_release_bundle(&bdir, &sample_project(), "3.2.1").unwrap();
        let adapted =
            fs::read_to_string(bdir.join("releases/v3.2.1/deploy/docker-compose.prod.yml"))
                .unwrap();
        assert!(adapted.contains("    image: shop-web-projdel-api:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("    build: ../app\n"), "adapted={adapted}");
        assert!(adapted.contains("    image: shop-web-projdel-worker:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("    build: ../app/worker\n"), "adapted={adapted}");
        assert!(adapted.contains("    image: shop-web-projdel-web:3.2.1\n"), "adapted={adapted}");
        assert!(adapted.contains("      context: ../app/web\n"), "adapted={adapted}");
        assert!(!adapted.contains("shop-web-projdel-db:3.2.1"), "db already has image:");
        let _ = fs::remove_dir_all(bdir);

        // 4. N-30: Node, Python, and Rust generated Dockerfiles all drop root privileges via USER
        let node_dir = temp_dir("n30-node");
        fs::write(node_dir.join("package.json"), r#"{"name":"n","scripts":{"start":"node a.js"}}"#)
            .unwrap();
        prepare_release_bundle(&node_dir, &sample_project(), "1.0.0").unwrap();
        let node_df = fs::read_to_string(node_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(node_df.contains("chown -R node:node /app") && node_df.contains("USER node"));
        let _ = fs::remove_dir_all(node_dir);

        let py_dir = temp_dir("n30-py");
        fs::write(py_dir.join("main.py"), "print('ok')\n").unwrap();
        prepare_release_bundle(&py_dir, &sample_project(), "1.0.0").unwrap();
        let py_df = fs::read_to_string(py_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(py_df.contains("useradd -r -u 10001 -m appuser") && py_df.contains("USER appuser"));
        let _ = fs::remove_dir_all(py_dir);

        let rs_dir = temp_dir("n30-rs");
        fs::write(
            rs_dir.join("Cargo.toml"),
            "[package]\nname = \"svc\"\nversion = \"0.1.0\"\nedition = \"2021\"\n",
        )
        .unwrap();
        prepare_release_bundle(&rs_dir, &sample_project(), "1.0.0").unwrap();
        let rs_df = fs::read_to_string(rs_dir.join("releases/v1.0.0/deploy/Dockerfile")).unwrap();
        assert!(rs_df.contains("useradd -r -u 10001 -m appuser") && rs_df.contains("USER appuser"));
        let _ = fs::remove_dir_all(rs_dir);
    }

    #[test]
    fn r4_01_05_09_effective_deploy_slug_is_lowercase_bounded_idempotent_and_globally_unique() {
        let mk = |slug: &str, pid: &str| {
            let mut p = sample_project();
            p.slug = slug.to_string();
            p.project_id = pid.to_string();
            p
        };

        let s_upper = effective_deploy_slug(&mk("Shop", "proj_0192abcd1111"));
        let s_lower = effective_deploy_slug(&mk("shop", "proj_0192abcd2222"));
        assert_eq!(s_upper, "shop-abcd1111");
        assert_eq!(s_lower, "shop-abcd2222");
        assert_ne!(s_upper, s_lower);

        let s_cn_num = effective_deploy_slug(&mk("项目123", "proj_0192abcd3333"));
        let s_num = effective_deploy_slug(&mk("123", "proj_0192abcd4444"));
        assert_eq!(s_cn_num, "123-abcd3333");
        assert_eq!(s_num, "123-abcd4444");
        assert_ne!(s_cn_num, s_num);

        // Idempotent when already ends with -{tail8} and <= 64 chars
        let already = effective_deploy_slug(&mk("shop-abcd1111", "proj_0192abcd1111"));
        assert_eq!(already, "shop-abcd1111");

        // Long slug truncated to <= 57 chars
        let long_slug = "a".repeat(80);
        let bounded = effective_deploy_slug(&mk(&long_slug, "proj_0192abcd9999"));
        assert!(bounded.len() <= 57, "len={} val={bounded}", bounded.len());
        assert!(bounded.ends_with("-abcd9999"));
        assert!(bounded
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-'));

        // Empty project_id fallback to 00000000
        let empty_id = effective_deploy_slug(&mk("中文", "---"));
        assert_eq!(empty_id, "wpmmcc-00000000");
    }

    #[test]
    fn r4_02_03_deploy_compose_build_context_rewrite_and_collision_safe_lowercase_images() {
        let dir = temp_dir("r4-02-03");
        fs::create_dir_all(dir.join("deploy/api")).unwrap();
        fs::create_dir_all(dir.join("services/api")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            concat!(
                "services:\n",
                "  MyApi:\n",
                "    build: ./api\n",
                "  myapi:\n",
                "    build:\n",
                "      context: ../services/api\n",
                "  DeploySelf:\n",
                "    build: .\n",
                "  RootApp:\n",
                "    build: ..\n",
            ),
        )
        .unwrap();

        prepare_release_bundle(&dir, &sample_project(), "1.0.0").unwrap();
        let prod =
            fs::read_to_string(dir.join("releases/v1.0.0/deploy/docker-compose.prod.yml")).unwrap();

        // R4-02 relative paths resolved from app/deploy/ relative to releases/v1.0.0/deploy/
        assert!(prod.contains("    build: ../app/deploy/api\n"), "prod={prod}");
        assert!(prod.contains("      context: ../app/services/api\n"), "prod={prod}");
        assert!(prod.contains("    build: ../app/deploy\n"), "prod={prod}");
        assert!(prod.contains("    build: ../app\n"), "prod={prod}");

        // R4-03 lowercase & collision-free image tags for MyApi vs myapi
        let images: Vec<&str> = prod
            .lines()
            .filter_map(|l| l.trim().strip_prefix("image:").map(str::trim))
            .collect();
        assert_eq!(images.len(), 4, "images={images:?}");
        let unique: BTreeSet<&str> = images.iter().copied().collect();
        assert_eq!(unique.len(), 4, "image tags MUST be collision-free: {images:?}");
        for img in &images {
            let repo = img.split(':').next().unwrap();
            assert!(
                repo.bytes().all(|b| b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(b, b'.' | b'_' | b'-')),
                "image repo must be strictly lowercase: {img}"
            );
        }
        assert!(images[0].starts_with("shop-web-projdel-myapi:"));
        assert!(
            images[1].starts_with("shop-web-projdel-myapi-") && images[1] != images[0],
            "second colliding service must get 4-hex suffix: {images:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn r4_04_language_aware_monorepo_handles_node_go_and_rejects_unknown_stack() {
        let db_compose = "services:\n  postgres:\n    image: postgres:16-alpine\n    environment:\n      POSTGRES_PASSWORD: ${PG_PASS:?missing}\n";

        // 1. Node/TS monorepo API -> node:20-alpine + USER node
        let node_mono = temp_dir("r4-04-node");
        fs::create_dir_all(node_mono.join("apps/web")).unwrap();
        fs::create_dir_all(node_mono.join("services/api")).unwrap();
        fs::create_dir_all(node_mono.join("deploy")).unwrap();
        fs::write(node_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(node_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(
            node_mono.join("services/api/package.json"),
            r#"{"name":"api","scripts":{"build":"tsc","start":"node dist/index.js"}}"#,
        )
        .unwrap();
        prepare_release_bundle(&node_mono, &sample_project(), "1.0.0").unwrap();
        let node_df =
            fs::read_to_string(node_mono.join("releases/v1.0.0/deploy/Dockerfile.api")).unwrap();
        assert!(node_df.contains("FROM node:20-alpine"), "node_df={node_df}");
        assert!(node_df.contains("USER node"), "node_df={node_df}");
        assert!(node_df.contains("CMD [\"npm\", \"run\", \"start\"]"), "node_df={node_df}");
        let _ = fs::remove_dir_all(node_mono);

        // 2. Go monorepo API -> multi-stage golang + alpine non-root
        let go_mono = temp_dir("r4-04-go");
        fs::create_dir_all(go_mono.join("apps/web")).unwrap();
        fs::create_dir_all(go_mono.join("services/api")).unwrap();
        fs::create_dir_all(go_mono.join("deploy")).unwrap();
        fs::write(go_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(go_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(go_mono.join("services/api/go.mod"), "module example.com/api\n\ngo 1.22\n")
            .unwrap();
        fs::write(go_mono.join("services/api/main.go"), "package main\nfunc main() {}\n").unwrap();
        prepare_release_bundle(&go_mono, &sample_project(), "1.0.0").unwrap();
        let go_df =
            fs::read_to_string(go_mono.join("releases/v1.0.0/deploy/Dockerfile.api")).unwrap();
        assert!(go_df.contains("FROM golang:1.22-alpine AS builder"), "go_df={go_df}");
        assert!(go_df.contains("USER appuser"), "go_df={go_df}");
        assert!(go_df.contains("CMD [\"/usr/local/bin/api\"]"), "go_df={go_df}");
        let _ = fs::remove_dir_all(go_mono);

        // 3. Unsupported / empty services/api -> explicit Err (NEVER fake python3 server.py!)
        let empty_mono = temp_dir("r4-04-unknown");
        fs::create_dir_all(empty_mono.join("apps/web")).unwrap();
        fs::create_dir_all(empty_mono.join("services/api")).unwrap();
        fs::create_dir_all(empty_mono.join("deploy")).unwrap();
        fs::write(empty_mono.join("apps/web/index.html"), "<h1>Web</h1>").unwrap();
        fs::write(empty_mono.join("deploy/docker-compose.yml"), db_compose).unwrap();
        fs::write(empty_mono.join("services/api/README.md"), "# empty\n").unwrap();
        let err = prepare_release_bundle(&empty_mono, &sample_project(), "1.0.0").unwrap_err();
        assert!(
            err.contains("Monorepo services/api 未检测到受支持的语言依赖或启动入口"),
            "err={err}"
        );
        let _ = fs::remove_dir_all(empty_mono);
    }

    #[test]
    fn r4_12_13_n07_export_history_atomic_corrupt_recovery_semver_filter_and_init_env_sh() {
        let dir = temp_dir("r4-12-13-n07");
        fs::write(dir.join("index.html"), "<h1>Offline App</h1>").unwrap();
        fs::write(
            dir.join(".env.prod.example"),
            "APP_PORT=8080\nPG_PASS=\nJWT_SECRET=\nOPENAI_API_KEY=\n",
        )
        .unwrap();

        // Create non-SemVer directory releases/vendor-tools (MUST be ignored!) and valid prerelease dir
        fs::create_dir_all(dir.join("releases/vendor-tools")).unwrap();
        fs::create_dir_all(dir.join("releases/v1.2.3-rc.1")).unwrap();
        assert!(parse_strict_semver_dir("vendor-tools").is_none());
        assert!(parse_strict_semver_dir("v1.2").is_none());
        assert!(parse_strict_semver_dir("v1.2.3-rc.1").is_some());

        // Export v1.0.0 -> appends export-history.json
        let exp = export_release_archive(&dir, &sample_project(), "1.0.0").unwrap();
        assert_eq!(exp["compose_project_name"], "shop-web-projdel");

        let report = read_export_history_with_recovery(&dir);
        assert_eq!(report.history.len(), 1);
        assert_eq!(report.history[0].version, "1.0.0");
        assert_eq!(report.history[0].compose_project_name, "shop-web-projdel");
        assert!(report.corrupt_backup_warning.is_none());
        assert!(!report.existing_versions.iter().any(|v| v.contains("endor")));
        assert!(report.existing_versions.contains(&"1.0.0".to_string()));
        assert!(report.existing_versions.contains(&"1.2.3-rc.1".to_string()));
        assert_eq!(report.suggested_next_version, "1.2.4");

        // Corrupt export-history.json -> read backs it up to export-history.corrupt-*.bak and emits warning!
        fs::write(dir.join(".wpmmcc-dev/export-history.json"), "{not-valid-json").unwrap();
        let recovered = read_export_history_with_recovery(&dir);
        assert!(recovered.corrupt_backup_warning.is_some());
        assert!(recovered.history.is_empty());
        let has_bak = fs::read_dir(dir.join(".wpmmcc-dev"))
            .unwrap()
            .flatten()
            .any(|e| {
                let n = e.file_name().to_string_lossy().to_string();
                n.starts_with("export-history.corrupt-") && n.ends_with(".bak")
            });
        assert!(has_bak, "corrupt backup file must exist");

        // Corrupt again and call export_release_archive -> backs up corrupt file and writes clean new record
        fs::write(dir.join(".wpmmcc-dev/export-history.json"), "[[broken").unwrap();
        let exp2 = export_release_archive(&dir, &sample_project(), "1.3.0").unwrap();
        assert!(exp2["history_warning"].as_str().is_some());
        let after = read_export_history_with_recovery(&dir);
        assert_eq!(after.history.len(), 1);
        assert_eq!(after.history[0].version, "1.3.0");
        assert_eq!(after.suggested_next_version, "1.3.1");

        // N-07: Execute generated deploy/init-env.sh on Unix to verify real bootstrap behavior!
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let rel = dir.join("releases/v1.3.0");
            let init_sh = rel.join("deploy/init-env.sh");
            assert_eq!(
                fs::metadata(&init_sh).unwrap().permissions().mode() & 0o777,
                0o755
            );
            let out = std::process::Command::new("sh")
                .arg(&init_sh)
                .current_dir(&rel)
                .output()
                .unwrap();
            assert!(
                out.status.success(),
                "init-env.sh failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
            let stdout_str = String::from_utf8_lossy(&out.stdout);
            assert!(stdout_str.contains("OPENAI_API_KEY"), "stdout={stdout_str}");
            let env_path = rel.join(".env");
            assert_eq!(
                fs::metadata(&env_path).unwrap().permissions().mode() & 0o777,
                0o600
            );
            let env_body = fs::read_to_string(&env_path).unwrap();
            assert!(env_body.contains("APP_PORT=8080"));
            assert!(!env_body.lines().any(|l| l == "PG_PASS="), "PG_PASS should be auto-filled: {env_body}");
            assert!(!env_body.lines().any(|l| l == "JWT_SECRET="), "JWT_SECRET should be auto-filled: {env_body}");
            assert!(env_body.lines().any(|l| l == "OPENAI_API_KEY="), "external key must remain empty: {env_body}");
        }

        let _ = fs::remove_dir_all(dir);
    }
}
