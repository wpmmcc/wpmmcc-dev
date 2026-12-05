//! Public GitHub / Git Soft Scan (W3).
//!
//! Clone failures and empty detections never panic the caller — they surface on
//! `DetectionReport.errors` / `warnings` so project creation can continue (Q13).

use std::fs;
use std::path::{Component, Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;

use chrono::Utc;
use tokio::process::Command;
use uuid::Uuid;
use wpmmcc_protocol::{
    CodeBaseline, DetectionCandidate, DetectionPack, DetectionReport, ProjectMode, ProjectProfile,
    WpmmccProject,
};

use crate::{PmError, atomic_write_bytes, render_agents_md, render_constitution_md, slugify_name};

const COMPOSE_BASE_NAMES: &[&str] = &[
    "compose.yml",
    "compose.yaml",
    "docker-compose.yml",
    "docker-compose.yaml",
];

const ENV_TEMPLATE_NAMES: &[&str] = &[
    ".env.example",
    ".env.sample",
    ".env.template",
    ".env.dist",
    ".env.local.example",
];

/// Scan an already-checked-out workspace (or any local directory).
pub fn detect_workspace_layout(
    root: &Path,
    base_dir: &str,
    repo_url: Option<&str>,
    branch: Option<&str>,
) -> DetectionReport {
    let repo_url = repo_url.and_then(|url| validate_public_git_url(url).ok());
    let mut warnings = Vec::new();
    let base = match normalize_base_dir(base_dir) {
        Ok(base) => base,
        Err(e) => return failed_detection(repo_url, branch, "", true, e.to_string()),
    };
    let scan_root = root.join(&base);
    let within_root = fs::canonicalize(root)
        .and_then(|root| fs::canonicalize(&scan_root).map(|p| p.starts_with(root)))
        .unwrap_or(false);
    if !within_root {
        return failed_detection(repo_url, branch, &base, true, "基目录不存在或不在仓库内");
    }
    let Ok(entries) = fs::read_dir(&scan_root) else {
        return failed_detection(repo_url, branch, &base, true, "基目录无法读取");
    };

    let mut compose_base: Vec<String> = Vec::new();
    let mut dockerfile_base: Vec<String> = Vec::new();
    let mut compose_nested: Vec<String> = Vec::new();
    let mut dockerfile_nested: Vec<String> = Vec::new();
    let mut env_templates: Vec<String> = Vec::new();

    // Base directory direct children
    for entry in entries.flatten() {
        if entry.file_type().is_ok_and(|t| t.is_file()) {
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = join_rel(&base, &name);
            if is_compose_filename(&name) {
                compose_base.push(rel);
            } else if is_dockerfile_filename(&name) {
                dockerfile_base.push(rel);
            } else if is_env_template_filename(&name) {
                env_templates.push(rel);
            }
        }
    }

    // Nested candidates (depth-limited walk)
    walk_nested(
        &scan_root,
        &base,
        0,
        4,
        &mut compose_nested,
        &mut dockerfile_nested,
        &mut env_templates,
    );
    compose_base.sort();
    dockerfile_base.sort();
    compose_nested.sort();
    dockerfile_nested.sort();
    env_templates.sort();

    // Prefer base-dir hits; nested become candidates only.
    let mut candidates = Vec::new();
    for p in compose_nested
        .iter()
        .filter(|p| !compose_base.iter().any(|b| b == *p))
    {
        candidates.push(DetectionCandidate {
            kind: "compose".into(),
            path: p.clone(),
            in_base_dir: false,
        });
    }
    for p in dockerfile_nested
        .iter()
        .filter(|p| !dockerfile_base.iter().any(|b| b == *p))
    {
        candidates.push(DetectionCandidate {
            kind: "dockerfile".into(),
            path: p.clone(),
            in_base_dir: false,
        });
    }

    let (suggested_pack, compose_file, dockerfile) = if let Some(c) = compose_base.first().cloned()
    {
        (
            DetectionPack::Compose,
            Some(c),
            dockerfile_base.first().cloned(),
        )
    } else if let Some(d) = dockerfile_base.first().cloned() {
        (DetectionPack::Dockerfile, None, Some(d))
    } else {
        warnings.push(
            "基目录未发现 Compose / Dockerfile；可从 candidates 手选或稍后补配方".to_string(),
        );
        (DetectionPack::None, None, None)
    };

    let suggested_port = dockerfile
        .as_ref()
        .and_then(|rel| read_first_expose_port(&root_join(root, rel)));

    if suggested_pack == DetectionPack::Compose && !dockerfile_base.is_empty() {
        warnings.push("基目录同时存在 Compose 与 Dockerfile：优先建议 Compose".to_string());
    }

    DetectionReport {
        repo_url: repo_url.map(str::to_string),
        branch: branch.map(str::to_string),
        base_dir: base,
        clone_ok: true,
        scan_ok: true,
        suggested_pack,
        compose_file,
        dockerfile,
        candidates,
        env_templates,
        suggested_port,
        warnings,
        errors: vec![],
    }
}

/// Shallow-clone a public Git URL into a temp dir (or `dest_dir`) and soft-scan.
/// Clone failure → `clone_ok=false` with errors; never returns `Err` for soft-fail paths
/// except invalid URL / git binary missing that make the attempt impossible to start meaningfully.
pub async fn soft_scan_public_git(
    repo_url: &str,
    branch: Option<&str>,
    base_dir: &str,
    dest_dir: Option<&Path>,
) -> Result<DetectionReport, PmError> {
    let url = validate_public_git_url(repo_url)?;
    let base = normalize_base_dir(base_dir)?;

    let scratch;
    let clone_root = if let Some(d) = dest_dir {
        fs::create_dir_all(d)?;
        fs::canonicalize(d)?
    } else {
        scratch = ScanScratch::new(&std::env::temp_dir())?;
        scratch.0.clone()
    };

    let mut cmd = public_git_command(&std::env::temp_dir());
    cmd.arg("clone")
        .arg("--template=")
        .arg("--no-recurse-submodules")
        .arg("--depth")
        .arg("1")
        .arg("--single-branch");
    if let Some(b) = branch.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("--branch").arg(b);
    }
    cmd.arg("--").arg(url).arg(&clone_root);
    let error = match tokio::time::timeout(Duration::from_secs(45), cmd.status()).await {
        Ok(Ok(status)) if status.success() => None,
        Ok(Ok(status)) => Some(format!(
            "git clone 失败（{status}），请检查公开访问、网络和分支。"
        )),
        Ok(Err(e)) => Some(format!(
            "无法执行 git clone，请检查 Git 安装（{}）。",
            e.kind()
        )),
        Err(_) => Some("git clone 超时（45 秒），请检查网络后重试。".to_string()),
    };
    Ok(match error {
        Some(message) => failed_detection(Some(url), branch, &base, false, message),
        None => detect_workspace_layout(&clone_root, &base, Some(url), branch),
    })
}

fn validate_public_git_url(raw: &str) -> Result<&str, PmError> {
    let url = raw.trim();
    let valid_https = reqwest::Url::parse(url).is_ok_and(|u| {
        matches!(u.scheme(), "http" | "https")
            && u.host_str().is_some()
            && u.username().is_empty()
            && u.password().is_none()
            && u.query().is_none()
            && u.fragment().is_none()
    });
    let valid_ssh = url
        .strip_prefix("git@")
        .and_then(|u| u.split_once(':'))
        .is_some_and(|(host, path)| {
            !host.is_empty()
                && !host.starts_with('-')
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-".contains(&b))
                && !path.is_empty()
                && !path.contains(['?', '#'])
        });
    if url.chars().any(|c| c.is_control() || c.is_whitespace()) || !(valid_https || valid_ssh) {
        return Err(PmError::InvalidParam(
            "请填写不含凭据、查询参数或片段的公开 http(s) / git@ 仓库地址。".to_string(),
        ));
    }
    Ok(url)
}

fn public_git_command(cwd: &Path) -> Command {
    let mut cmd = Command::new("git");
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if upper.starts_with("GIT_")
            || upper.starts_with("WPMMCC_")
            || upper.starts_with("__WPMMCC_")
        {
            cmd.env_remove(key);
        }
    }
    cmd.current_dir(cwd)
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_SSH_COMMAND", "ssh -oBatchMode=yes")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env(
            "GIT_CONFIG_GLOBAL",
            if cfg!(windows) { "NUL" } else { "/dev/null" },
        )
        .arg("-c")
        .arg("protocol.file.allow=never")
        .arg("-c")
        .arg("protocol.ext.allow=never")
        .arg("-c")
        .arg("http.lowSpeedLimit=1")
        .arg("-c")
        .arg("http.lowSpeedTime=15")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    cmd
}

fn failed_detection(
    repo_url: Option<&str>,
    branch: Option<&str>,
    base: &str,
    clone_ok: bool,
    error: impl Into<String>,
) -> DetectionReport {
    DetectionReport {
        repo_url: repo_url.map(str::to_string),
        branch: branch.map(str::to_string),
        base_dir: base.to_string(),
        clone_ok,
        scan_ok: false,
        suggested_pack: DetectionPack::None,
        compose_file: None,
        dockerfile: None,
        candidates: vec![],
        env_templates: vec![],
        suggested_port: None,
        warnings: vec![],
        errors: vec![error.into()],
    }
}

fn normalize_base_dir(raw: &str) -> Result<String, PmError> {
    let base = raw.trim().replace('\\', "/");
    if base.starts_with('/')
        || base.contains(':')
        || base.chars().any(char::is_control)
        || Path::new(&base)
            .components()
            .any(|c| matches!(c, Component::ParentDir))
    {
        return Err(PmError::InvalidParam(
            "基目录必须是仓库内的相对目录。".to_string(),
        ));
    }
    Ok(base
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
        .collect::<Vec<_>>()
        .join("/"))
}

struct ScanScratch(PathBuf);

impl ScanScratch {
    fn new(parent: &Path) -> Result<Self, PmError> {
        let path = parent.join(format!(".wpmmcc-git-{}", Uuid::new_v4().simple()));
        fs::create_dir(&path)?;
        Ok(Self(path))
    }
}

impl Drop for ScanScratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Install only a fully written checkout or a usable recovery project into a new/empty directory.
pub async fn import_public_git_project(
    url: &str,
    branch: Option<&str>,
    base_dir: &str,
    dest: &Path,
    project_name: &str,
    profile: ProjectProfile,
) -> Result<(DetectionReport, GovernanceWriteReport), PmError> {
    let url = validate_public_git_url(url)?;
    let base = normalize_base_dir(base_dir)?;
    if !dest.is_absolute()
        || dest.file_name().is_none()
        || dest.components().any(|c| matches!(c, Component::ParentDir))
    {
        return Err(PmError::InvalidParam(
            "导入需要一个绝对项目目录。".to_string(),
        ));
    }
    check_empty_import_destination(dest)?;
    let parent = dest
        .parent()
        .expect("absolute destination with filename has a parent");
    fs::create_dir_all(parent)?;
    let scratch = ScanScratch::new(parent)?;
    let checkout = scratch.0.join("checkout");
    let mut detection = soft_scan_public_git(url, branch, &base, Some(&checkout)).await?;

    // A public checkout must never supply the local project identity or private runtime state.
    let reserved = ["wpmmcc.json", ".wpmmcc-dev"]
        .iter()
        .try_fold(false, |found, rel| {
            exists_without_following(&checkout.join(rel)).map(|exists| found || exists)
        })?;
    let prepared = if detection.clone_ok && !reserved {
        checkout
    } else {
        if detection.clone_ok {
            detection = failed_detection(
                Some(url),
                branch,
                &base,
                true,
                "仓库包含本地项目身份或运行状态；保留待处理项目，未采用该检出目录。",
            );
        }
        let recovery = scratch.0.join("recovery");
        fs::create_dir(&recovery)?;
        let mut git = public_git_command(&recovery);
        if tokio::time::timeout(
            Duration::from_secs(5),
            git.args(["init", "--template="]).status(),
        )
        .await
        .is_ok_and(|r| r.is_ok_and(|s| s.success()))
        {
            let mut git = public_git_command(&recovery);
            if !tokio::time::timeout(
                Duration::from_secs(5),
                git.args(["remote", "add", "origin", url]).status(),
            )
            .await
            .is_ok_and(|r| r.is_ok_and(|s| s.success()))
            {
                detection
                    .warnings
                    .push("无法写入 origin；地址仍保存在探测报告。".to_string());
            }
        } else {
            detection
                .warnings
                .push("未能初始化 Git；地址仍保存在探测报告。".to_string());
        }
        recovery
    };
    let governance = ensure_missing_governance_files(&prepared, project_name, profile, &detection)?;

    // Recheck after network I/O. `remove_dir` cannot remove a populated destination.
    if check_empty_import_destination(dest)? {
        fs::remove_dir(dest)?;
    }
    fs::rename(prepared, dest)?;
    Ok((detection, governance))
}

fn exists_without_following(path: &Path) -> Result<bool, PmError> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn check_empty_import_destination(dest: &Path) -> Result<bool, PmError> {
    match fs::symlink_metadata(dest) {
        Ok(meta) if meta.is_dir() && fs::read_dir(dest)?.next().is_none() => Ok(true),
        Ok(_) => Err(PmError::InvalidParam(
            "Git 导入仅使用新目录或空目录，不覆盖现有文件。".to_string(),
        )),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.into()),
    }
}

fn join_rel(base: &str, name: &str) -> String {
    if base.is_empty() {
        name.to_string()
    } else {
        format!("{base}/{name}")
    }
}

fn root_join(root: &Path, rel: &str) -> PathBuf {
    let mut p = root.to_path_buf();
    for part in rel.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        p.push(part);
    }
    p
}

fn is_compose_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    COMPOSE_BASE_NAMES.contains(&lower.as_str())
}

fn is_dockerfile_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "dockerfile" || lower.starts_with("dockerfile.")
}

fn is_env_template_filename(name: &str) -> bool {
    ENV_TEMPLATE_NAMES.contains(&name)
}

fn walk_nested(
    dir: &Path,
    prefix: &str,
    depth: usize,
    max_depth: usize,
    compose_nested: &mut Vec<String>,
    dockerfile_nested: &mut Vec<String>,
    env_templates: &mut Vec<String>,
) {
    if depth >= max_depth {
        return;
    }
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name == ".git" || name == "node_modules" || name == "target" || name == ".wpmmcc-dev" {
            continue;
        }
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        let path = entry.path();
        let rel = join_rel(prefix, &name);
        if kind.is_dir() {
            walk_nested(
                &path,
                &rel,
                depth + 1,
                max_depth,
                compose_nested,
                dockerfile_nested,
                env_templates,
            );
        } else if kind.is_file() {
            // Skip direct children already counted by the base scan.
            let is_base_file = depth == 0;
            if is_compose_filename(&name) {
                if !is_base_file {
                    compose_nested.push(rel);
                }
            } else if is_dockerfile_filename(&name) {
                if !is_base_file {
                    dockerfile_nested.push(rel);
                }
            } else if is_env_template_filename(&name) && !env_templates.iter().any(|e| e == &rel) {
                env_templates.push(rel);
            }
        }
    }
}

const AGENTS_BEGIN: &str = "<!-- wpmmcc-dev:begin -->";
const AGENTS_END: &str = "<!-- wpmmcc-dev:end -->";

/// Result of C-13 "write only if missing" governance bootstrap.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize)]
pub struct GovernanceWriteReport {
    pub created: Vec<String>,
    pub merged: Vec<String>,
    pub skipped: Vec<String>,
}

/// After clone/detect: create governance files only when absent; merge AGENTS.md markers;
/// ensure `.wpmmcc-dev/` is gitignored; if Compose detected and `workspace.toml` missing,
/// write a compose-provider recipe that **references** the existing compose file.
pub fn ensure_missing_governance_files(
    root: &Path,
    project_name: &str,
    profile: ProjectProfile,
    detection: &DetectionReport,
) -> Result<GovernanceWriteReport, PmError> {
    for rel in [
        "standards",
        ".wpmmcc-dev",
        ".gitignore",
        "wpmmcc.json",
        "workspace.toml",
        "AGENTS.md",
        "standards/constitution.md",
        ".wpmmcc-dev/detection-report.json",
    ] {
        let expect_dir = matches!(rel, "standards" | ".wpmmcc-dev");
        match fs::symlink_metadata(root.join(rel)) {
            Ok(meta) if (expect_dir && meta.is_dir()) || (!expect_dir && meta.is_file()) => {}
            Ok(_) => {
                return Err(PmError::SecurityBlocked(format!(
                    "治理路径 `{rel}` 不是预期的普通文件或目录。"
                )));
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    let mut report = GovernanceWriteReport::default();
    let slug = slugify_name(project_name);

    // .gitignore — append .wpmmcc-dev/ if missing
    ensure_gitignore_wpmmcc(root, &mut report)?;

    // wpmmcc.json — only if missing
    let wpmmcc_path = root.join("wpmmcc.json");
    if wpmmcc_path.is_file() {
        report.skipped.push("wpmmcc.json".into());
    } else {
        let created_at = Utc::now().to_rfc3339();
        let project = WpmmccProject {
            schema_version: "1.0".to_string(),
            project_id: format!("proj_{}", Uuid::new_v4().simple()),
            name: project_name.to_string(),
            slug,
            profile,
            mode: ProjectMode::DevLocal,
            governance_level: "soft_advisory".to_string(),
            created_at: created_at.clone(),
            spec_frozen: false,
            code_baseline: Some(CodeBaseline {
                marked_at: created_at,
                source: "github_import".to_string(),
                template_id: None,
                template_version: None,
                note: None,
            }),
        };
        atomic_write_bytes(
            &wpmmcc_path,
            serde_json::to_vec_pretty(&project)?.as_slice(),
        )?;
        report.created.push("wpmmcc.json".into());
    }

    // workspace.toml — missing only; prefer compose reference
    let ws_path = root.join("workspace.toml");
    if ws_path.is_file() {
        report.skipped.push("workspace.toml".into());
    } else {
        let body = if let Some(compose) = detection.compose_file.as_deref() {
            render_compose_ref_workspace_toml(profile, compose)
        } else {
            format!(
                "schema_version = \"1.0\"\nprofile = \"{}\"\nservices = []\n",
                profile.as_str()
            )
        };
        atomic_write_bytes(&ws_path, body.as_bytes())?;
        report.created.push("workspace.toml".into());
    }

    // AGENTS.md — create or marker-merge
    let agents_path = root.join("AGENTS.md");
    if agents_path.is_file() {
        let existing = fs::read_to_string(&agents_path)?;
        if existing.contains(AGENTS_BEGIN) && existing.contains(AGENTS_END) {
            report.skipped.push("AGENTS.md".into());
        } else {
            let block = format!(
                "\n\n{AGENTS_BEGIN}\n{}\n{AGENTS_END}\n",
                render_agents_md(
                    project_name,
                    profile,
                    Some("由 GitHub Soft Scan 追加的 wpmmcc-dev 协作段")
                )
                .trim()
            );
            let mut merged = existing;
            if !merged.ends_with('\n') {
                merged.push('\n');
            }
            merged.push_str(&block);
            atomic_write_bytes(&agents_path, merged.as_bytes())?;
            report.merged.push("AGENTS.md".into());
        }
    } else {
        atomic_write_bytes(
            &agents_path,
            render_agents_md(project_name, profile, Some("由 GitHub Soft Scan 创建")).as_bytes(),
        )?;
        report.created.push("AGENTS.md".into());
    }

    // standards/constitution.md — missing only
    let constitution = root.join("standards/constitution.md");
    if constitution.is_file() {
        report.skipped.push("standards/constitution.md".into());
    } else {
        fs::create_dir_all(root.join("standards"))?;
        atomic_write_bytes(
            &constitution,
            render_constitution_md(project_name, profile).as_bytes(),
        )?;
        report.created.push("standards/constitution.md".into());
    }

    // Persist Soft Scan for Agent brief (W4.1); always refresh under .wpmmcc-dev/
    let det_dir = root.join(".wpmmcc-dev");
    fs::create_dir_all(&det_dir)?;
    atomic_write_bytes(
        &det_dir.join("detection-report.json"),
        serde_json::to_vec_pretty(detection)?.as_slice(),
    )?;
    report
        .created
        .push(".wpmmcc-dev/detection-report.json".into());

    Ok(report)
}

fn ensure_gitignore_wpmmcc(root: &Path, report: &mut GovernanceWriteReport) -> Result<(), PmError> {
    let gi = root.join(".gitignore");
    let needle = ".wpmmcc-dev/";
    if gi.is_file() {
        let raw = fs::read_to_string(&gi)?;
        if raw.lines().any(|l| {
            let t = l.trim();
            t == needle || t == ".wpmmcc-dev" || t == "**/.wpmmcc-dev/"
        }) {
            report.skipped.push(".gitignore".into());
        } else {
            let mut out = raw;
            if !out.ends_with('\n') {
                out.push('\n');
            }
            out.push_str("\n# wpmmcc-dev local state\n.wpmmcc-dev/\n");
            atomic_write_bytes(&gi, out.as_bytes())?;
            report.merged.push(".gitignore".into());
        }
    } else {
        atomic_write_bytes(
            &gi,
            b"# wpmmcc-dev local state\n.wpmmcc-dev/\n.env\n.env.*\n!.env.example\n",
        )?;
        report.created.push(".gitignore".into());
    }
    Ok(())
}

fn render_compose_ref_workspace_toml(profile: ProjectProfile, compose_rel: &str) -> String {
    let compose_file = serde_json::Value::String(compose_rel.to_string());
    format!(
        "schema_version = \"1.0\"\nprofile = \"{}\"\n\n\
         [[services]]\n\
         id = \"stack\"\n\
         label = \"Compose 栈（引用仓库原文件）\"\n\
         provider = \"docker-compose\"\n\
         workdir = \".\"\n\
         compose_file = {compose_file}\n",
        profile.as_str(),
    )
}

fn read_first_expose_port(dockerfile: &Path) -> Option<u32> {
    const MAX_DOCKERFILE_BYTES: u64 = 256 * 1024;
    use std::io::Read;
    let mut text = String::new();
    fs::File::open(dockerfile)
        .ok()?
        .take(MAX_DOCKERFILE_BYTES)
        .read_to_string(&mut text)
        .ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("expose") {
            continue;
        }
        let rest = trimmed.get(6..)?.trim();
        for token in rest.split_whitespace() {
            let port_part = token.split('/').next().unwrap_or(token);
            if let Ok(port) = port_part.parse::<u32>()
                && (1..=65535).contains(&port)
            {
                return Some(port);
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::atomic_write_bytes;

    struct Guard(PathBuf);
    impl Guard {
        fn new(label: &str) -> Self {
            let p = std::env::temp_dir()
                .join(format!("wpmmcc-ghscan-{label}-{}", Uuid::new_v4().simple()));
            fs::create_dir_all(&p).unwrap();
            Self(p)
        }
    }
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn compose_wins_over_dockerfile_in_base() {
        let g = Guard::new("compose-priority");
        atomic_write_bytes(g.0.join("docker-compose.yml").as_path(), b"services: {}\n").unwrap();
        atomic_write_bytes(
            g.0.join("Dockerfile").as_path(),
            b"FROM alpine\nEXPOSE 8080\n",
        )
        .unwrap();
        let rep = detect_workspace_layout(&g.0, "", None, None);
        assert_eq!(rep.suggested_pack, DetectionPack::Compose);
        assert_eq!(rep.compose_file.as_deref(), Some("docker-compose.yml"));
        assert!(rep.warnings.iter().any(|w| w.contains("Compose")));
    }

    #[test]
    fn nested_compose_is_candidate_only() {
        let g = Guard::new("nested");
        fs::create_dir_all(g.0.join("apps/backend/api")).unwrap();
        atomic_write_bytes(
            g.0.join("apps/backend/api/compose.yaml").as_path(),
            b"services: {}\n",
        )
        .unwrap();
        atomic_write_bytes(
            g.0.join("apps/backend/Dockerfile").as_path(),
            b"FROM alpine\nEXPOSE 3000\n",
        )
        .unwrap();
        let rep = detect_workspace_layout(&g.0, "apps/backend", None, None);
        assert_eq!(rep.suggested_pack, DetectionPack::Dockerfile);
        assert_eq!(rep.dockerfile.as_deref(), Some("apps/backend/Dockerfile"));
        assert_eq!(rep.suggested_port, Some(3000));
        assert!(
            rep.candidates
                .iter()
                .any(|c| c.kind == "compose" && c.path == "apps/backend/api/compose.yaml")
        );
    }

    #[tokio::test]
    async fn soft_scan_invalid_url_is_hard_error() {
        for url in [
            "not-a-url",
            "https://dummy:dummy@example.invalid/repo",
            "https://example.invalid/repo?query=dummy",
            "file:///tmp/repo",
        ] {
            let err = soft_scan_public_git(url, None, "", None).await.unwrap_err();
            assert!(matches!(err, PmError::InvalidParam(_)));
            assert!(!err.to_string().contains("dummy"));
        }
    }

    #[test]
    fn scan_rejects_base_outside_the_checkout() {
        let g = Guard::new("relative-base");
        for base in ["../other", "app/../../other", "/outer", "C:\\temp"] {
            let report = detect_workspace_layout(&g.0, base, None, None);
            assert!(!report.scan_ok);
            assert!(report.compose_file.is_none());
        }
    }

    #[cfg(unix)]
    #[test]
    fn scan_and_governance_do_not_follow_external_symlinks() {
        use std::os::unix::fs::symlink;
        let root = Guard::new("link-root");
        let other = Guard::new("link-target");
        fs::write(other.0.join("Dockerfile"), "EXPOSE 8050").unwrap();
        symlink(&other.0, root.0.join("nested")).unwrap();
        symlink(other.0.join("Dockerfile"), root.0.join("Dockerfile")).unwrap();
        symlink(&other.0, root.0.join("standards")).unwrap();
        assert!(!detect_workspace_layout(&root.0, "nested", None, None).scan_ok);
        let report = detect_workspace_layout(&root.0, "", None, None);
        assert!(report.candidates.is_empty() && report.dockerfile.is_none());
        assert!(
            ensure_missing_governance_files(&root.0, "Demo", ProjectProfile::Web, &report).is_err()
        );
        assert!(!other.0.join("constitution.md").exists());
    }

    #[test]
    fn governance_writes_only_when_missing_and_merges_agents() {
        let g = Guard::new("gov");
        atomic_write_bytes(g.0.join("AGENTS.md").as_path(), b"# Upstream Agents\n").unwrap();
        atomic_write_bytes(
            g.0.join("docker-compose.yml").as_path(),
            b"services:\n  web:\n    image: nginx:1.27\n",
        )
        .unwrap();
        let det = detect_workspace_layout(&g.0, "", None, None);
        let rep = ensure_missing_governance_files(&g.0, "Demo", ProjectProfile::Web, &det).unwrap();
        assert!(rep.created.iter().any(|p| p == "wpmmcc.json"));
        let project: WpmmccProject =
            serde_json::from_slice(&fs::read(g.0.join("wpmmcc.json")).unwrap()).unwrap();
        assert_eq!(project.mode, ProjectMode::DevLocal);
        assert_eq!(project.code_baseline.unwrap().source, "github_import");
        assert!(rep.created.iter().any(|p| p == "workspace.toml"));
        assert!(rep.merged.iter().any(|p| p == "AGENTS.md"));
        let agents = fs::read_to_string(g.0.join("AGENTS.md")).unwrap();
        assert!(agents.contains("# Upstream Agents"));
        assert!(agents.contains(AGENTS_BEGIN));
        let ws = fs::read_to_string(g.0.join("workspace.toml")).unwrap();
        assert!(ws.contains("compose_file = \"docker-compose.yml\""));
        let gi = fs::read_to_string(g.0.join(".gitignore")).unwrap();
        assert!(gi.contains(".wpmmcc-dev/"));

        let rep2 =
            ensure_missing_governance_files(&g.0, "Demo", ProjectProfile::Web, &det).unwrap();
        assert!(rep2.skipped.iter().any(|p| p == "wpmmcc.json"));
        assert!(rep2.skipped.iter().any(|p| p == "AGENTS.md"));
    }
}
