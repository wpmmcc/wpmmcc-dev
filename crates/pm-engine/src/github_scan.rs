//! Public GitHub / Git Soft Scan (Coolify Smart Scan–aligned, W3).
//!
//! Clone failures and empty detections never panic the caller — they surface on
//! `DetectionReport.errors` / `warnings` so project creation can continue (Q13).

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

use uuid::Uuid;
use wpmmcc_protocol::{
    DetectionCandidate, DetectionPack, DetectionReport, ProjectProfile,
};

use crate::{
    PmError, atomic_write_bytes, render_agents_md, render_constitution_md,
    render_default_workspace_toml, slugify_name,
};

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
    let mut warnings = Vec::new();
    let mut errors = Vec::new();
    let base = normalize_base_dir(base_dir);
    let scan_root = if base.is_empty() {
        root.to_path_buf()
    } else {
        root.join(&base)
    };

    if !scan_root.is_dir() {
        errors.push(format!("基目录不存在: {}", scan_root.display()));
        return DetectionReport {
            repo_url: repo_url.map(str::to_string),
            branch: branch.map(str::to_string),
            base_dir: base,
            clone_ok: repo_url.is_none(),
            scan_ok: false,
            suggested_pack: DetectionPack::None,
            compose_file: None,
            dockerfile: None,
            candidates: vec![],
            env_templates: vec![],
            suggested_port: None,
            warnings,
            errors,
        };
    }

    let mut compose_base: Vec<String> = Vec::new();
    let mut dockerfile_base: Vec<String> = Vec::new();
    let mut compose_nested: Vec<String> = Vec::new();
    let mut dockerfile_nested: Vec<String> = Vec::new();
    let mut env_templates: Vec<String> = Vec::new();

    // Base directory direct children
    if let Ok(entries) = fs::read_dir(&scan_root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            let rel = join_rel(&base, &name);
            if entry.path().is_file() {
                if is_compose_filename(&name) {
                    compose_base.push(rel);
                } else if is_dockerfile_filename(&name) {
                    dockerfile_base.push(rel);
                } else if is_env_template_filename(&name) {
                    env_templates.push(rel);
                }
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

    let (suggested_pack, compose_file, dockerfile) =
        if let Some(c) = compose_base.first().cloned() {
            (DetectionPack::Compose, Some(c), dockerfile_base.first().cloned())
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

    if suggested_pack == DetectionPack::Compose && dockerfile_base.first().is_some() {
        warnings.push(
            "基目录同时存在 Compose 与 Dockerfile：按 Coolify 规则优先建议 Compose".to_string(),
        );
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
        errors,
    }
}

/// Shallow-clone a public Git URL into a temp dir (or `dest_dir`) and soft-scan.
/// Clone failure → `clone_ok=false` with errors; never returns `Err` for soft-fail paths
/// except invalid URL / git binary missing that make the attempt impossible to start meaningfully.
pub fn soft_scan_public_git(
    repo_url: &str,
    branch: Option<&str>,
    base_dir: &str,
    dest_dir: Option<&Path>,
) -> Result<DetectionReport, PmError> {
    let url = repo_url.trim();
    if url.is_empty() {
        return Err(PmError::InvalidParam("仓库 URL 不能为空".to_string()));
    }
    if !(url.starts_with("https://") || url.starts_with("http://") || url.starts_with("git@")) {
        return Err(PmError::InvalidParam(
            "仅支持 http(s) 或 git@ 形式的公开仓 URL（本波次）".to_string(),
        ));
    }

    let owned_tmp;
    let clone_root = if let Some(d) = dest_dir {
        fs::create_dir_all(d)?;
        d.to_path_buf()
    } else {
        owned_tmp = std::env::temp_dir().join(format!(
            "wpmmcc-gh-scan-{}-{}",
            Uuid::new_v4().simple(),
            std::process::id()
        ));
        fs::create_dir_all(&owned_tmp)?;
        owned_tmp.clone()
    };

    let mut cmd = Command::new("git");
    cmd.arg("clone")
        .arg("--depth")
        .arg("1")
        .arg("--single-branch");
    if let Some(b) = branch.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("--branch").arg(b);
    }
    cmd.arg(url).arg(&clone_root);

    let output = cmd.output().map_err(|e| {
        PmError::CommandFailed(format!("无法执行 git clone（请安装 Git）: {e}"))
    })?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let report = DetectionReport {
            repo_url: Some(url.to_string()),
            branch: branch.map(str::to_string),
            base_dir: normalize_base_dir(base_dir),
            clone_ok: false,
            scan_ok: false,
            suggested_pack: DetectionPack::None,
            compose_file: None,
            dockerfile: None,
            candidates: vec![],
            env_templates: vec![],
            suggested_port: None,
            warnings: vec!["clone 失败不阻断建项（Q13）".to_string()],
            errors: vec![format!("git clone 失败: {}", stderr.trim())],
        };
        if dest_dir.is_none() {
            let _ = fs::remove_dir_all(&clone_root);
        }
        return Ok(report);
    }

    let mut report = detect_workspace_layout(&clone_root, base_dir, Some(url), branch);
    report.clone_ok = true;
    if dest_dir.is_none() {
        let _ = fs::remove_dir_all(&clone_root);
    }
    Ok(report)
}

fn normalize_base_dir(raw: &str) -> String {
    raw.trim()
        .trim_start_matches("./")
        .trim_matches('/')
        .replace('\\', "/")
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
    COMPOSE_BASE_NAMES.iter().any(|n| *n == lower.as_str())
}

fn is_dockerfile_filename(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower == "dockerfile" || lower.starts_with("dockerfile.")
}

fn is_env_template_filename(name: &str) -> bool {
    ENV_TEMPLATE_NAMES.iter().any(|n| *n == name)
}

fn walk_nested(
    dir: &Path,
    base: &str,
    depth: usize,
    max_depth: usize,
    compose_nested: &mut Vec<String>,
    dockerfile_nested: &mut Vec<String>,
    env_templates: &mut Vec<String>,
) {
    walk_nested_with_prefix(
        dir,
        "",
        depth,
        max_depth,
        compose_nested,
        dockerfile_nested,
        env_templates,
        base,
    );
}

fn walk_nested_with_prefix(
    dir: &Path,
    prefix: &str,
    depth: usize,
    max_depth: usize,
    compose_nested: &mut Vec<String>,
    dockerfile_nested: &mut Vec<String>,
    env_templates: &mut Vec<String>,
    base: &str,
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
        let path = entry.path();
        let child_prefix = if prefix.is_empty() {
            name.clone()
        } else {
            format!("{prefix}/{name}")
        };
        let rel = join_rel(base, &child_prefix);
        if path.is_dir() {
            walk_nested_with_prefix(
                &path,
                &child_prefix,
                depth + 1,
                max_depth,
                compose_nested,
                dockerfile_nested,
                env_templates,
                base,
            );
        } else if path.is_file() {
            // Skip files already counted as base-dir direct children (prefix has no slash)
            let is_base_file = !child_prefix.contains('/');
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
    let mut report = GovernanceWriteReport::default();
    let slug = slugify_name(project_name);

    // .gitignore — append .wpmmcc-dev/ if missing
    ensure_gitignore_wpmmcc(root, &mut report)?;

    // wpmmcc.json — only if missing
    let wpmmcc_path = root.join("wpmmcc.json");
    if wpmmcc_path.is_file() {
        report.skipped.push("wpmmcc.json".into());
    } else {
        let project = serde_json::json!({
            "schema_version": "1.0",
            "project_id": format!("proj_{}", &Uuid::new_v4().simple().to_string()[..12]),
            "name": project_name,
            "slug": slug,
            "profile": profile,
            "mode": "local",
            "spec_frozen": false,
        });
        atomic_write_bytes(&wpmmcc_path, serde_json::to_vec_pretty(&project)?.as_slice())?;
        report.created.push("wpmmcc.json".into());
    }

    // workspace.toml — missing only; prefer compose reference
    let ws_path = root.join("workspace.toml");
    if ws_path.is_file() {
        report.skipped.push("workspace.toml".into());
    } else {
        let body = if let Some(compose) = detection.compose_file.as_deref() {
            render_compose_ref_workspace_toml(profile, compose, detection.suggested_port)
        } else {
            render_default_workspace_toml(profile, &slug)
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
            render_agents_md(
                project_name,
                profile,
                Some("由 GitHub Soft Scan 创建"),
            )
            .as_bytes(),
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
    report.created.push(".wpmmcc-dev/detection-report.json".into());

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

fn render_compose_ref_workspace_toml(
    profile: ProjectProfile,
    compose_rel: &str,
    port: Option<u32>,
) -> String {
    let port_line = port
        .map(|p| format!("port = {p}\n"))
        .unwrap_or_default();
    format!(
        "schema_version = \"1.0\"\nprofile = \"{}\"\n\n\
         [[services]]\n\
         id = \"stack\"\n\
         label = \"Compose 栈（引用仓库原文件）\"\n\
         provider = \"docker-compose\"\n\
         workdir = \".\"\n\
         compose_file = \"{compose_rel}\"\n\
         {port_line}",
        profile.as_str(),
    )
}

fn read_first_expose_port(dockerfile: &Path) -> Option<u32> {
    let text = fs::read_to_string(dockerfile).ok()?;
    for line in text.lines() {
        let trimmed = line.trim();
        let lower = trimmed.to_ascii_lowercase();
        if !lower.starts_with("expose") {
            continue;
        }
        let rest = trimmed.get(6..)?.trim();
        for token in rest.split_whitespace() {
            let port_part = token.split('/').next().unwrap_or(token);
            if let Ok(port) = port_part.parse::<u32>() {
                if (1..=65535).contains(&port) {
                    return Some(port);
                }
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
            let p = std::env::temp_dir().join(format!(
                "wpmmcc-ghscan-{label}-{}",
                Uuid::new_v4().simple()
            ));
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
        atomic_write_bytes(g.0.join("Dockerfile").as_path(), b"FROM alpine\nEXPOSE 8080\n").unwrap();
        let rep = detect_workspace_layout(&g.0, "", None, None);
        assert_eq!(rep.suggested_pack, DetectionPack::Compose);
        assert_eq!(rep.compose_file.as_deref(), Some("docker-compose.yml"));
        assert!(rep.warnings.iter().any(|w| w.contains("Compose")));
    }

    #[test]
    fn nested_compose_is_candidate_only() {
        let g = Guard::new("nested");
        fs::create_dir_all(g.0.join("apps/api")).unwrap();
        atomic_write_bytes(
            g.0.join("apps/api/compose.yaml").as_path(),
            b"services: {}\n",
        )
        .unwrap();
        atomic_write_bytes(g.0.join("Dockerfile").as_path(), b"FROM alpine\nEXPOSE 3000\n").unwrap();
        let rep = detect_workspace_layout(&g.0, "", None, None);
        assert_eq!(rep.suggested_pack, DetectionPack::Dockerfile);
        assert_eq!(rep.suggested_port, Some(3000));
        assert!(
            rep.candidates
                .iter()
                .any(|c| c.kind == "compose" && c.path == "apps/api/compose.yaml")
        );
    }

    #[test]
    fn soft_scan_invalid_url_is_hard_error() {
        let err = soft_scan_public_git("not-a-url", None, "", None).unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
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
        let rep =
            ensure_missing_governance_files(&g.0, "Demo", ProjectProfile::Web, &det).unwrap();
        assert!(rep.created.iter().any(|p| p == "wpmmcc.json"));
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
