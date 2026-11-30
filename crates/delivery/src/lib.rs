//! 5-check offline release preflight gate and standard self-contained delivery bundler (DOC-09).

pub mod deploy_trigger;

use std::collections::BTreeMap;
use std::fs::{self, File};
use std::path::Path;
use std::sync::OnceLock;

use chrono::Utc;
use flate2::Compression;
use flate2::write::GzEncoder;
use regex::Regex;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;
use wpmmcc_protocol::{PreflightFinding, ReleasePreflightReport, WpmmccProject};

const SKIP_DIRS: &[&str] = &[
    ".git",
    ".wpmmcc-dev",
    "node_modules",
    "target",
    ".venv",
    "__pycache__",
    "releases",
    "dist",
];

/// Run the 5 offline safety checks before producing a production delivery bundle.
pub fn run_release_preflight(project_root: &Path) -> ReleasePreflightReport {
    let mut findings = Vec::new();
    scan_dir(project_root, project_root, &mut findings);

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

    let plan = detect_deployment_plan(project_root, project)?;
    let env_vars = scan_required_env_vars(project_root);

    let release_dir = project_root.join("releases").join(format!("v{clean_ver}"));
    if release_dir.exists() {
        let _ = fs::remove_dir_all(&release_dir);
    }
    let deploy_dir = release_dir.join("deploy");
    let app_dir = release_dir.join("app");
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
        fs::copy(&env_example_src, release_dir.join(".env.prod.example"))
            .map_err(|e| e.to_string())?;
    } else {
        let env_example = render_env_prod_example(&env_vars);
        fs::write(release_dir.join(".env.prod.example"), env_example)
            .map_err(|e| e.to_string())?;
    }

    if let Some(ref dockerfile) = plan.dockerfile {
        fs::write(deploy_dir.join("Dockerfile"), dockerfile).map_err(|e| e.to_string())?;
    }
    fs::write(deploy_dir.join("docker-compose.prod.yml"), &plan.compose_prod)
        .map_err(|e| e.to_string())?;

    let caddy_src = project_root.join("deploy/Caddyfile");
    if caddy_src.is_file() {
        fs::copy(&caddy_src, deploy_dir.join("Caddyfile")).map_err(|e| e.to_string())?;
    }

    let deploy_md = render_deploy_md(project, clean_ver);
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
        "version": clean_ver,
        "profile": project.profile.as_str(),
        "runtime_kind": plan.runtime_kind,
        "created_at": Utc::now().to_rfc3339(),
        "required_env_keys": required_env_json,
        "deploy_entry": {
            "compose_file": "deploy/docker-compose.prod.yml",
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
        "release_dir": release_dir.to_string_lossy(),
        "manifest_sha256": manifest_sha,
        "runtime_kind": plan.runtime_kind,
        "preflight": preflight
    }))
}

/// Enforce release preflight, refresh `releases/v<version>/`, and pack it into a standalone
/// `releases/<project.slug>-v<version>-delivery.tar.gz` archive with SHA-256 checksum.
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

    let releases_root = project_root.join("releases");
    let release_dir = releases_root.join(format!("v{clean_ver}"));
    let archive_name = format!("{}-v{clean_ver}-delivery.tar.gz", project.slug);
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
            let rel = entry
                .path()
                .strip_prefix(&release_dir)
                .map_err(|e| e.to_string())?;
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            builder
                .append_path_with_name(entry.path(), &rel_posix)
                .map_err(|e| format!("写入交付归档条目 `{rel_posix}` 失败: {e}"))?;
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

    Ok(serde_json::json!({
        "version": clean_ver,
        "exported": true,
        "release_dir": release_dir.to_string_lossy(),
        "archive_path": archive_path.to_string_lossy(),
        "archive_bytes": archive_bytes,
        "sha256": sha256,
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
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            scan_dir(root, &path, findings);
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

fn copy_clean_app_tree(root: &Path, dir: &Path, out_app: &Path) -> Result<(), String> {
    let Ok(entries) = fs::read_dir(dir) else {
        return Ok(());
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        if path.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            let rel = path.strip_prefix(root).map_err(|e| e.to_string())?;
            fs::create_dir_all(out_app.join(rel)).map_err(|e| e.to_string())?;
            copy_clean_app_tree(root, &path, out_app)?;
        } else {
            if name == ".env" || (name.starts_with(".env.") && !name.ends_with(".example")) {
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

fn detect_deployment_plan(
    project_root: &Path,
    project: &WpmmccProject,
) -> Result<DeploymentPlan, String> {
    // 1. Existing `deploy/docker-compose.yml` -> preserve verbatim.
    let deploy_compose = project_root.join("deploy/docker-compose.yml");
    if deploy_compose.is_file() {
        let compose_raw = fs::read_to_string(&deploy_compose).map_err(|e| e.to_string())?;
        let existing_df = read_existing_dockerfile(project_root);
        return Ok(DeploymentPlan {
            runtime_kind: "existing-compose",
            dockerfile: existing_df,
            compose_prod: compose_raw,
            health_check_path: "/",
            include_dist_dir: false,
        });
    }

    // 2. Root `docker-compose.yml` / `compose.yml` / `compose.yaml` -> adapt for prod referencing ../.env.
    for candidate in ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"] {
        let path = project_root.join(candidate);
        if path.is_file() {
            let raw = fs::read_to_string(&path).map_err(|e| e.to_string())?;
            let adapted = adapt_root_compose_for_prod(&raw);
            let existing_df = read_existing_dockerfile(project_root);
            return Ok(DeploymentPlan {
                runtime_kind: "root-compose",
                dockerfile: existing_df,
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
            "../app",
            "../deploy/Dockerfile",
            8080,
            r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:${APP_PORT:-8080}/health >/dev/null 2>&1 || wget -qO- http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || curl -fsS http://127.0.0.1:${APP_PORT:-8080}/ >/dev/null 2>&1 || exit 1"]"#,
        );
        return Ok(DeploymentPlan {
            runtime_kind: "custom-dockerfile",
            dockerfile: Some(df),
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
            return Ok(build_node_plan(project, &pkg_path, subdir, &declared_runtimes));
        }
    }

    // 5. Python / FastAPI / HTTP service / Script (`pyproject.toml`, `requirements.txt`, or recognized `.py`).
    if let Some(plan) = detect_python_plan(project_root, project, &declared_runtimes) {
        return Ok(plan);
    }

    // 6. Rust binary (`Cargo.toml`).
    let cargo_toml = project_root.join("Cargo.toml");
    if cargo_toml.is_file() {
        return Ok(build_rust_plan(project, &cargo_toml));
    }

    // 7. Static HTML / Web (`index.html`, `public/index.html`, `web/index.html`, `dist/index.html`, etc.).
    for static_sub in ["", "public", "web", "dist", "apps/web", "apps/portal"] {
        let index_path = if static_sub.is_empty() {
            project_root.join("index.html")
        } else {
            project_root.join(static_sub).join("index.html")
        };
        if index_path.is_file() {
            return Ok(build_static_nginx_plan(project, static_sub));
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

fn adapt_root_compose_for_prod(raw: &str) -> String {
    if raw.contains("env_file:") {
        return raw.replace(".env.prod.example", "../.env");
    }
    let mut out = String::with_capacity(raw.len() + 128);
    let mut in_services = false;
    for line in raw.lines() {
        out.push_str(line);
        out.push('\n');
        let trimmed = line.trim();
        if trimmed == "services:" {
            in_services = true;
            continue;
        }
        if in_services && !line.starts_with(' ') && !trimmed.is_empty() && !trimmed.starts_with('#')
        {
            in_services = false;
            continue;
        }
        // Inject `env_file: - ../.env` directly under top-level service headers (2-space indented `name:`)
        if in_services
            && line.starts_with("  ")
            && !line.starts_with("   ")
            && trimmed.ends_with(':')
            && !trimmed.starts_with('#')
        {
            out.push_str("    env_file:\n      - ../.env\n");
        }
    }
    out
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
        "CMD [\"npm\", \"run\", \"preview\", \"--\", \"--host\", \"0.0.0.0\"]".to_string()
    } else {
        "CMD [\"npm\", \"start\"]".to_string()
    };

    let node_ver = declared_runtimes
        .get("node")
        .map(String::as_str)
        .unwrap_or("22");
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (node / {profile})\nFROM node:{node_ver}-alpine\nWORKDIR /app\nCOPY {copy_src} /app/\n{build_step}ENV NODE_ENV=production\nENV PORT=8080\nEXPOSE 8080\n{cmd_line}\n",
        profile = project.profile.as_str(),
    );

    let healthcheck = r#"["CMD-SHELL", "node -e \"fetch('http://127.0.0.1:' + (process.env.APP_PORT || process.env.PORT || '8080') + '/').then(r => process.exit(r.status < 500 ? 0 : 1)).catch(() => process.exit(1))\""]"#;
    let compose = render_compose_prod(project, "..", "deploy/Dockerfile", 8080, healthcheck);

    DeploymentPlan {
        runtime_kind: "node",
        dockerfile: Some(dockerfile),
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: false,
    }
}

fn detect_python_plan(
    project_root: &Path,
    project: &WpmmccProject,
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
        let asgi_target = match found_entry {
            Some("app.py") => "app:app",
            Some("src/main.py") => "src.main:app",
            Some("src/app.py") => "src.app:app",
            Some("api/server.py") => "api.server:app",
            _ => "main:app",
        };
        (
            format!(
                "CMD [\"sh\", \"-c\", \"uvicorn {asgi_target} --host 0.0.0.0 --port ${{APP_PORT:-8080}}\"]"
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
        "# Generated by wpmmcc-dev (python / {profile})\nFROM python:{python_ver}-slim\nWORKDIR /app\nCOPY app/ /app/\n{install_step}ENV PYTHONUNBUFFERED=1\nENV BIND_HOST=0.0.0.0\nENV PORT=8080\nEXPOSE 8080\n{cmd_line}\n",
        profile = project.profile.as_str(),
    );

    let healthcheck = if is_http {
        r#"["CMD-SHELL", "python3 -c \"import os, urllib.request; p = os.environ.get('APP_PORT', os.environ.get('PORT', '8080')); urllib.request.urlopen(f'http://127.0.0.1:{p}/', timeout=3)\""]"#.to_string()
    } else {
        let entry = found_entry.unwrap_or("main.py");
        format!(
            r#"["CMD-SHELL", "python3 -c \"import pathlib, sys; sys.exit(0 if pathlib.Path('/app/{entry}').is_file() else 1)\""]"#
        )
    };
    let compose = render_compose_prod(project, "..", "deploy/Dockerfile", 8080, &healthcheck);

    Some(DeploymentPlan {
        runtime_kind: if is_asgi { "python-asgi" } else { "python" },
        dockerfile: Some(dockerfile),
        compose_prod: compose,
        health_check_path: health_path,
        include_dist_dir: false,
    })
}

fn build_rust_plan(project: &WpmmccProject, cargo_toml: &Path) -> DeploymentPlan {
    let raw = fs::read_to_string(cargo_toml).unwrap_or_default();
    let bin_name = extract_cargo_pkg_name(&raw).unwrap_or_else(|| project.slug.clone());

    let dockerfile = format!(
        "# Generated by wpmmcc-dev (rust / {profile})\nFROM rust:1-slim AS builder\nWORKDIR /src\nCOPY app/ /src/\nRUN cargo build --release\n\nFROM debian:bookworm-slim\nWORKDIR /app\nCOPY --from=builder /src/target/release/{bin_name} /usr/local/bin/{bin_name}\nENV APP_ENV=production\nENV PORT=8080\nEXPOSE 8080\nCMD [\"/usr/local/bin/{bin_name}\"]\n",
        profile = project.profile.as_str(),
    );
    let healthcheck =
        r#"["CMD-SHELL", "bash -c 'exec 3<>/dev/tcp/127.0.0.1/${APP_PORT:-8080}' || exit 1"]"#;
    let compose = render_compose_prod(project, "..", "deploy/Dockerfile", 8080, healthcheck);

    DeploymentPlan {
        runtime_kind: "rust",
        dockerfile: Some(dockerfile),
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

fn build_static_nginx_plan(project: &WpmmccProject, static_sub: &str) -> DeploymentPlan {
    let copy_src = if static_sub.is_empty() {
        "app/".to_string()
    } else {
        format!("app/{static_sub}/")
    };
    let dockerfile = format!(
        "# Generated by wpmmcc-dev (static-nginx / {profile})\nFROM nginx:1.27-alpine\nCOPY {copy_src} /usr/share/nginx/html/\nEXPOSE 80\n",
        profile = project.profile.as_str(),
    );
    let healthcheck =
        r#"["CMD-SHELL", "wget -qO- http://127.0.0.1:80/ >/dev/null 2>&1 || exit 1"]"#;
    let compose = render_compose_prod(project, "..", "deploy/Dockerfile", 80, healthcheck);

    DeploymentPlan {
        runtime_kind: "static-nginx",
        dockerfile: Some(dockerfile),
        compose_prod: compose,
        health_check_path: "/",
        include_dist_dir: static_sub == "dist",
    }
}

fn render_compose_prod(
    project: &WpmmccProject,
    context: &str,
    dockerfile: &str,
    container_port: u16,
    healthcheck_test: &str,
) -> String {
    format!(
        "services:\n  {slug}:\n    build:\n      context: {context}\n      dockerfile: {dockerfile}\n    restart: unless-stopped\n    env_file:\n      - ../.env\n    ports:\n      - \"${{APP_PORT:-8080}}:{container_port}\"\n    healthcheck:\n      test: {healthcheck_test}\n      interval: 30s\n      timeout: 5s\n      retries: 3\n",
        slug = project.slug
    )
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
        if key.starts_with("WPMMCC_PORT_") || key == "WPMMCC_PORT" || key == "BIND_HOST" {
            return;
        }
        let secret = is_likely_secret_key(key);
        map.entry(key.to_string())
            .and_modify(|existing| {
                if existing.default_value.is_none() && !secret {
                    existing.default_value = default_val.clone();
                }
            })
            .or_insert_with(|| RequiredEnvVar {
                key: key.to_string(),
                default_value: if secret { None } else { default_val },
                secret,
            });
    };

    // 1. Existing `.env.prod.example` / `.env.example`
    for env_file in [".env.prod.example", ".env.example"] {
        if let Ok(raw) = fs::read_to_string(project_root.join(env_file)) {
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

    // 2. Compose files
    for compose_rel in [
        "deploy/docker-compose.yml",
        "docker-compose.yml",
        "docker-compose.yaml",
        "compose.yml",
        "compose.yaml",
    ] {
        if let Ok(raw) = fs::read_to_string(project_root.join(compose_rel)) {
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

    // 3. Project source files
    for entry in WalkDir::new(project_root).follow_links(false).into_iter().filter_entry(|e| {
        if e.depth() > 0 && e.file_type().is_dir() {
            let name = e.file_name().to_string_lossy();
            !SKIP_DIRS.contains(&name.as_ref())
        } else {
            true
        }
    }) {
        let Ok(entry) = entry else { continue };
        if !entry.file_type().is_file() {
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

fn render_deploy_md(project: &WpmmccProject, version: &str) -> String {
    format!(
        "# {name} (v{version}) 部署与运行指南\n\n## 1. 服务器最低要求\n- CPU：1 核及以上；内存：1 GB 及以上；开放端口：80 / 443 / 8080。\n\n## 2. 上线前准备清单\n- 复制 `.env.prod.example` 为 `.env`，按注释填入线上环境变量。\n\n## 3. 3 步快速启动指南（兼容 1Panel / 宝塔 / Coolify）\n1. 上传并解压本交付包；\n2. 在面板「编排/Compose」中导入 `deploy/docker-compose.prod.yml`；\n3. 点击启动服务。\n\n## 4. 首次运行验证方法\n- 访问线上地址 `/health`，返回 HTTP 200 即表示运行正常。\n\n## 5. 数据备份与版本回滚\n- 升级前备份 `.env` 与挂载数据目录；回滚时切换回上一版本镜像即可。\n\n## 6. 常见报错速查\n- 端口被占用：修改 `.env` 中的 `APP_PORT` 后重启编排。\n",
        name = project.name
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
        fs::write(
            dir.join("wp-content/themes/wpmmcc-starter/index.php"),
            "<?php echo 'hello';\n",
        )
        .unwrap();
        let custom_compose = "services:\n  wordpress:\n    image: docker.io/library/wordpress:php8.3-apache\n    restart: unless-stopped\n  mariadb:\n    image: docker.io/library/mariadb:11\n    restart: unless-stopped\n";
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
                .ends_with("shop-web-v2.1.0-delivery.tar.gz")
        );

        let file = File::open(&archive_path).unwrap();
        let mut archive = tar::Archive::new(GzDecoder::new(file));
        let mut entries = std::collections::BTreeMap::new();
        for entry in archive.entries().unwrap() {
            let mut e = entry.unwrap();
            let path = e.path().unwrap().to_string_lossy().to_string();
            let mut body = String::new();
            let _ = e.read_to_string(&mut body);
            entries.insert(path, body);
        }

        assert_eq!(
            entries.get("deploy/docker-compose.prod.yml").map(String::as_str),
            Some(custom_compose)
        );
        assert_eq!(
            entries.get("deploy/Caddyfile").map(String::as_str),
            Some(custom_caddy)
        );
        assert_eq!(
            entries.get(".env.prod.example").map(String::as_str),
            Some(custom_env)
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

        // 4. Root docker-compose.yml
        let rc_dir = temp_dir("root-compose");
        fs::write(
            rc_dir.join("docker-compose.yml"),
            "services:\n  api:\n    image: nginx:1.27-alpine\n    environment:\n      API_TOKEN: ${API_TOKEN:?missing}\n",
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
}
