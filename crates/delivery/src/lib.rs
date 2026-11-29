//! 5-check offline release preflight gate and standard self-contained delivery bundler (DOC-09).

pub mod deploy_trigger;

use std::fs;
use std::path::Path;
use std::sync::OnceLock;

use chrono::Utc;
use regex::Regex;
use sha2::{Digest, Sha256};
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

    let release_dir = project_root.join("releases").join(format!("v{clean_ver}"));
    let deploy_dir = release_dir.join("deploy");
    let app_dir = release_dir.join("app");
    fs::create_dir_all(&deploy_dir).map_err(|e| e.to_string())?;
    fs::create_dir_all(&app_dir).map_err(|e| e.to_string())?;

    copy_clean_app_tree(project_root, project_root, &app_dir)?;

    let env_example = "# 生产环境变量模板（请填写真实值后部署，绝勿提交到 Git）\nAPP_ENV=production\nAPP_PORT=8080\n";
    let dockerfile = render_dockerfile(project);
    let compose = render_compose_prod(project);
    let deploy_md = render_deploy_md(project, clean_ver);

    fs::write(release_dir.join(".env.prod.example"), env_example).map_err(|e| e.to_string())?;
    fs::write(deploy_dir.join("Dockerfile"), dockerfile).map_err(|e| e.to_string())?;
    fs::write(deploy_dir.join("docker-compose.prod.yml"), compose).map_err(|e| e.to_string())?;
    fs::write(release_dir.join("DEPLOY.md"), deploy_md).map_err(|e| e.to_string())?;

    let manifest = serde_json::json!({
        "schema_version": "1.0",
        "project_id": project.project_id,
        "project_slug": project.slug,
        "version": clean_ver,
        "profile": project.profile.as_str(),
        "created_at": Utc::now().to_rfc3339(),
        "required_env_keys": [
            { "key": "APP_ENV", "secret": false },
            { "key": "APP_PORT", "secret": false }
        ],
        "deploy_entry": {
            "compose_file": "deploy/docker-compose.prod.yml",
            "health_check_path": "/health",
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
        "preflight": preflight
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

fn render_dockerfile(project: &WpmmccProject) -> String {
    format!(
        "# Generated by wpmmcc-dev ({profile})\nFROM alpine:3.20\nWORKDIR /app\nCOPY ../app /app\nCMD [\"sh\", \"-c\", \"echo {slug} running\"]\n",
        profile = project.profile.as_str(),
        slug = project.slug
    )
}

fn render_compose_prod(project: &WpmmccProject) -> String {
    format!(
        "services:\n  {slug}:\n    build:\n      context: ..\n      dockerfile: deploy/Dockerfile\n    restart: unless-stopped\n    env_file:\n      - ../.env.prod.example\n    ports:\n      - \"${{APP_PORT:-8080}}:8080\"\n    healthcheck:\n      test: [\"CMD\", \"true\"]\n      interval: 30s\n      timeout: 5s\n      retries: 3\n",
        slug = project.slug
    )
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
}
