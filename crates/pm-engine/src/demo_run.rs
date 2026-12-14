//! T06: temporary official-template demo runs under profile data dir.
//!
//! Layout: `<profile.data_dir>/demos/<demo_run_id>/` with `demo-run.json` + instantiated
//! workspace. Demos are **not** formal projects (no index reindex). Stop/clean only deletes
//! that `demo_run_id` tree. Promote re-instantiates to a user path separately.
//!
//! Live env (prepare/up) and compose teardown are driven by CommandBus against the demo
//! workspace with a demo-scoped `env_project_id` / port lease namespace so demos never
//! collide with formal projects.

use std::fs;
use std::path::{Path, PathBuf};

use chrono::Utc;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::demo_packages::{demo_package, is_demo_eligible_official_template, DemoPackageSpec};
use crate::official_templates::instantiate_official_template_with_options;
use crate::third_party_one_click::assert_one_click_template_allowed;
use crate::{atomic_write_json, PmError};
use wpmmcc_protocol::TemplateImportReport;

pub const DEMO_RUN_SCHEMA_VERSION: u32 = 1;
pub const DEMO_RUN_META_FILE: &str = "demo-run.json";
pub const DEMO_WORKSPACE_DIR: &str = "workspace";

pub const DEMO_STATUS_PREPARED: &str = "prepared";
pub const DEMO_STATUS_STARTING: &str = "starting";
pub const DEMO_STATUS_READY: &str = "ready";
pub const DEMO_STATUS_FAILED: &str = "failed";
pub const DEMO_STATUS_BLOCKED: &str = "blocked";
pub const DEMO_STATUS_STOPPED: &str = "stopped";

/// Opt-in CI/lightweight path: allocate ports + synthetic loopback URL without spawning.
///
/// Enabled when `WPMMCC_DEMO_FAKE_ENV=1` **or** profile `data_dir/.wpmmcc-demo-fake-env` exists
/// (tests use the sentinel file because workspace forbids `unsafe` `env::set_var`).
pub fn demo_fake_env_enabled() -> bool {
    matches!(
        std::env::var("WPMMCC_DEMO_FAKE_ENV").as_deref(),
        Ok("1") | Ok("true") | Ok("TRUE") | Ok("yes")
    )
}

pub const DEMO_FAKE_ENV_SENTINEL: &str = ".wpmmcc-demo-fake-env";

pub fn demo_fake_env_enabled_for(data_dir: &Path) -> bool {
    demo_fake_env_enabled() || data_dir.join(DEMO_FAKE_ENV_SENTINEL).is_file()
}

/// Test/CI sentinel: force docker-required demos to `blocked` with a stable engine detail
/// (exercises recovery CTA without depending on a live daemon).
///
/// Checked only when fake-env is **not** enabled. File: `data_dir/.wpmmcc-demo-force-docker-blocked`.
pub const DEMO_FORCE_DOCKER_BLOCKED_SENTINEL: &str = ".wpmmcc-demo-force-docker-blocked";

pub fn demo_force_docker_blocked_for(data_dir: &Path) -> bool {
    data_dir.join(DEMO_FORCE_DOCKER_BLOCKED_SENTINEL).is_file()
}

/// Persisted demo-run metadata (fail-closed load; never treated as a project index row).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoRunRecord {
    pub schema_version: u32,
    pub demo_run_id: String,
    pub template_id: String,
    pub template_version: String,
    pub created_at: String,
    pub compose_project_name: String,
    /// EnvContext.project_id used for compose slug `wpmmcc-{env_project_id}` (matches compose_project_name).
    #[serde(default)]
    pub env_project_id: String,
    pub workspace_rel: String,
    pub status: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_detail: Option<String>,
    pub interactive_ready_path: String,
    pub requires_docker: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub preview_url: Option<String>,
}

/// Result of creating an isolated demo workspace.
#[derive(Debug, Clone)]
pub struct DemoRunCreateResult {
    pub record: DemoRunRecord,
    pub demo_root: PathBuf,
    pub workspace_dir: PathBuf,
    pub import: TemplateImportReport,
}

/// Result of stopping / optionally purging a demo run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DemoRunStopResult {
    pub demo_run_id: String,
    pub stopped: bool,
    pub purged: bool,
    pub demo_root: String,
    pub compose_project_name: String,
}

/// Result of promoting (re-instantiate) to a formal project destination.
#[derive(Debug, Clone)]
pub struct DemoRunPromoteResult {
    pub demo_run_id: String,
    pub template_id: String,
    pub import: TemplateImportReport,
    pub note: String,
}

pub fn demos_root(data_dir: &Path) -> PathBuf {
    data_dir.join("demos")
}

/// List demo-run records under `data_dir/demos/` (best-effort; skips corrupt entries).
pub fn list_demo_runs(data_dir: &Path) -> Vec<DemoRunRecord> {
    let root = demos_root(data_dir);
    let Ok(entries) = fs::read_dir(&root) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for entry in entries.flatten() {
        if !entry.path().is_dir() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_string) else {
            continue;
        };
        if let Ok(rec) = load_demo_run(data_dir, &name) {
            out.push(rec);
        }
    }
    out.sort_by(|a, b| a.demo_run_id.cmp(&b.demo_run_id));
    out
}

pub fn demo_run_dir(data_dir: &Path, demo_run_id: &str) -> Result<PathBuf, PmError> {
    let id = validate_demo_run_id(demo_run_id)?;
    Ok(demos_root(data_dir).join(id))
}

pub fn compose_project_name_for(demo_run_id: &str) -> String {
    // Docker Compose project names: [a-z0-9_-], keep stable and scoped to this demo only.
    let sanitized: String = demo_run_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect();
    format!("wpmmcc-demo-{sanitized}")
}

/// `EnvContext.project_id` such that compose slug `wpmmcc-{id}` equals [`compose_project_name_for`].
pub fn env_project_id_for(demo_run_id: &str) -> String {
    let compose = compose_project_name_for(demo_run_id);
    compose
        .strip_prefix("wpmmcc-")
        .unwrap_or(&compose)
        .to_string()
}

/// Port-lease namespace isolated from formal `project_id` leases.
pub fn lease_namespace_for(demo_run_id: &str) -> String {
    format!("demo::{}", demo_run_id.trim())
}

pub fn new_demo_run_id() -> String {
    format!("demo_{}", Uuid::new_v4().simple())
}

pub fn validate_demo_run_id(raw: &str) -> Result<String, PmError> {
    let id = raw.trim();
    if id.is_empty() || id.len() > 96 {
        return Err(PmError::InvalidParam(
            "demo_run_id 无效：长度必须在 1..=96".into(),
        ));
    }
    if id.contains("..") || id.contains('/') || id.contains('\\') || id.starts_with('.') {
        return Err(PmError::SecurityBlocked(
            "demo_run_id 含非法路径片段，已拒绝".into(),
        ));
    }
    if !id
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        return Err(PmError::InvalidParam(
            "demo_run_id 仅允许 ASCII 字母数字、下划线与连字符".into(),
        ));
    }
    if !id.starts_with("demo_") {
        return Err(PmError::InvalidParam(
            "demo_run_id 必须以 demo_ 前缀开头".into(),
        ));
    }
    Ok(id.to_string())
}

fn require_demo_eligible(template_id: &str) -> Result<&'static DemoPackageSpec, PmError> {
    let tid = template_id.trim();
    if tid.is_empty() {
        return Err(PmError::InvalidParam("template_id 不能为空".into()));
    }
    // T13: third-party / non-demo one-click stays closed until H01–H04 public switch.
    // Official demo whitelist still passes via assert_one_click_template_allowed.
    assert_one_click_template_allowed(tid)?;
    if !is_demo_eligible_official_template(tid) {
        // Reachable only if THIRD_PARTY_ONE_CLICK_PUBLIC_ENABLED is flipped without
        // expanding demo_packages — still refuse demo.run for non-whitelist ids.
        return Err(PmError::SecurityBlocked(format!(
            "模板 `{tid}` 不在首批官方演示白名单内；T06 仅允许 demo_packages 登记的模板"
        )));
    }
    demo_package(tid).ok_or_else(|| {
        PmError::SecurityBlocked(format!("模板 `{tid}` 未通过演示资格校验"))
    })
}

fn meta_path(demo_root: &Path) -> PathBuf {
    demo_root.join(DEMO_RUN_META_FILE)
}

pub fn load_demo_run(data_dir: &Path, demo_run_id: &str) -> Result<DemoRunRecord, PmError> {
    let root = demo_run_dir(data_dir, demo_run_id)?;
    let path = meta_path(&root);
    if !path.is_file() {
        return Err(PmError::NotFound(format!(
            "演示运行 `{demo_run_id}` 不存在"
        )));
    }
    let raw = fs::read_to_string(&path)?;
    let mut record: DemoRunRecord = serde_json::from_str(&raw)?;
    if record.schema_version > DEMO_RUN_SCHEMA_VERSION {
        return Err(PmError::InvalidParam(format!(
            "demo-run.json schema_version={} 高于支持的 {DEMO_RUN_SCHEMA_VERSION}（fail-closed）",
            record.schema_version
        )));
    }
    if record.demo_run_id != validate_demo_run_id(demo_run_id)? {
        return Err(PmError::SecurityBlocked(
            "demo-run.json 中的 demo_run_id 与路径不一致".into(),
        ));
    }
    if record.env_project_id.trim().is_empty() {
        record.env_project_id = env_project_id_for(&record.demo_run_id);
    }
    Ok(record)
}

fn write_demo_run(demo_root: &Path, record: &DemoRunRecord) -> Result<(), PmError> {
    fs::create_dir_all(demo_root)?;
    atomic_write_json(&meta_path(demo_root), record)
}

/// Persist updated status / preview fields for an existing demo run.
pub fn update_demo_run_record(data_dir: &Path, record: &DemoRunRecord) -> Result<(), PmError> {
    let root = demo_run_dir(data_dir, &record.demo_run_id)?;
    if !root.exists() {
        return Err(PmError::NotFound(format!(
            "演示运行 `{}` 不存在",
            record.demo_run_id
        )));
    }
    write_demo_run(&root, record)
}

/// Build a loopback preview URL from an interpolated health_url or allocated port.
pub fn loopback_preview_url(
    health_url: Option<&str>,
    port: Option<u32>,
    interactive_ready_path: &str,
) -> Option<String> {
    let path = {
        let p = interactive_ready_path.trim();
        if p.is_empty() {
            "/".to_string()
        } else if p.starts_with('/') {
            p.to_string()
        } else {
            format!("/{p}")
        }
    };

    if let Some(raw) = health_url.map(str::trim).filter(|s| !s.is_empty())
        && let Some(origin) = loopback_http_origin(raw)
    {
        return Some(format!("{origin}{path}"));
        // Non-loopback health_url: fall through to port-based loopback.
    }

    port.filter(|&p| p > 0)
        .map(|p| format!("http://127.0.0.1:{p}{path}"))
}

/// Extract `http(s)://127.0.0.1|localhost|::1[:port]` origin from a health URL.
fn loopback_http_origin(raw: &str) -> Option<String> {
    let lower = raw.to_ascii_lowercase();
    let (scheme, rest) = lower
        .strip_prefix("http://")
        .map(|r| ("http", r))
        .or_else(|| lower.strip_prefix("https://").map(|r| ("https", r)))?;
    let hostport = rest.split('/').next().unwrap_or("").split('?').next().unwrap_or("");
    if hostport.is_empty() {
        return None;
    }
    let host = if let Some(h) = hostport.strip_prefix('[') {
        h.split(']').next().unwrap_or("")
    } else {
        hostport.split(':').next().unwrap_or(hostport)
    };
    let is_loopback = matches!(host, "127.0.0.1" | "localhost" | "::1");
    if !is_loopback {
        return None;
    }
    // Preserve original host:port casing/port from the input (slice by same length prefix).
    let original_rest = raw.get(scheme.len() + 3..)?;
    let original_hostport = original_rest
        .split('/')
        .next()
        .unwrap_or("")
        .split('?')
        .next()
        .unwrap_or("");
    Some(format!("{scheme}://{original_hostport}"))
}

/// Create a new isolated demo run under `data_dir/demos/<id>/` (no project index).
pub fn create_demo_run(
    data_dir: &Path,
    template_id: &str,
) -> Result<DemoRunCreateResult, PmError> {
    let pkg = require_demo_eligible(template_id)?;
    let demo_run_id = new_demo_run_id();
    let demo_root = demos_root(data_dir).join(&demo_run_id);
    if demo_root.exists() {
        return Err(PmError::CommandFailed(format!(
            "演示目录已存在（碰撞）: {}",
            demo_root.display()
        )));
    }
    let workspace_dir = demo_root.join(DEMO_WORKSPACE_DIR);
    fs::create_dir_all(&workspace_dir)?;

    let display_name = format!("Demo · {}", pkg.template_id);
    let import = match instantiate_official_template_with_options(
        pkg.template_id,
        &workspace_dir,
        &display_name,
        false,
    ) {
        Ok(rep) => rep,
        Err(e) => {
            let _ = fs::remove_dir_all(&demo_root);
            return Err(e);
        }
    };

    let record = DemoRunRecord {
        schema_version: DEMO_RUN_SCHEMA_VERSION,
        demo_run_id: demo_run_id.clone(),
        template_id: pkg.template_id.to_string(),
        template_version: pkg.version_pin.to_string(),
        created_at: Utc::now().to_rfc3339(),
        compose_project_name: compose_project_name_for(&demo_run_id),
        env_project_id: env_project_id_for(&demo_run_id),
        workspace_rel: DEMO_WORKSPACE_DIR.to_string(),
        status: DEMO_STATUS_PREPARED.to_string(),
        status_detail: None,
        interactive_ready_path: pkg.interactive_ready_path.to_string(),
        requires_docker: pkg.requires_docker,
        preview_url: None,
    };
    if let Err(e) = write_demo_run(&demo_root, &record) {
        let _ = fs::remove_dir_all(&demo_root);
        return Err(e);
    }

    Ok(DemoRunCreateResult {
        record,
        demo_root,
        workspace_dir,
        import,
    })
}

/// Stop (and optionally purge) only the given demo_run_id under demos/.
///
/// Caller must tear down live env (compose/process) for this demo before purge when possible.
pub fn stop_demo_run(
    data_dir: &Path,
    demo_run_id: &str,
    purge: bool,
) -> Result<DemoRunStopResult, PmError> {
    let id = validate_demo_run_id(demo_run_id)?;
    let root = demos_root(data_dir).join(&id);
    let demos = demos_root(data_dir);

    // Hard isolation: resolved path must stay under demos/.
    let canon_demos = fs::canonicalize(&demos).unwrap_or(demos.clone());
    if root.exists() {
        let canon_root = fs::canonicalize(&root).map_err(|e| {
            PmError::SecurityBlocked(format!("无法解析演示目录: {e}"))
        })?;
        if !canon_root.starts_with(&canon_demos) {
            return Err(PmError::SecurityBlocked(
                "拒绝清理：目标路径逃逸 demos/ 根目录".into(),
            ));
        }
    }

    let record = if meta_path(&root).is_file() {
        Some(load_demo_run(data_dir, &id)?)
    } else if root.exists() {
        None
    } else {
        return Err(PmError::NotFound(format!("演示运行 `{id}` 不存在")));
    };

    let compose_name = record
        .as_ref()
        .map(|r| r.compose_project_name.clone())
        .unwrap_or_else(|| compose_project_name_for(&id));

    if purge {
        if root.exists() {
            fs::remove_dir_all(&root)?;
        }
        Ok(DemoRunStopResult {
            demo_run_id: id,
            stopped: true,
            purged: true,
            demo_root: root.to_string_lossy().to_string(),
            compose_project_name: compose_name,
        })
    } else {
        if let Some(mut rec) = record {
            rec.status = DEMO_STATUS_STOPPED.to_string();
            rec.status_detail = Some("env down; workspace retained".into());
            rec.preview_url = None;
            write_demo_run(&root, &rec)?;
        }
        Ok(DemoRunStopResult {
            demo_run_id: id,
            stopped: true,
            purged: false,
            demo_root: root.to_string_lossy().to_string(),
            compose_project_name: compose_name,
        })
    }
}

/// Re-instantiate the demo's template into a formal project directory (no data migration).
pub fn promote_demo_run(
    data_dir: &Path,
    demo_run_id: &str,
    dest_dir: &Path,
    project_name: &str,
    overwrite: bool,
) -> Result<DemoRunPromoteResult, PmError> {
    let record = load_demo_run(data_dir, demo_run_id)?;
    let _pkg = require_demo_eligible(&record.template_id)?;
    let import = instantiate_official_template_with_options(
        &record.template_id,
        dest_dir,
        project_name,
        overwrite,
    )?;
    Ok(DemoRunPromoteResult {
        demo_run_id: record.demo_run_id,
        template_id: record.template_id,
        import,
        note: "正式项目为重新实例化，未迁移演示卷/端口/认证状态".into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::demo_packages::DEMO_PACKAGES;
    use std::env;
    use std::process::Command;
    use std::time::Instant;

    struct Guard(PathBuf);
    impl Drop for Guard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn temp_data_dir(tag: &str) -> (Guard, PathBuf) {
        let root = env::temp_dir().join(format!(
            "wpmmcc-t06-{}-{}",
            tag,
            Uuid::new_v4().simple()
        ));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        let data = root.join("profile-data");
        fs::create_dir_all(&data).unwrap();
        (Guard(root), data)
    }

    /// Q07 lightweight local prepare timing (instantiate only; optional docker compose config).
    /// Prints `Q07_PREPARE_MS` lines for evidence capture — does not claim full A02 TTI.
    #[test]
    fn q07_local_prepare_timing_both_demo_packages() {
        let docker_ok = Command::new("docker")
            .args(["info"])
            .output()
            .map(|o| o.status.success())
            .unwrap_or(false);
        for pkg in DEMO_PACKAGES {
            let (_g, data) = temp_data_dir(&format!("q07-{}", pkg.template_id));
            let t0 = Instant::now();
            let created = create_demo_run(&data, pkg.template_id).expect("create_demo_run");
            let prepare_ms = t0.elapsed().as_millis();
            eprintln!(
                "Q07_PREPARE_MS template={} create_demo_run_ms={} requires_docker={}",
                pkg.template_id, prepare_ms, pkg.requires_docker
            );

            let mut compose_config_ms: Option<u128> = None;
            if docker_ok {
                let compose_candidates = [
                    created.workspace_dir.join("deploy/docker-compose.yml"),
                    created.workspace_dir.join("docker-compose.yml"),
                    created.workspace_dir.join("compose.yml"),
                    created.workspace_dir.join("docker-compose.yaml"),
                    created.workspace_dir.join("compose.yaml"),
                ];
                if let Some(compose_file) = compose_candidates.into_iter().find(|p| p.is_file()) {
                    let t1 = Instant::now();
                    let out = Command::new("docker")
                        .args([
                            "compose",
                            "-f",
                            compose_file.to_str().unwrap_or(""),
                            "-p",
                            &created.record.compose_project_name,
                            "config",
                        ])
                        .current_dir(&created.workspace_dir)
                        .output();
                    match out {
                        Ok(o) if o.status.success() => {
                            compose_config_ms = Some(t1.elapsed().as_millis());
                        }
                        Ok(o) => {
                            let err = String::from_utf8_lossy(&o.stderr);
                            let err_one = err.lines().next().unwrap_or("compose config failed");
                            eprintln!(
                                "Q07_COMPOSE_CONFIG_FAIL template={} file={} detail={}",
                                pkg.template_id,
                                compose_file
                                    .strip_prefix(&created.workspace_dir)
                                    .unwrap_or(&compose_file)
                                    .display(),
                                err_one
                            );
                        }
                        Err(e) => {
                            eprintln!(
                                "Q07_COMPOSE_CONFIG_FAIL template={} spawn_err={}",
                                pkg.template_id, e
                            );
                        }
                    }
                } else {
                    eprintln!(
                        "Q07_COMPOSE_CONFIG_SKIP template={} reason=no_compose_file",
                        pkg.template_id
                    );
                }
            }
            eprintln!(
                "Q07_COMPOSE_CONFIG_MS template={} ms={:?} docker_available={}",
                pkg.template_id, compose_config_ms, docker_ok
            );

            let _ = stop_demo_run(&data, &created.record.demo_run_id, true);
            assert!(
                prepare_ms < 120_000,
                "create_demo_run unexpectedly slow: {prepare_ms}ms"
            );
        }
    }

    #[test]
    fn t06_reject_non_demo_template() {
        let (_g, data) = temp_data_dir("reject");
        let err = create_demo_run(&data, "official-web-astro-docs").unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("H01") || msg.contains("白名单") || msg.contains("演示") || msg.contains("一键"),
            "unexpected: {msg}"
        );
        assert!(!demos_root(&data).exists() || demos_root(&data).read_dir().unwrap().next().is_none());
    }

    #[test]
    fn t13_reject_community_template_one_click_via_demo_run() {
        let (_g, data) = temp_data_dir("t13-community");
        let err = create_demo_run(&data, "community-untrusted-stack").unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("H01"), "expected H01–H04 gate message: {msg}");
        assert!(matches!(err, PmError::SecurityBlocked(_)));
    }

    #[test]
    fn t06_create_demo_run_id_under_demos() {
        let (_g, data) = temp_data_dir("create");
        let tid = DEMO_PACKAGES[0].template_id;
        let created = create_demo_run(&data, tid).expect("create");
        assert!(created.record.demo_run_id.starts_with("demo_"));
        assert_eq!(created.record.template_id, tid);
        assert!(created.demo_root.starts_with(demos_root(&data)));
        assert!(created.workspace_dir.join("wpmmcc.json").is_file());
        assert!(meta_path(&created.demo_root).is_file());
        assert!(created
            .record
            .compose_project_name
            .starts_with("wpmmcc-demo-"));
        assert_eq!(
            created.record.env_project_id,
            env_project_id_for(&created.record.demo_run_id)
        );
        assert_eq!(
            format!("wpmmcc-{}", created.record.env_project_id),
            created.record.compose_project_name
        );
        let loaded = load_demo_run(&data, &created.record.demo_run_id).unwrap();
        assert_eq!(loaded.demo_run_id, created.record.demo_run_id);
    }

    #[test]
    fn t06_cleanup_does_not_delete_unrelated_project() {
        let (_g, data) = temp_data_dir("cleanup");
        // Simulate a formal project outside demos/.
        let project = data
            .parent()
            .unwrap()
            .join("projects")
            .join("formal-keep-me");
        fs::create_dir_all(&project).unwrap();
        let marker = project.join("KEEP.txt");
        fs::write(&marker, b"formal-project").unwrap();

        let created = create_demo_run(&data, "official-web-vite-api").unwrap();
        let demo_id = created.record.demo_run_id.clone();
        assert!(created.demo_root.exists());

        let stopped = stop_demo_run(&data, &demo_id, true).unwrap();
        assert!(stopped.purged);
        assert!(!created.demo_root.exists());
        assert!(marker.is_file(), "formal project must survive demo purge");
        assert_eq!(fs::read_to_string(&marker).unwrap(), "formal-project");
    }

    #[test]
    fn t06_stop_rejects_path_escape_id() {
        let err = validate_demo_run_id("../etc").unwrap_err();
        assert!(matches!(err, PmError::SecurityBlocked(_)));
        let err = validate_demo_run_id("proj_formal").unwrap_err();
        assert!(matches!(err, PmError::InvalidParam(_)));
    }

    #[test]
    fn t06_promote_reinstantiates_separately() {
        let (_g, data) = temp_data_dir("promote");
        let created = create_demo_run(&data, "official-web-vite-api").unwrap();
        let dest = data.parent().unwrap().join("formal-from-demo");
        let promoted = promote_demo_run(
            &data,
            &created.record.demo_run_id,
            &dest,
            "Formal From Demo",
            false,
        )
        .unwrap();
        assert!(dest.join("wpmmcc.json").is_file());
        assert_ne!(
            promoted.import.project.project_id,
            created.import.project.project_id
        );
        // Demo remains until explicit purge.
        assert!(created.demo_root.exists());
        assert!(meta_path(&created.demo_root).is_file());
    }

    #[test]
    fn t06_loopback_preview_url_from_health_or_port() {
        let from_health = loopback_preview_url(
            Some("http://127.0.0.1:18310/health"),
            Some(18310),
            "/",
        )
        .unwrap();
        assert!(from_health.starts_with("http://127.0.0.1:18310"));

        let from_port = loopback_preview_url(None, Some(19001), "/app").unwrap();
        assert_eq!(from_port, "http://127.0.0.1:19001/app");

        assert!(loopback_preview_url(Some("https://example.com/h"), None, "/").is_none());
    }

    #[test]
    fn t06_env_project_id_matches_compose_slug() {
        let id = "demo_abcdef0123456789";
        let compose = compose_project_name_for(id);
        let env_id = env_project_id_for(id);
        assert_eq!(format!("wpmmcc-{env_id}"), compose);
        assert!(lease_namespace_for(id).starts_with("demo::"));
    }
}
