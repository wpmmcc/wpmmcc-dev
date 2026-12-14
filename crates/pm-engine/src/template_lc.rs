//! Bounded, fail-closed L-C evidence collection against a local Docker daemon.
//!
//! This module executes only explicitly opted-in template validation fixtures. It never treats
//! a running container as ready, never follows HTTP redirects or proxies, and never prunes
//! global Docker resources.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use reqwest::Url;
use serde_json::Value;
use uuid::Uuid;
use wpmmcc_env_providers::{
    ServiceSpec, compress_build_log, redact_secrets, resolve_workdir_in_project,
    sanitize_std_child_env,
};
use wpmmcc_protocol::{TemplateContainerEvidence, TemplateSmokeResult};

use crate::{PmError, validate_safe_id};

use super::smoke_failure;

const ENGINE_COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const COMPOSE_UP_TIMEOUT: Duration = Duration::from_secs(240);
const COMPOSE_DOWN_TIMEOUT: Duration = Duration::from_secs(60);
const READY_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_ENGINE_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_COMPOSE_CONFIG_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug)]
struct BoundedOutput {
    status: ExitStatus,
    stdout: Vec<u8>,
    stderr: Vec<u8>,
    timed_out: bool,
    truncated: bool,
}

#[derive(Debug)]
struct ContainerObservation {
    evidence: TemplateContainerEvidence,
    target: bool,
    running: bool,
    health: Option<String>,
    loopback_tcp_bindings: BTreeSet<SocketAddr>,
}

pub(super) fn detect_container_engine_summary() -> Option<(String, String)> {
    if !docker_endpoint_is_local() {
        return None;
    }
    let mut command = Command::new("docker");
    command.args(["version", "--format", "{{.Server.Version}}"]);
    let output = run_bounded(command, ENGINE_COMMAND_TIMEOUT, MAX_ENGINE_OUTPUT_BYTES).ok()?;
    ensure_success("docker version", &output).ok()?;
    let version = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!version.is_empty() && version.len() <= 128).then_some(("docker".to_string(), version))
}

fn docker_endpoint_is_local() -> bool {
    let context = std::env::var_os("DOCKER_CONTEXT").filter(|value| !value.is_empty());
    if context.is_none()
        && let Some(host) = std::env::var_os("DOCKER_HOST").filter(|value| !value.is_empty())
    {
        return host.to_str().is_some_and(local_socket_endpoint);
    }
    let mut command = Command::new("docker");
    command.args([
        "context",
        "inspect",
        "--format",
        "{{.Endpoints.docker.Host}}",
    ]);
    if let Some(context) = context {
        command.arg("--").arg(context);
    }
    let Ok(output) = run_bounded(command, ENGINE_COMMAND_TIMEOUT, 16 * 1024) else {
        return false;
    };
    output.status.success()
        && !output.timed_out
        && !output.truncated
        && local_socket_endpoint(String::from_utf8_lossy(&output.stdout).trim())
}

fn local_socket_endpoint(host: &str) -> bool {
    let host = host.trim();
    if cfg!(windows) {
        host.starts_with("npipe://")
    } else {
        host.starts_with("unix://")
    }
}

pub(super) fn run_env_live_smoke_harness(
    tplpkg_path: &Path,
    wizard_answers: &std::collections::BTreeMap<String, String>,
    engine: &str,
) -> Result<Vec<TemplateSmokeResult>, PmError> {
    if engine != "docker" {
        return Ok(vec![smoke_failure(
            "_engine",
            format!("L-C 当前运行采证仅支持本机 Docker；`{engine}` 必须另行实测，不能伪证"),
        )]);
    }

    let temp_root = std::env::temp_dir().join(format!(
        "wpmmcc-lc-{}-{}",
        Uuid::new_v4().simple(),
        std::process::id()
    ));
    fs::create_dir(&temp_root)?;
    let dest = temp_root.join("project");
    let compose_project = format!("wpmmcc-lc-{}", &Uuid::new_v4().simple().to_string()[..12]);

    let mut outcome = (|| {
        let opts = crate::template::TemplateImportOptions {
            overwrite: false,
            require_signature: false,
            wizard_answers: wizard_answers.clone(),
            ..Default::default()
        };
        crate::template::import_template_with_wizard(
            tplpkg_path,
            &dest,
            "LcSmokeProbe",
            &[],
            &opts,
        )?;

        let workspace_toml = dest.join("workspace.toml");
        if !workspace_toml.is_file() {
            return Err(PmError::InvalidParam(
                "L-C 实例化后缺少 workspace.toml".to_string(),
            ));
        }
        let ws_raw = fs::read_to_string(&workspace_toml)?;
        let recipe = wpmmcc_env_providers::parse_and_validate_workspace_recipe(&ws_raw)
            .map_err(|e| PmError::InvalidParam(format!("L-C workspace.toml 无效: {e}")))?;

        let mut results = Vec::new();
        for (index, svc) in select_env_live_services(&recipe.services)?
            .into_iter()
            .enumerate()
        {
            let project = format!("{compose_project}-{index}");
            results.push(smoke_one_compose_service(&dest, &project, svc));
        }
        Ok(results)
    })();

    if let Err(cleanup) = fs::remove_dir_all(&temp_root) {
        let cleanup = PmError::Io(cleanup);
        outcome = match outcome {
            Ok(mut results) => {
                results.push(smoke_failure(
                    "_cleanup",
                    format!("L-C 临时目录清理失败: {cleanup}"),
                ));
                Ok(results)
            }
            Err(error) => Err(PmError::CommandFailed(format!(
                "{error}; L-C 临时目录清理失败: {cleanup}"
            ))),
        };
    }
    outcome
}

pub(super) fn select_env_live_services(
    services: &[ServiceSpec],
) -> Result<Vec<&ServiceSpec>, PmError> {
    let mut ids = BTreeSet::new();
    let mut compose = Vec::new();
    for svc in services {
        if !ids.insert(svc.id.trim()) {
            return Err(PmError::InvalidParam(format!(
                "L-C 配方包含重复服务 id `{}`",
                svc.id
            )));
        }
        if wpmmcc_env_providers::is_compose_provider(&svc.provider) {
            compose.push(svc);
        } else if !svc.optional {
            return Err(PmError::InvalidParam(format!(
                "L-C 当前验证器不支持必需服务 `{}` 的引擎 `{}`；只能完成 L-B",
                svc.id, svc.provider
            )));
        }
    }
    Ok(compose)
}

fn smoke_one_compose_service(
    project_root: &Path,
    compose_project: &str,
    svc: &ServiceSpec,
) -> TemplateSmokeResult {
    let mut result = smoke_failure(&svc.id, "L-C smoke did not run");
    let mut up_attempted = false;

    let operation = (|| -> Result<(), String> {
        let compose_rel = svc
            .compose_file
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| "compose_file missing".to_string())?;
        let workdir = resolve_workdir_in_project(project_root, &svc.workdir)
            .map_err(|error| error.to_string())?;
        let compose_path = resolve_compose_path(project_root, &workdir, compose_rel)?;
        let target = svc
            .compose_service
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|name| validate_safe_id(name, "compose_service").map_err(|e| e.to_string()))
            .transpose()?;
        let health_url = svc
            .health_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|raw| resolve_loopback_http_url(raw, svc.port))
            .transpose()?;

        let mut config_command = compose_command(&compose_path, &workdir, compose_project, svc);
        config_command.args([
            "--profile",
            "*",
            "config",
            "--format",
            "json",
            "--no-env-resolution",
        ]);
        let config_output = run_scoped_bounded(
            config_command,
            ENGINE_COMMAND_TIMEOUT.max(Duration::from_secs(20)),
            MAX_COMPOSE_CONFIG_BYTES,
        )?;
        ensure_success("compose config", &config_output)?;
        let config: Value = serde_json::from_slice(&config_output.stdout)
            .map_err(|_| "compose config did not return bounded valid JSON".to_string())?;
        wpmmcc_env_providers::validate_docker_config(&config, project_root, compose_project)
            .map_err(|error| error.to_string())?;
        validate_loopback_publish_config(&config)?;
        if let Some(target) = target.as_deref()
            && !config["services"]
                .as_object()
                .is_some_and(|s| s.contains_key(target))
        {
            return Err(format!(
                "compose_service `{target}` is absent from rendered config"
            ));
        }

        // RUN-02: feed the already-validated model via stdin (`-f -`); do not re-read compose files.
        let validated_model = serde_json::to_vec(&config).map_err(|_| {
            "failed to serialize validated Compose model for stdin up (RUN-02)".to_string()
        })?;
        let mut up = compose_command_for_stdin(&compose_path, &workdir, compose_project, svc);
        up.args(["up", "-d", "--pull", "missing"]);
        if let Some(target) = target.as_deref() {
            up.arg(target);
        }
        up_attempted = true;
        let up_output = run_scoped_bounded_with_stdin(
            up,
            COMPOSE_UP_TIMEOUT,
            MAX_ENGINE_OUTPUT_BYTES,
            &validated_model,
        )?;
        ensure_success("compose up", &up_output)?;

        let (readiness, observations) = wait_compose_ready(
            &compose_path,
            &workdir,
            compose_project,
            svc,
            target.as_deref(),
            health_url.as_ref(),
        )?;
        let primary = observations
            .iter()
            .find(|container| container.target)
            .map(|container| container.evidence.clone())
            .ok_or_else(|| "target container evidence missing".to_string())?;
        result.image_ref = Some(primary.image_ref);
        result.image_digest = Some(primary.image_digest);
        result.containers = observations
            .into_iter()
            .map(|container| container.evidence)
            .collect();
        result.readiness = Some(readiness.clone());
        result.detail = Some(format!("target readiness verified: {readiness}"));
        result.passed = true;
        Ok(())
    })();

    if let Err(error) = operation {
        result.passed = false;
        result.detail = Some(error);
    }

    if up_attempted {
        let cleanup = compose_down_and_verify(compose_project, project_root, svc);
        match cleanup {
            Ok(()) if result.passed => {
                result.detail = Some(format!(
                    "{}; exact Compose project cleanup verified",
                    result
                        .detail
                        .as_deref()
                        .unwrap_or("target readiness verified")
                ));
            }
            Ok(()) => {}
            Err(error) => {
                result.passed = false;
                result.detail = Some(format!(
                    "{}; controlled cleanup failed: {error}",
                    result.detail.as_deref().unwrap_or("L-C smoke failed")
                ));
            }
        }
    }
    result
}

fn resolve_compose_path(root: &Path, workdir: &Path, raw: &str) -> Result<PathBuf, String> {
    let root = fs::canonicalize(root).map_err(|error| error.to_string())?;
    let candidate = if workdir.join(raw).exists() {
        workdir.join(raw)
    } else {
        root.join(raw)
    };
    let path = fs::canonicalize(candidate).map_err(|_| format!("compose file not found: {raw}"))?;
    if !path.is_file() || !path.starts_with(root) {
        return Err("Compose file escapes the imported project".to_string());
    }
    Ok(path)
}

fn compose_scoped_env(svc: &ServiceSpec) -> BTreeMap<String, String> {
    let mut scoped_env = BTreeMap::from([("WPMMCC_SERVICE_ID".to_string(), svc.id.clone())]);
    if let Some(port) = svc.port {
        let port = port.to_string();
        let ident: String = svc
            .id
            .chars()
            .map(|ch| {
                if ch.is_ascii_alphanumeric() {
                    ch.to_ascii_uppercase()
                } else {
                    '_'
                }
            })
            .collect();
        scoped_env.insert("PORT".to_string(), port.clone());
        scoped_env.insert("WPMMCC_PORT".to_string(), port.clone());
        scoped_env.insert(format!("WPMMCC_PORT_{ident}"), port);
    }
    scoped_env
}

fn compose_command(
    compose_path: &Path,
    workdir: &Path,
    project: &str,
    svc: &ServiceSpec,
) -> Command {
    let mut command = Command::new("docker");
    command
        .arg("compose")
        .arg("-f")
        .arg(compose_path)
        .arg("-p")
        .arg(project)
        .current_dir(workdir);
    sanitize_std_child_env(&mut command, &compose_scoped_env(svc));
    command
}

/// RUN-02: `compose up` after validation uses `-f -` so the engine never re-opens on-disk compose.
fn compose_command_for_stdin(
    compose_path: &Path,
    workdir: &Path,
    project: &str,
    svc: &ServiceSpec,
) -> Command {
    let project_dir = compose_path.parent().unwrap_or(workdir);
    let mut command = Command::new("docker");
    command
        .arg("compose")
        .arg("--project-directory")
        .arg(project_dir)
        .args(["-f", "-"])
        .arg("-p")
        .arg(project)
        .current_dir(workdir);
    sanitize_std_child_env(&mut command, &compose_scoped_env(svc));
    command
}

fn wait_compose_ready(
    compose_path: &Path,
    workdir: &Path,
    project: &str,
    svc: &ServiceSpec,
    target: Option<&str>,
    health_url: Option<&Url>,
) -> Result<(String, Vec<ContainerObservation>), String> {
    let deadline = Instant::now() + READY_TIMEOUT;
    loop {
        let target_ids = compose_container_ids(compose_path, workdir, project, svc, target)?;
        let project_ids = docker_project_container_ids(project)?;
        let observations = inspect_project_containers(project, &target_ids, &project_ids)?;
        let targets = observations
            .iter()
            .filter(|entry| entry.target)
            .collect::<Vec<_>>();
        if targets.is_empty() {
            return Err("no actual container belongs to the selected Compose target".to_string());
        }
        let running = targets.iter().all(|entry| entry.running);
        let not_unhealthy = targets
            .iter()
            .all(|entry| entry.health.as_deref() != Some("unhealthy"));
        let last_detail;

        if let Some(url) = health_url {
            let address = loopback_url_address(url)?;
            if !targets
                .iter()
                .any(|entry| entry.loopback_tcp_bindings.contains(&address))
            {
                return Err(
                    "health_url is not bound to the selected container's actual loopback TCP publish"
                        .to_string(),
                );
            }
            if running && not_unhealthy && http_probe_ok(url)? {
                return Ok(("loopback_http+actual_publish".to_string(), observations));
            }
            last_detail = if !running {
                "selected container is not running".to_string()
            } else if !not_unhealthy {
                "selected container healthcheck is unhealthy".to_string()
            } else {
                "loopback HTTP probe has not returned a 2xx response".to_string()
            };
        } else {
            if targets.iter().any(|entry| entry.health.is_none()) {
                return Err(
                    "no health_url and selected container has no Docker healthcheck; running is not readiness"
                        .to_string(),
                );
            }
            if running
                && targets
                    .iter()
                    .all(|entry| entry.health.as_deref() == Some("healthy"))
            {
                return Ok(("docker_container_healthy".to_string(), observations));
            }
            last_detail = "selected container healthcheck is not healthy".to_string();
        }

        if Instant::now() >= deadline {
            return Err(last_detail);
        }
        thread::sleep(Duration::from_millis(500));
    }
}

fn compose_container_ids(
    compose_path: &Path,
    workdir: &Path,
    project: &str,
    svc: &ServiceSpec,
    target: Option<&str>,
) -> Result<Vec<String>, String> {
    let mut command = compose_command(compose_path, workdir, project, svc);
    command.args(["ps", "--all", "-q"]);
    if let Some(target) = target {
        command.arg(target);
    }
    let output = run_scoped_bounded(command, ENGINE_COMMAND_TIMEOUT, MAX_ENGINE_OUTPUT_BYTES)?;
    ensure_success("compose ps", &output)?;
    parse_container_ids(&output.stdout)
}

fn docker_project_container_ids(project: &str) -> Result<Vec<String>, String> {
    let mut command = Command::new("docker");
    command.args([
        "ps",
        "--all",
        "--quiet",
        "--filter",
        &format!("label=com.docker.compose.project={project}"),
    ]);
    let output = run_bounded(command, ENGINE_COMMAND_TIMEOUT, MAX_ENGINE_OUTPUT_BYTES)?;
    ensure_success("docker project container listing", &output)?;
    parse_container_ids(&output.stdout)
}

fn parse_container_ids(bytes: &[u8]) -> Result<Vec<String>, String> {
    let raw = std::str::from_utf8(bytes).map_err(|_| "container IDs are not UTF-8".to_string())?;
    let mut ids = BTreeSet::new();
    for line in raw.lines().map(str::trim).filter(|line| !line.is_empty()) {
        if !(12..=64).contains(&line.len()) || !line.chars().all(|ch| ch.is_ascii_hexdigit()) {
            return Err("engine returned an invalid container ID".to_string());
        }
        ids.insert(line.to_ascii_lowercase());
    }
    Ok(ids.into_iter().collect())
}

fn inspect_project_containers(
    project: &str,
    target_ids: &[String],
    project_ids: &[String],
) -> Result<Vec<ContainerObservation>, String> {
    if target_ids.is_empty() {
        return Err("selected Compose target returned no container ID".to_string());
    }
    let ids = project_ids.to_vec();
    for id in target_ids {
        if !ids
            .iter()
            .any(|candidate| id.starts_with(candidate) || candidate.starts_with(id))
        {
            return Err("selected container lacks the expected Compose project label".to_string());
        }
    }
    let mut command = Command::new("docker");
    command.arg("container").arg("inspect").args(&ids);
    let output = run_bounded(command, ENGINE_COMMAND_TIMEOUT, MAX_COMPOSE_CONFIG_BYTES)?;
    ensure_success("docker container inspect", &output)?;
    let entries: Vec<Value> = serde_json::from_slice(&output.stdout)
        .map_err(|_| "docker container inspect returned invalid JSON".to_string())?;
    if entries.len() != ids.len() {
        return Err("docker container inspect count mismatch".to_string());
    }

    let mut observations = Vec::new();
    for entry in entries {
        let id = entry["Id"]
            .as_str()
            .unwrap_or_default()
            .to_ascii_lowercase();
        if !valid_sha256_id(&format!("sha256:{id}")) {
            return Err("docker inspect returned an invalid full container ID".to_string());
        }
        if !ids.iter().any(|candidate| id.starts_with(candidate)) {
            return Err("docker inspect returned an unrequested container".to_string());
        }
        let labels = &entry["Config"]["Labels"];
        if labels["com.docker.compose.project"].as_str() != Some(project) {
            return Err("actual container Compose project label mismatch".to_string());
        }
        let service = labels["com.docker.compose.service"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        validate_safe_id(&service, "actual compose service").map_err(|error| error.to_string())?;
        let image_ref = entry["Config"]["Image"]
            .as_str()
            .unwrap_or_default()
            .to_string();
        if image_ref.is_empty() || redact_secrets(&image_ref) != image_ref {
            return Err("actual container image reference is empty or sensitive".to_string());
        }
        let image_digest = entry["Image"].as_str().unwrap_or_default().to_string();
        if !valid_sha256_id(&image_digest) {
            return Err("actual container image content ID is missing or invalid".to_string());
        }
        let target = target_ids.iter().any(|candidate| id.starts_with(candidate));
        let running = entry["State"]["Status"].as_str() == Some("running");
        let health = entry["State"]["Health"]["Status"]
            .as_str()
            .map(|status| status.to_ascii_lowercase());
        observations.push(ContainerObservation {
            evidence: TemplateContainerEvidence {
                container_id: id,
                compose_service: service,
                image_ref,
                image_digest,
            },
            target,
            running,
            health,
            loopback_tcp_bindings: parse_loopback_tcp_bindings(&entry),
        });
    }
    observations.sort_by(|a, b| {
        a.evidence
            .compose_service
            .cmp(&b.evidence.compose_service)
            .then(a.evidence.container_id.cmp(&b.evidence.container_id))
    });
    if observations.iter().filter(|entry| entry.target).count() != target_ids.len() {
        return Err("selected Compose target container identity mismatch".to_string());
    }
    Ok(observations)
}

fn valid_sha256_id(value: &str) -> bool {
    value
        .strip_prefix("sha256:")
        .is_some_and(|hex| hex.len() == 64 && hex.chars().all(|ch| ch.is_ascii_hexdigit()))
}

fn parse_loopback_tcp_bindings(entry: &Value) -> BTreeSet<SocketAddr> {
    let mut out = BTreeSet::new();
    let Some(ports) = entry["NetworkSettings"]["Ports"].as_object() else {
        return out;
    };
    for (container_port, bindings) in ports {
        if !container_port.ends_with("/tcp") {
            continue;
        }
        for binding in bindings.as_array().into_iter().flatten() {
            let ip = binding["HostIp"]
                .as_str()
                .and_then(|raw| raw.parse::<IpAddr>().ok())
                .filter(IpAddr::is_loopback);
            let port = binding["HostPort"]
                .as_str()
                .and_then(|raw| raw.parse::<u16>().ok())
                .filter(|port| *port != 0);
            if let (Some(ip), Some(port)) = (ip, port) {
                out.insert(SocketAddr::new(ip, port));
            }
        }
    }
    out
}

fn resolve_loopback_http_url(raw: &str, declared_port: Option<u32>) -> Result<Url, String> {
    let mut resolved = raw.to_string();
    if let Some(port) = declared_port {
        resolved = resolved.replace("{{port}}", &port.to_string());
        resolved = resolved.replace("${WPMMCC_PORT}", &port.to_string());
    }
    if resolved.contains("{{port}}") || resolved.contains("${WPMMCC_PORT}") {
        return Err("health_url port placeholder has no declared service port".to_string());
    }
    let url =
        Url::parse(&resolved).map_err(|_| "health_url is not a valid absolute URL".to_string())?;
    if url.scheme() != "http"
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
        || url.port().is_none()
    {
        return Err(
            "health_url must be plain HTTP with an explicit port, no credentials and no fragment"
                .to_string(),
        );
    }
    loopback_url_address(&url)?;
    Ok(url)
}

fn loopback_url_address(url: &Url) -> Result<SocketAddr, String> {
    let ip = url
        .host_str()
        .and_then(|host| host.trim_matches(['[', ']']).parse::<IpAddr>().ok())
        .filter(IpAddr::is_loopback)
        .ok_or_else(|| "health_url host must be a literal loopback IP".to_string())?;
    let port = url
        .port()
        .ok_or_else(|| "health_url requires an explicit port".to_string())?;
    Ok(SocketAddr::new(ip, port))
}

fn http_probe_ok(url: &Url) -> Result<bool, String> {
    let null_device = if cfg!(windows) { "NUL" } else { "/dev/null" };
    let mut command = Command::new("curl");
    command
        // -q must be the first curl option so user curlrc files cannot alter this probe.
        .arg("-q")
        .args([
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--output",
            null_device,
            "--write-out",
            "%{http_code}",
            "--connect-timeout",
            "1",
            "--max-time",
            "2",
            "--max-redirs",
            "0",
            "--proto",
            "=http",
            "--proto-redir",
            "=http",
        ])
        .arg(url.as_str());
    for key in [
        "HTTP_PROXY",
        "HTTPS_PROXY",
        "ALL_PROXY",
        "NO_PROXY",
        "http_proxy",
        "https_proxy",
        "all_proxy",
        "no_proxy",
        "CURL_HOME",
    ] {
        command.env_remove(key);
    }
    command.env("NO_PROXY", "*").env("no_proxy", "*");
    let output = run_bounded(command, Duration::from_secs(5), 16 * 1024)?;
    if output.timed_out || output.truncated || !output.status.success() {
        return Ok(false);
    }
    let status = String::from_utf8_lossy(&output.stdout);
    Ok(status
        .trim()
        .parse::<u16>()
        .ok()
        .is_some_and(|status| (200..300).contains(&status)))
}

fn validate_loopback_publish_config(config: &Value) -> Result<(), String> {
    let services = config["services"]
        .as_object()
        .ok_or_else(|| "rendered Compose services missing".to_string())?;
    for (name, service) in services {
        for port in service["ports"].as_array().into_iter().flatten() {
            let host_ip = port["host_ip"].as_str().unwrap_or_default();
            if !host_ip
                .parse::<IpAddr>()
                .ok()
                .is_some_and(|ip| ip.is_loopback())
            {
                return Err(format!(
                    "L-C service `{name}` must publish only on an explicit loopback IP"
                ));
            }
        }
    }
    Ok(())
}

fn compose_down_and_verify(
    project: &str,
    project_root: &Path,
    svc: &ServiceSpec,
) -> Result<(), String> {
    // Re-resolve the exact file after up, including partial-up failures. Never use global prune.
    let compose_rel = svc
        .compose_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "cleanup compose_file missing".to_string())?;
    let workdir = resolve_workdir_in_project(project_root, &svc.workdir)
        .map_err(|error| error.to_string())?;
    let compose_path = resolve_compose_path(project_root, &workdir, compose_rel)?;
    let mut down = compose_command(&compose_path, &workdir, project, svc);
    down.args(["down", "-v", "--remove-orphans"]);
    let output = run_scoped_bounded(down, COMPOSE_DOWN_TIMEOUT, MAX_ENGINE_OUTPUT_BYTES)?;
    ensure_success("compose down", &output)?;

    let checks = [
        ("container", "ps", "--all"),
        ("volume", "volume", "ls"),
        ("network", "network", "ls"),
    ];
    for (kind, noun, action) in checks {
        let mut command = Command::new("docker");
        command.args([noun, action, "--quiet", "--filter"]);
        command.arg(format!("label=com.docker.compose.project={project}"));
        let output = run_bounded(command, ENGINE_COMMAND_TIMEOUT, MAX_ENGINE_OUTPUT_BYTES)?;
        ensure_success(&format!("Docker {kind} cleanup verification"), &output)?;
        if !output.stdout.iter().all(u8::is_ascii_whitespace) {
            return Err(format!(
                "L-C {kind} resources remain after exact project down"
            ));
        }
    }
    Ok(())
}

fn ensure_success(action: &str, output: &BoundedOutput) -> Result<(), String> {
    if output.timed_out {
        return Err(format!("{action} timed out"));
    }
    if output.truncated {
        return Err(format!("{action} exceeded the bounded output limit"));
    }
    if output.status.success() {
        return Ok(());
    }
    let raw = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    // compress_build_log redacts the complete bounded output before applying its excerpt limits.
    let excerpt = compress_build_log(&raw, None).excerpt;
    Err(format!(
        "{action} failed with {}: {}",
        output.status,
        excerpt.trim()
    ))
}

fn run_bounded(
    mut command: Command,
    timeout: Duration,
    output_limit: usize,
) -> Result<BoundedOutput, String> {
    sanitize_std_child_env(&mut command, &BTreeMap::new());
    run_scoped_bounded(command, timeout, output_limit)
}

fn run_scoped_bounded(
    command: Command,
    timeout: Duration,
    output_limit: usize,
) -> Result<BoundedOutput, String> {
    run_scoped_bounded_with_optional_stdin(command, timeout, output_limit, None)
}

/// RUN-02: same as [`run_scoped_bounded`] but feeds a validated Compose model on stdin.
fn run_scoped_bounded_with_stdin(
    command: Command,
    timeout: Duration,
    output_limit: usize,
    stdin_bytes: &[u8],
) -> Result<BoundedOutput, String> {
    run_scoped_bounded_with_optional_stdin(command, timeout, output_limit, Some(stdin_bytes))
}

fn run_scoped_bounded_with_optional_stdin(
    mut command: Command,
    timeout: Duration,
    output_limit: usize,
    stdin_bytes: Option<&[u8]>,
) -> Result<BoundedOutput, String> {
    if stdin_bytes.is_some() {
        command.stdin(Stdio::piped());
    } else {
        command.stdin(Stdio::null());
    }
    command.stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|error| {
        format!(
            "failed to spawn {}: {error}",
            command.get_program().to_string_lossy()
        )
    })?;
    // Start stdout/stderr readers before writing stdin to avoid pipe deadlock.
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "child stdout pipe missing".to_string())?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "child stderr pipe missing".to_string())?;
    let stdout_reader = spawn_bounded_reader(stdout, output_limit);
    let stderr_reader = spawn_bounded_reader(stderr, output_limit);

    if let Some(bytes) = stdin_bytes {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| "child stdin pipe missing (RUN-02)".to_string())?;
        stdin
            .write_all(bytes)
            .map_err(|error| format!("failed to write validated Compose model to stdin: {error}"))?;
        drop(stdin);
    }

    let deadline = Instant::now() + timeout;
    let mut timed_out = false;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Ok(None) => {
                timed_out = true;
                let kill_error = child
                    .kill()
                    .err()
                    .filter(|error| error.kind() != std::io::ErrorKind::InvalidInput);
                let status = child
                    .wait()
                    .map_err(|error| format!("failed to wait for killed child: {error}"))?;
                if let Some(error) = kill_error {
                    return Err(format!("failed to kill timed-out child: {error}"));
                }
                break status;
            }
            Err(error) => return Err(format!("failed to poll child process: {error}")),
        }
    };

    let (stdout, stdout_truncated) = stdout_reader
        .join()
        .map_err(|_| "stdout reader panicked".to_string())??;
    let (stderr, stderr_truncated) = stderr_reader
        .join()
        .map_err(|_| "stderr reader panicked".to_string())??;
    Ok(BoundedOutput {
        status,
        stdout,
        stderr,
        timed_out,
        truncated: stdout_truncated || stderr_truncated,
    })
}

fn spawn_bounded_reader<R>(
    mut reader: R,
    limit: usize,
) -> thread::JoinHandle<Result<(Vec<u8>, bool), String>>
where
    R: Read + Send + 'static,
{
    thread::spawn(move || {
        let mut bytes = Vec::new();
        reader
            .by_ref()
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(|error| format!("failed to read bounded child output: {error}"))?;
        let truncated = bytes.len() > limit;
        bytes.truncate(limit);
        Ok((bytes, truncated))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn health_url_requires_literal_loopback_and_explicit_port() {
        let accepted =
            resolve_loopback_http_url("http://127.0.0.1:{{port}}/", Some(18080)).unwrap();
        assert_eq!(accepted.port(), Some(18080));
        for rejected in [
            "http://192.0.2.1:18080/",
            "http://localhost:18080/",
            "https://127.0.0.1:18080/",
            "http://user:pass@127.0.0.1:18080/",
            "http://127.0.0.1/",
            "http://127.0.0.1:18080/#fragment",
        ] {
            assert!(
                resolve_loopback_http_url(rejected, None).is_err(),
                "must reject {rejected}"
            );
        }
    }

    #[test]
    fn image_content_id_requires_exact_sha256_shape() {
        assert!(valid_sha256_id(&format!("sha256:{}", "a".repeat(64))));
        assert!(!valid_sha256_id("nginx@sha256:deadbeef"));
        assert!(!valid_sha256_id("sha256:deadbeef"));
    }

    #[test]
    fn compose_ids_reject_option_injection_and_duplicates() {
        assert_eq!(
            parse_container_ids(format!("{0}\n{0}\n", "a".repeat(64)).as_bytes())
                .unwrap()
                .len(),
            1
        );
        assert!(parse_container_ids(b"--help\n").is_err());
        assert!(parse_container_ids(b"short\n").is_err());
    }

    #[test]
    fn run02_lc_compose_up_uses_validated_stdin_not_disk_file() {
        // Full docker up is heavy; lock the TOCTOU contract: post-validate up uses `-f -`.
        let compose_path = PathBuf::from("/tmp/wpmmcc-run02-lc/deploy/docker-compose.yml");
        let workdir = PathBuf::from("/tmp/wpmmcc-run02-lc");
        let svc = ServiceSpec {
            id: "web".into(),
            label: "Web".into(),
            provider: "compose".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: Some("deploy/docker-compose.yml".into()),
            compose_service: Some("web".into()),
            models: vec![],
            optional: false,
            port: Some(8080),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let cmd = compose_command_for_stdin(&compose_path, &workdir, "proj_run02", &svc);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(
            args.windows(2).any(|w| w == ["-f", "-"]),
            "L-C up must use stdin compose file (-f -), got {args:?}"
        );
        assert!(
            args.iter().any(|a| a == "--project-directory"),
            "stdin compose requires --project-directory, got {args:?}"
        );
        assert!(
            !args.iter().any(|a| a.contains("docker-compose.yml")),
            "must not re-pass on-disk compose path after validate, got {args:?}"
        );
    }
}
