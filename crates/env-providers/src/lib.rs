//! Composable multi-engine environment orchestration (`EnvironmentProvider` trait),
//! `workspace.toml` parsing, managed child process lifecycle, secret log redaction,
//! and smart head-error log compression.

pub mod app_hw;
pub mod process_mgr;

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use async_trait::async_trait;
use process_mgr::{ProcessManager, read_pid_record, read_service_logs, resolve_workdir_in_project, shell_command};
use regex::Regex;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use wpmmcc_protocol::ProjectProfile;

const MAX_EXCERPT_LINES: usize = 50;
const MAX_EXCERPT_BYTES: usize = 4096;

#[derive(Debug, Error)]
pub enum EnvError {
    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Invalid workspace.toml: {0}")]
    Recipe(String),
    #[error("Execution error: {0}")]
    Exec(String),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct WorkspaceRecipe {
    pub schema_version: String,
    pub profile: ProjectProfile,
    #[serde(default)]
    pub services: Vec<ServiceSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct ServiceSpec {
    pub id: String,
    pub label: String,
    pub provider: String,
    #[serde(default = "default_workdir")]
    pub workdir: String,
    #[serde(default)]
    pub start_cmd: Option<String>,
    #[serde(default)]
    pub health_url: Option<String>,
    #[serde(default)]
    pub compose_file: Option<String>,
    #[serde(default)]
    pub models: Vec<String>,
    #[serde(default)]
    pub optional: bool,
    #[serde(default)]
    pub port: Option<u32>,
}

fn default_workdir() -> String {
    ".".to_string()
}

#[derive(Debug, Clone, Serialize)]
pub struct ProviderStatus {
    pub provider_id: String,
    pub available: bool,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct ServiceHealth {
    pub service_id: String,
    pub provider: String,
    pub healthy: bool,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub port: Option<u32>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CompressedLog {
    pub excerpt: String,
    pub truncated: bool,
    pub full_log_path: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ExecResult {
    pub exit_code: i32,
    pub stdout: CompressedLog,
    pub stderr: CompressedLog,
}

pub struct EnvContext {
    pub project_id: String,
    pub project_root: PathBuf,
    pub scoped_env: BTreeMap<String, String>,
    pub allocated_ports: BTreeMap<String, u32>,
}

#[async_trait]
pub trait EnvironmentProvider: Send + Sync {
    fn id(&self) -> &'static str;
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus;
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError>;
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError>;
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError>;
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth;
}

/// Parse `<project_root>/workspace.toml`.
pub fn load_workspace_recipe(project_root: &Path) -> Result<WorkspaceRecipe, EnvError> {
    let raw = fs::read_to_string(project_root.join("workspace.toml"))?;
    toml::from_str(&raw).map_err(|e| EnvError::Recipe(e.to_string()))
}

/// Scrub API keys, tokens, and password pairs before logs leave local storage.
pub fn redact_secrets(input: &str) -> String {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let regexes = PATTERNS.get_or_init(|| {
        vec![
            (Regex::new(r"sk-[A-Za-z0-9_-]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"ghp_[A-Za-z0-9]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "***REDACTED***"),
            (Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._\-]{8,}").unwrap(), "Bearer ***REDACTED***"),
            (
                Regex::new(r"(?i)(password|passwd|secret|api_key|token)\s*=\s*[^\s,;]+").unwrap(),
                "$1=***REDACTED***",
            ),
        ]
    });

    let mut out = input.to_string();
    for (re, repl) in regexes {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

/// Compress verbose build/test output preserving the first error block + tail within 50 lines / 4KB.
pub fn compress_build_log(raw: &str, full_log_dest: Option<&Path>) -> CompressedLog {
    let redacted = redact_secrets(raw);
    let saved_path = if let Some(dest) = full_log_dest {
        if let Some(parent) = dest.parent() {
            let _ = fs::create_dir_all(parent);
        }
        if fs::write(dest, &redacted).is_ok() {
            Some(dest.to_string_lossy().to_string())
        } else {
            None
        }
    } else {
        None
    };

    let lines: Vec<&str> = redacted.lines().collect();
    if lines.len() <= MAX_EXCERPT_LINES && redacted.len() <= MAX_EXCERPT_BYTES {
        return CompressedLog {
            excerpt: redacted,
            truncated: false,
            full_log_path: saved_path,
        };
    }

    let first_err_idx = lines.iter().position(|line| {
        line.contains("error[")
            || line.contains("ERROR")
            || line.contains("Traceback")
            || line.contains("FAILED")
            || line.contains("SyntaxError")
            || line.contains("error:")
    });

    let mut selected: Vec<&str> = Vec::new();
    match first_err_idx {
        Some(idx) => {
            let start = idx.saturating_sub(2);
            let end = (idx + 22).min(lines.len());
            selected.extend_from_slice(&lines[start..end]);
            if end < lines.len() {
                selected.push("... [truncated middle build lines] ...");
                let tail_start = lines.len().saturating_sub(18).max(end);
                selected.extend_from_slice(&lines[tail_start..]);
            }
        }
        None => {
            let head_end = 15.min(lines.len());
            selected.extend_from_slice(&lines[..head_end]);
            if head_end < lines.len() {
                selected.push("... [truncated middle lines] ...");
                let tail_start = lines.len().saturating_sub(25).max(head_end);
                selected.extend_from_slice(&lines[tail_start..]);
            }
        }
    }

    let mut excerpt = selected.join("\n");
    if excerpt.len() > MAX_EXCERPT_BYTES {
        let mut cut = MAX_EXCERPT_BYTES.saturating_sub(24);
        while !excerpt.is_char_boundary(cut) && cut > 0 {
            cut -= 1;
        }
        excerpt.truncate(cut);
        excerpt.push_str("\n... [byte limit]");
    }

    CompressedLog {
        excerpt,
        truncated: true,
        full_log_path: saved_path,
    }
}

/// Probe an HTTP health endpoint within `timeout_ms`.
pub async fn probe_http_health(url: &str, timeout_ms: u64) -> (bool, String) {
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_millis(timeout_ms.max(200)))
        .no_proxy()
        .build()
    else {
        return (false, "无法初始化 HTTP 探针".to_string());
    };
    match client.get(url).send().await {
        Ok(resp) => {
            let code = resp.status().as_u16();
            (resp.status().is_success(), format!("HTTP {code}"))
        }
        Err(err) => (false, err.to_string()),
    }
}

pub struct MiseProvider {
    pm: Arc<ProcessManager>,
}

pub struct UvPixiProvider {
    pm: Arc<ProcessManager>,
}

pub struct PodmanComposeProvider;

pub struct CaddyProvider {
    pub pm: Arc<ProcessManager>,
}

pub struct OllamaProvider {
    pub base_url: String,
    pub pm: Arc<ProcessManager>,
}

impl Default for OllamaProvider {
    fn default() -> Self {
        Self {
            base_url: "http://127.0.0.1:11434".to_string(),
            pm: Arc::new(ProcessManager::new()),
        }
    }
}

pub(crate) async fn start_managed_provider(
    pm: &ProcessManager,
    ctx: &EnvContext,
    spec: &ServiceSpec,
    label: &str,
) -> Result<String, EnvError> {
    let port = spec
        .port
        .or_else(|| ctx.allocated_ports.get(&spec.id).copied());
    if let Some(cmd) = spec.start_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
        let rec = pm.spawn_service(ctx, spec, cmd, port).await?;
        Ok(format!(
            "{label} `{}` 已启动 (PID {}{}{})",
            spec.id,
            rec.pid,
            rec.port.map(|p| format!(", PORT {p}")).unwrap_or_default(),
            ""
        ))
    } else {
        Ok(format!(
            "{label} `{}` 就绪 ({}{})",
            spec.id,
            spec.workdir,
            port.map(|p| format!(", PORT {p}")).unwrap_or_default()
        ))
    }
}

pub(crate) async fn stop_managed_provider(
    pm: &ProcessManager,
    ctx: &EnvContext,
    spec: &ServiceSpec,
    label: &str,
) -> Result<String, EnvError> {
    let killed = pm.stop_service(&ctx.project_root, &spec.id).await?;
    if killed {
        Ok(format!("{label} `{}` 已停止并清理进程", spec.id))
    } else {
        Ok(format!("{label} `{}` 已停止", spec.id))
    }
}

#[async_trait]
impl EnvironmentProvider for MiseProvider {
    fn id(&self) -> &'static str {
        "mise"
    }
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        detect_binary("mise", ctx)
    }
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "Mise service").await
    }
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Mise service").await
    }
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for UvPixiProvider {
    fn id(&self) -> &'static str {
        "uv"
    }
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        let uv = detect_binary("uv", ctx);
        if uv.available {
            return uv;
        }
        detect_binary("pixi", ctx)
    }
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        start_managed_provider(&self.pm, ctx, spec, "Python/AI runtime").await
    }
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Python/AI runtime").await
    }
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for PodmanComposeProvider {
    fn id(&self) -> &'static str {
        "podman-compose"
    }
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        let podman = detect_binary("podman", ctx);
        if podman.available {
            return podman;
        }
        let docker = detect_binary("docker", ctx);
        if docker.available {
            return ProviderStatus {
                provider_id: "podman-compose".to_string(),
                available: true,
                detail: format!("Reusing host Docker ({})", docker.detail),
            };
        }
        ProviderStatus {
            provider_id: "podman-compose".to_string(),
            available: false,
            detail: "Neither podman nor docker found in PATH".to_string(),
        }
    }
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        run_compose_subcommand(ctx, spec, true).await
    }
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        run_compose_subcommand(ctx, spec, false).await
    }
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for CaddyProvider {
    fn id(&self) -> &'static str {
        "caddy"
    }
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        detect_binary("caddy", ctx)
    }
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        let port = spec
            .port
            .or_else(|| ctx.allocated_ports.get(&spec.id).copied())
            .unwrap_or(18080);

        if let Some(cmd) = spec.start_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
            let rec = self.pm.spawn_service(ctx, spec, cmd, Some(port)).await?;
            return Ok(format!(
                "Caddy edge proxy `{}` 已启动 (PID {}, PORT {port})",
                spec.id, rec.pid
            ));
        }

        let caddy_det = detect_binary("caddy", ctx);
        if !caddy_det.available {
            return Err(EnvError::Exec(
                "未检测到 `caddy` 可执行文件，请在概览页一键托管安装 caddy 或在 workspace.toml 配置 start_cmd".to_string(),
            ));
        }

        let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
        let runtime_dir = ctx.project_root.join(".wpmmcc-dev/runtime");
        fs::create_dir_all(&runtime_dir)?;
        let caddyfile_path = runtime_dir.join(format!("Caddyfile.{}", spec.id));
        let upstream = spec
            .health_url
            .as_deref()
            .filter(|u| u.starts_with("http://") || u.starts_with("https://"));
        let caddyfile_body = match upstream {
            Some(target) => format!(
                ":{port} {{\n    reverse_proxy {target}\n}}\n"
            ),
            None => format!(
                ":{port} {{\n    root * \"{}\"\n    file_server\n}}\n",
                workdir.display()
            ),
        };
        fs::write(&caddyfile_path, caddyfile_body)?;

        let launch_cmd = format!(
            "\"{}\" run --config \"{}\" --adapter caddyfile",
            caddy_det.detail,
            caddyfile_path.display()
        );
        let rec = self.pm.spawn_service(ctx, spec, &launch_cmd, Some(port)).await?;
        Ok(format!(
            "Caddy edge proxy `{}` 已托管启动 (PID {}, PORT {port}, config={})",
            spec.id,
            rec.pid,
            caddyfile_path.display()
        ))
    }
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        stop_managed_provider(&self.pm, ctx, spec, "Caddy edge proxy").await
    }
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        http_or_ready_health(self.id(), ctx, spec).await
    }
}

#[async_trait]
impl EnvironmentProvider for OllamaProvider {
    fn id(&self) -> &'static str {
        "ollama"
    }
    async fn detect(&self, ctx: &EnvContext) -> ProviderStatus {
        detect_binary("ollama", ctx)
    }
    async fn up(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        let client = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .no_proxy()
            .build()
            .map_err(|e| EnvError::Exec(e.to_string()))?;
        let base = self.base_url.trim_end_matches('/');
        let tags_url = format!("{base}/api/tags");

        let mut tags_resp = client.get(&tags_url).send().await;
        if tags_resp.is_err() && detect_binary("ollama", ctx).available {
            let cmd = spec
                .start_cmd
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("ollama serve");
            let _ = self.pm.spawn_service(ctx, spec, cmd, spec.port).await?;
            for _ in 0..8 {
                tokio::time::sleep(Duration::from_millis(250)).await;
                tags_resp = client.get(&tags_url).send().await;
                if tags_resp.is_ok() {
                    break;
                }
            }
        }

        let resp = tags_resp.map_err(|e| {
            EnvError::Exec(format!(
                "无法连接 Ollama 服务 ({base})，请确认已安装或启动 ollama serve: {e}"
            ))
        })?;
        if !resp.status().is_success() {
            return Err(EnvError::Exec(format!(
                "Ollama /api/tags 返回异常状态 HTTP {}",
                resp.status().as_u16()
            )));
        }

        let body: serde_json::Value = resp
            .json()
            .await
            .map_err(|e| EnvError::Exec(format!("解析 Ollama 模型列表失败: {e}")))?;
        let existing: Vec<String> = body
            .get("models")
            .and_then(|v| v.as_array())
            .map(|arr| {
                arr.iter()
                    .filter_map(|m| m.get("name").and_then(|n| n.as_str()).map(ToString::to_string))
                    .collect()
            })
            .unwrap_or_default();

        let mut pulled = Vec::new();
        for model in &spec.models {
            let m = model.trim();
            if m.is_empty() {
                continue;
            }
            let present = existing
                .iter()
                .any(|e| e == m || (!m.contains(':') && e == &format!("{m}:latest")));
            if !present {
                let pull_url = format!("{base}/api/pull");
                let pull_res = client
                    .post(&pull_url)
                    .json(&serde_json::json!({ "name": m, "stream": false }))
                    .send()
                    .await
                    .map_err(|e| EnvError::Exec(format!("拉取 Ollama 模型 `{m}` 失败: {e}")))?;
                if !pull_res.status().is_success() {
                    return Err(EnvError::Exec(format!(
                        "Ollama 拉取模型 `{m}` 返回 HTTP {}",
                        pull_res.status().as_u16()
                    )));
                }
                pulled.push(m.to_string());
            }
        }

        if pulled.is_empty() {
            Ok(format!(
                "Ollama provider `{}` 就绪 ({base}, 已就绪模型 {} 个)",
                spec.id,
                existing.len()
            ))
        } else {
            Ok(format!(
                "Ollama provider `{}` 就绪 ({base})，已自动拉取模型: {}",
                spec.id,
                pulled.join(", ")
            ))
        }
    }
    async fn down(&self, ctx: &EnvContext, spec: &ServiceSpec) -> Result<String, EnvError> {
        let stopped = self.pm.stop_service(&ctx.project_root, &spec.id).await?;
        if stopped {
            Ok(format!("Ollama 托管进程 `{}` 已停止", spec.id))
        } else {
            Ok(format!("Ollama 外部服务 `{}` 已分离", spec.id))
        }
    }
    async fn exec(
        &self,
        ctx: &EnvContext,
        spec: &ServiceSpec,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        run_shell_in_service(ctx, spec, command).await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        let tags_url = format!("{}/api/tags", self.base_url.trim_end_matches('/'));
        let (ok, detail) = probe_http_health(&tags_url, 1500).await;
        ServiceHealth {
            service_id: spec.id.clone(),
            provider: self.id().to_string(),
            healthy: ok,
            detail,
            port: spec.port.or_else(|| ctx.allocated_ports.get(&spec.id).copied()),
        }
    }
}

/// Orchestrator routing `workspace.toml` service entries to concrete providers.
pub struct EnvOrchestrator {
    providers: Vec<Box<dyn EnvironmentProvider>>,
    pm: Arc<ProcessManager>,
}

impl Default for EnvOrchestrator {
    fn default() -> Self {
        let pm = Arc::new(ProcessManager::new());
        Self {
            providers: vec![
                Box::new(MiseProvider { pm: pm.clone() }),
                Box::new(UvPixiProvider { pm: pm.clone() }),
                Box::new(PodmanComposeProvider),
                Box::new(CaddyProvider { pm: pm.clone() }),
                Box::new(OllamaProvider {
                    base_url: "http://127.0.0.1:11434".to_string(),
                    pm: pm.clone(),
                }),
                Box::new(app_hw::FlutterProvider { pm: pm.clone() }),
                Box::new(app_hw::GradleAndroidProvider { pm: pm.clone() }),
                Box::new(app_hw::PlatformIoProvider { pm: pm.clone() }),
                Box::new(app_hw::ArduinoCliProvider { pm: pm.clone() }),
            ],
            pm,
        }
    }
}

impl EnvOrchestrator {
    pub fn resolve(&self, provider_name: &str) -> &dyn EnvironmentProvider {
        let normalized = match provider_name {
            "pixi" => "uv",
            "fvm" => "flutter",
            "gradle" | "android" => "gradle-android",
            "pio" => "platformio",
            "arduino" => "arduino-cli",
            other => other,
        };
        self.providers
            .iter()
            .find(|p| p.id() == normalized)
            .map(|p| p.as_ref())
            .unwrap_or_else(|| self.providers[0].as_ref())
    }

    pub async fn status(&self, ctx: &EnvContext, recipe: &WorkspaceRecipe) -> Vec<ServiceHealth> {
        let mut out = Vec::new();
        for svc in &recipe.services {
            let p = self.resolve(&svc.provider);
            let det = p.detect(ctx).await;
            let mut h = p.health(ctx, svc).await;
            if !det.available && !h.healthy {
                h.detail = format!("{} (未检测到 `{}`，可在设置托管安装)", h.detail, svc.provider);
            }
            out.push(h);
        }
        out
    }

    pub async fn exec_service(
        &self,
        ctx: &EnvContext,
        recipe: &WorkspaceRecipe,
        service_id: Option<&str>,
        command: &str,
    ) -> Result<ExecResult, EnvError> {
        let spec = match service_id {
            Some(id) => recipe
                .services
                .iter()
                .find(|s| s.id == id)
                .cloned()
                .ok_or_else(|| EnvError::Recipe(format!("未找到服务 `{id}`")))?,
            None => recipe.services.first().cloned().unwrap_or(ServiceSpec {
                id: "default".to_string(),
                label: "默认工作区".to_string(),
                provider: "mise".to_string(),
                workdir: ".".to_string(),
                start_cmd: None,
                health_url: None,
                compose_file: None,
                models: vec![],
                optional: false,
                port: None,
            }),
        };
        self.resolve(&spec.provider).exec(ctx, &spec, command).await
    }

    /// Read compressed, secret-redacted logs for `service_id` (or first declared service).
    pub fn logs(&self, ctx: &EnvContext, recipe: &WorkspaceRecipe, service_id: Option<&str>) -> CompressedLog {
        let sid = service_id
            .or_else(|| recipe.services.first().map(|s| s.id.as_str()))
            .unwrap_or("default");
        read_service_logs(&ctx.project_root, sid)
    }

    /// Stop all background processes held by this orchestrator instance.
    pub async fn stop_all(&self) {
        self.pm.stop_all().await;
    }
}

async fn run_compose_subcommand(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    up: bool,
) -> Result<String, EnvError> {
    let Some(compose_rel) = spec.compose_file.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(format!(
            "OCI Compose `{}` configured (label com.wpmmcc.project_id={})",
            spec.id, ctx.project_id
        ));
    };

    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let canonical_root = fs::canonicalize(&ctx.project_root)?;
    let compose_path = fs::canonicalize(workdir.join(compose_rel))
        .map_err(|_| EnvError::Recipe(format!("Compose 文件不存在: {compose_rel}")))?;
    if !compose_path.starts_with(&canonical_root) {
        return Err(EnvError::Recipe("Compose 文件越出项目沙箱范围".to_string()));
    }

    let engine = if detect_binary("podman", ctx).available {
        Some("podman")
    } else if detect_binary("docker", ctx).available {
        Some("docker")
    } else {
        None
    };

    let Some(bin) = engine else {
        return Ok(format!(
            "OCI Compose `{}` 配置已就绪，但本机尚未检测到 podman 或 docker CLI",
            spec.id
        ));
    };

    let mut cmd = tokio::process::Command::new(bin);
    let project_slug = format!("wpmmcc-{}", ctx.project_id);
    cmd.arg("compose")
        .arg("-f")
        .arg(&compose_path)
        .arg("-p")
        .arg(&project_slug);
    if up {
        cmd.args(["up", "-d"]);
    } else {
        cmd.arg("down");
    }
    cmd.current_dir(&workdir);
    for (k, v) in &ctx.scoped_env {
        cmd.env(k, v);
    }

    let out = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| EnvError::Exec("Compose 命令超时 (60s)".to_string()))??;
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let log = compress_build_log(&combined, None);
    if out.status.success() {
        Ok(format!(
            "OCI Compose `{}` ({}) 成功：{}",
            spec.id,
            if up { "up" } else { "down" },
            log.excerpt.trim()
        ))
    } else {
        Err(EnvError::Exec(format!(
            "{bin} compose 执行失败: {}",
            log.excerpt.trim()
        )))
    }
}

pub(crate) async fn http_or_ready_health(
    provider: &str,
    ctx: &EnvContext,
    spec: &ServiceSpec,
) -> ServiceHealth {
    let port = spec
        .port
        .or_else(|| ctx.allocated_ports.get(&spec.id).copied());
    if let Some(url) = &spec.health_url {
        let (healthy, detail) = probe_http_health(url, 1200).await;
        ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy,
            detail,
            port,
        }
    } else if let Some(pid_rec) = read_pid_record(&ctx.project_root, &spec.id) {
        ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: true,
            detail: format!("受管进程运行中 (PID {})", pid_rec.pid),
            port: pid_rec.port.or(port),
        }
    } else {
        ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: true,
            detail: "配方就绪（未配置 HTTP 探针）".to_string(),
            port,
        }
    }
}

pub(crate) fn detect_binary(bin: &str, ctx: &EnvContext) -> ProviderStatus {
    let path_str = ctx
        .scoped_env
        .get("PATH")
        .cloned()
        .or_else(|| std::env::var("PATH").ok())
        .unwrap_or_default();

    for dir in std::env::split_paths(&path_str) {
        #[cfg(target_os = "windows")]
        let candidate = dir.join(format!("{bin}.exe"));
        #[cfg(not(target_os = "windows"))]
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return ProviderStatus {
                provider_id: bin.to_string(),
                available: true,
                detail: candidate.to_string_lossy().to_string(),
            };
        }
    }

    ProviderStatus {
        provider_id: bin.to_string(),
        available: false,
        detail: format!("{bin} not found"),
    }
}

pub(crate) async fn run_shell_in_service(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    command: &str,
) -> Result<ExecResult, EnvError> {
    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let mut cmd = shell_command(command);

    cmd.current_dir(&workdir);
    for (k, v) in &ctx.scoped_env {
        cmd.env(k, v);
    }

    let output = tokio::time::timeout(Duration::from_secs(60), cmd.output())
        .await
        .map_err(|_| EnvError::Exec("命令执行超时 (60s)".to_string()))??;

    let stdout_raw = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr_raw = String::from_utf8_lossy(&output.stderr).into_owned();

    let log_dir = ctx.project_root.join(".wpmmcc-dev/logs");
    let stdout = compress_build_log(&stdout_raw, None);
    let stderr = compress_build_log(
        &stderr_raw,
        (!stderr_raw.is_empty())
            .then(|| log_dir.join(format!("exec-{}.log", spec.id)))
            .as_deref(),
    );

    Ok(ExecResult {
        exit_code: output.status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        Json, Router,
        routing::{get, post},
    };
    use std::sync::Mutex as StdMutex;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-env-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[test]
    fn parses_multi_service_monorepo_workspace_toml() {
        let dir = temp_dir("toml");
        fs::write(
            dir.join("workspace.toml"),
            r#"
schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "api"
label = "API"
provider = "mise"
health_url = "http://127.0.0.1:8080/health"

[[services]]
id = "db"
label = "PG"
provider = "podman-compose"
"#,
        )
        .unwrap();

        let recipe = load_workspace_recipe(&dir).unwrap();
        assert_eq!(recipe.profile, ProjectProfile::Monorepo);
        assert_eq!(recipe.services.len(), 2);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn compress_build_log_preserves_first_error_and_redacts_secrets() {
        let mut lines: Vec<String> = (1..=60).map(|i| format!("Compiling step {i}")).collect();
        lines.push("error[E0308]: mismatched types with key sk-live1234567890abcdef".to_string());
        lines.push("  --> src/main.rs:12:5".to_string());
        for i in 61..=200 {
            lines.push(format!("verbose trailing line {i}"));
        }
        let raw = lines.join("\n");

        let compressed = compress_build_log(&raw, None);
        assert!(compressed.truncated);
        assert!(compressed.excerpt.len() <= MAX_EXCERPT_BYTES);
        assert!(compressed.excerpt.contains("error[E0308]"));
        assert!(!compressed.excerpt.contains("sk-live1234567890abcdef"));
        assert!(compressed.excerpt.contains("***REDACTED***"));
    }

    #[tokio::test]
    async fn ollama_provider_health_succeeds_against_mock_server() {
        let app = Router::new().route("/api/tags", get(|| async { "{\"models\":[]}" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = temp_dir("ollama");
        let provider = OllamaProvider {
            base_url: format!("http://{addr}"),
            pm: Arc::new(ProcessManager::new()),
        };
        let ctx = EnvContext {
            project_id: "proj_1".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
        };
        let spec = ServiceSpec {
            id: "local-llm".into(),
            label: "Ollama".into(),
            provider: "ollama".into(),
            workdir: ".".into(),
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: true,
            port: None,
        };
        let health = provider.health(&ctx, &spec).await;
        assert!(health.healthy);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn env_orchestrator_exec_injects_no_proxy() {
        let dir = temp_dir("exec");
        fs::write(
            dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"main\"\nlabel = \"Main\"\nprovider = \"uv\"\nworkdir = \".\"\n",
        )
        .unwrap();

        let recipe = load_workspace_recipe(&dir).unwrap();
        let scoped_env = wpmmcc_runtime_mgr::build_scoped_env(&dir, &dir, "auto");
        let ctx = EnvContext {
            project_id: "proj_exec".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
        };

        let orch = EnvOrchestrator::default();
        let cmd = if cfg!(target_os = "windows") {
            "echo %NO_PROXY%"
        } else {
            "echo \"$NO_PROXY\""
        };
        let res = orch.exec_service(&ctx, &recipe, None, cmd).await.unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.excerpt.contains("127.0.0.1"));
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn managed_service_spawns_records_pid_redacts_logs_and_stops_cleanly() {
        let dir = temp_dir("managed");
        let start_cmd = if cfg!(target_os = "windows") {
            "echo booting token=sk-secretvalue1234567890 & ping -n 10 127.0.0.1 >nul"
        } else {
            "echo \"booting PORT=$PORT token=sk-secretvalue1234567890\"; sleep 10"
        };
        let spec = ServiceSpec {
            id: "api".into(),
            label: "Managed API".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            start_cmd: Some(start_cmd.to_string()),
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
        };
        let recipe = WorkspaceRecipe {
            schema_version: "1.0".into(),
            profile: ProjectProfile::Web,
            services: vec![spec.clone()],
        };
        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("api".to_string(), 18421);

        let ctx = EnvContext {
            project_id: "proj_managed".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports,
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.resolve("mise");
        let up_msg = prov.up(&ctx, &spec).await.unwrap();
        assert!(up_msg.contains("18421"));

        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(read_pid_record(&dir, "api").is_some());

        let logs = orch.logs(&ctx, &recipe, Some("api"));
        assert!(!logs.excerpt.contains("sk-secretvalue1234567890"));
        assert!(logs.excerpt.contains("***REDACTED***"));

        let down_msg = prov.down(&ctx, &spec).await.unwrap();
        assert!(down_msg.contains("已停止"));
        assert!(read_pid_record(&dir, "api").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn caddy_provider_generates_caddyfile_and_manages_lifecycle() {
        let dir = temp_dir("caddy");
        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();

        #[cfg(not(target_os = "windows"))]
        {
            use std::os::unix::fs::PermissionsExt;
            let script = fake_bin.join("caddy");
            fs::write(&script, "#!/bin/sh\nsleep 15\n").unwrap();
            fs::set_permissions(&script, fs::Permissions::from_mode(0o755)).unwrap();
        }
        #[cfg(target_os = "windows")]
        {
            let script = fake_bin.join("caddy.exe");
            // On Windows, fallback to start_cmd if fake exe is not a PE binary
            let _ = fs::write(&script, b"stub");
        }

        let mut path_entries = vec![fake_bin.clone()];
        if let Some(sys_path) = std::env::var_os("PATH") {
            path_entries.extend(std::env::split_paths(&sys_path));
        }
        let mut scoped_env = BTreeMap::new();
        scoped_env.insert(
            "PATH".to_string(),
            std::env::join_paths(path_entries)
                .unwrap()
                .to_string_lossy()
                .to_string(),
        );

        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("edge".to_string(), 18480);

        let spec = ServiceSpec {
            id: "edge".into(),
            label: "Caddy Edge".into(),
            provider: "caddy".into(),
            workdir: ".".into(),
            start_cmd: if cfg!(target_os = "windows") {
                Some("ping -n 10 127.0.0.1 >nul".into())
            } else {
                None
            },
            health_url: Some("http://127.0.0.1:18481".into()),
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
        };
        let ctx = EnvContext {
            project_id: "proj_caddy".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports,
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.resolve("caddy");
        let up_msg = prov.up(&ctx, &spec).await.unwrap();
        assert!(up_msg.contains("18480"));
        #[cfg(not(target_os = "windows"))]
        {
            let cfg_text = fs::read_to_string(dir.join(".wpmmcc-dev/runtime/Caddyfile.edge")).unwrap();
            assert!(cfg_text.contains("reverse_proxy http://127.0.0.1:18481"));
        }

        let down_msg = prov.down(&ctx, &spec).await.unwrap();
        assert!(down_msg.contains("已停止"));
        assert!(read_pid_record(&dir, "edge").is_none());
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn ollama_provider_pulls_missing_models_against_mock_server() {
        let pulled_models: Arc<StdMutex<Vec<String>>> = Arc::new(StdMutex::new(Vec::new()));
        let pulled_ref = pulled_models.clone();

        let app = Router::new()
            .route(
                "/api/tags",
                get(|| async { r#"{"models":[{"name":"llama3.2:3b"}]}"# }),
            )
            .route(
                "/api/pull",
                post(move |Json(payload): Json<serde_json::Value>| {
                    let target = pulled_ref.clone();
                    async move {
                        if let Some(name) = payload.get("name").and_then(|v| v.as_str()) {
                            target.lock().unwrap().push(name.to_string());
                        }
                        Json(serde_json::json!({ "status": "success" }))
                    }
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = temp_dir("ollama-pull");
        let pm = Arc::new(ProcessManager::new());
        let provider = OllamaProvider {
            base_url: format!("http://{addr}"),
            pm,
        };
        let ctx = EnvContext {
            project_id: "proj_ai".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
        };
        let spec = ServiceSpec {
            id: "llm".into(),
            label: "Ollama".into(),
            provider: "ollama".into(),
            workdir: ".".into(),
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec!["llama3.2:3b".into(), "qwen2.5-coder:7b".into()],
            optional: false,
            port: None,
        };

        let msg = provider.up(&ctx, &spec).await.unwrap();
        assert!(msg.contains("qwen2.5-coder:7b"));
        let pulled = pulled_models.lock().unwrap().clone();
        assert_eq!(pulled, vec!["qwen2.5-coder:7b".to_string()]);
        let _ = fs::remove_dir_all(dir);
    }
}
