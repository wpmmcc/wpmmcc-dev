//! Composable multi-engine environment orchestration (`EnvironmentProvider` trait),
//! `workspace.toml` parsing, managed child process lifecycle, secret log redaction,
//! and smart head-error log compression.

pub mod app_hw;
mod compose_cleanup;
mod compose_isolation;
mod compose_residency;
pub use compose_isolation::validate_docker_config;
mod ollama;
pub mod process_mgr;
pub use compose_cleanup::{
    ComposeCleanup, list_docker_images, list_docker_images_with_env, prune_dangling_docker_images,
    prune_dangling_docker_images_with_env,
};
pub use ollama::OllamaProvider;
pub use toml;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
pub use process_mgr::{
    ServicePidRecord, cleanup_orphan_services_for_project, detect_binary_in_path,
    is_allowed_child_env_key, is_pid_alive, project_process_env, quote_executable_for_shell,
    quote_shell_arg, resolve_binary_in_dirs, resolve_workdir_in_project,
    rewrite_command_for_managed_runtimes, sanitize_child_env, sanitize_std_child_env,
    shell_command, validate_declared_runtimes_satisfiable, verify_pid_matches_record,
};
use process_mgr::{ProcessManager, atomic_write_bytes, read_pid_record, read_service_logs};
use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;
#[cfg(test)]
use wpmmcc_protocol::ProjectProfile;
pub use wpmmcc_recipe_parser::{ServiceSpec, WorkspaceRecipe, is_compose_provider};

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
    #[error("Runtime missing: {0}")]
    RuntimeMissing(String),
    #[error("Environment unavailable: {0}")]
    Unavailable(String),
    #[error("Operation cancelled: {0}")]
    Cancelled(String),
    #[error("Resource busy: {0}")]
    ResourceBusy(String),
}

impl From<wpmmcc_recipe_parser::RecipeError> for EnvError {
    fn from(err: wpmmcc_recipe_parser::RecipeError) -> Self {
        EnvError::Recipe(err.0)
    }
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
    pub explicit_env_keys: BTreeSet<String>,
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

/// Normalize supported provider names & aliases, explicitly rejecting unsupported or unimplemented engines.
pub fn normalize_provider_name(provider: &str) -> Result<&'static str, EnvError> {
    wpmmcc_recipe_parser::normalize_provider_name(provider).map_err(Into::into)
}

/// Strictly validate a parsed `WorkspaceRecipe` (schema version, unknown fields, supported providers, sandbox paths).
pub fn validate_workspace_recipe(recipe: &WorkspaceRecipe) -> Result<(), EnvError> {
    wpmmcc_recipe_parser::validate_workspace_recipe(recipe).map_err(Into::into)
}

/// Parse and strictly validate raw `workspace.toml` text.
pub fn parse_and_validate_workspace_recipe(raw: &str) -> Result<WorkspaceRecipe, EnvError> {
    wpmmcc_recipe_parser::parse_and_validate_workspace_recipe(raw).map_err(Into::into)
}

/// Parse and strictly validate `<project_root>/workspace.toml`.
pub fn load_workspace_recipe(project_root: &Path) -> Result<WorkspaceRecipe, EnvError> {
    let raw = fs::read_to_string(project_root.join("workspace.toml"))?;
    parse_and_validate_workspace_recipe(&raw)
}

/// Extract unique required environment variable names from `${VAR:?...}` interpolation patterns
/// in Docker/Podman Compose files.
pub fn extract_required_compose_vars(compose_text: &str) -> Vec<String> {
    static REQ_VAR_RE: OnceLock<Regex> = OnceLock::new();
    let re = REQ_VAR_RE
        .get_or_init(|| Regex::new(r"\$\{([A-Za-z_][A-Za-z0-9_]*):\?[^}]*\}").unwrap());
    let mut vars = Vec::new();
    for cap in re.captures_iter(compose_text) {
        if let Some(m) = cap.get(1) {
            let name = m.as_str().to_string();
            if !vars.contains(&name) {
                vars.push(name);
            }
        }
    }
    vars
}

const MAX_JSON_ESCAPE_REDACT_DEPTH: usize = 3;

fn redact_json_escaped_strings(input: &str, depth: usize) -> String {
    if depth == 0 || !input.contains("\\\"") {
        return input.to_string();
    }
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    let mut last_copied = 0usize;

    while i < bytes.len() {
        if bytes[i] == b'"' {
            let start = i;
            i += 1;
            let mut escaped = false;
            let mut saw_escaped_quote = false;
            let mut end_quote = None;
            while i < bytes.len() {
                let b = bytes[i];
                if escaped {
                    if b == b'"' {
                        saw_escaped_quote = true;
                    }
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    end_quote = Some(i + 1);
                    break;
                } else if b == b'\n' || b == b'\r' {
                    break;
                }
                i += 1;
            }
            if let Some(end) = end_quote {
                i = end;
                if saw_escaped_quote
                    && let Ok(decoded) = serde_json::from_str::<String>(&input[start..end])
                {
                    let scrubbed_inner = redact_secrets_with_depth(&decoded, depth - 1);
                    if scrubbed_inner != decoded
                        && let Ok(reencoded) = serde_json::to_string(&scrubbed_inner)
                    {
                        out.push_str(&input[last_copied..start]);
                        out.push_str(&reencoded);
                        last_copied = end;
                    }
                }
                continue;
            }
        }
        i += 1;
    }

    if last_copied == 0 {
        input.to_string()
    } else {
        out.push_str(&input[last_copied..]);
        out
    }
}

fn replace_current_user_home_paths(mut text: String) -> String {
    let mut home_candidates: Vec<String> = Vec::new();
    let mut push_home = |p: PathBuf| {
        let raw = p.to_string_lossy().trim_end_matches(['/', '\\']).to_string();
        if raw.len() <= 1 {
            return;
        }
        if !home_candidates.contains(&raw) {
            home_candidates.push(raw.clone());
        }
        let fwd = raw.replace('\\', "/");
        if fwd.len() > 1 && !home_candidates.contains(&fwd) {
            home_candidates.push(fwd);
        }
        let json_esc = raw.replace('\\', "\\\\");
        if json_esc != raw && json_esc.len() > 1 && !home_candidates.contains(&json_esc) {
            home_candidates.push(json_esc);
        }
    };
    if let Some(h) = dirs::home_dir() {
        push_home(h);
    }
    for var in ["HOME", "USERPROFILE"] {
        if let Some(val) = std::env::var_os(var)
            && !val.is_empty()
        {
            push_home(PathBuf::from(val));
        }
    }
    // Replace longer forms first (e.g. JSON double-escaped before single backslash).
    home_candidates.sort_by_key(|a| std::cmp::Reverse(a.len()));
    for home in home_candidates {
        if text.contains(&home) {
            text = text.replace(&home, "~");
        }
    }
    text
}

fn redact_secrets_with_depth(input: &str, depth: usize) -> String {
    static PATTERNS: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let regexes = PATTERNS.get_or_init(|| {
        vec![
            (Regex::new(r"sk-[A-Za-z0-9_-]{12,}").unwrap(), "***REDACTED***"),
            (
                Regex::new(r"(sk|rk)_(live|test)_[A-Za-z0-9]{10,}").unwrap(),
                "***REDACTED***",
            ),
            (
                Regex::new(r"whsec_[A-Za-z0-9]{10,}").unwrap(),
                "***REDACTED***",
            ),
            (Regex::new(r"ghp_[A-Za-z0-9]{12,}").unwrap(), "***REDACTED***"),
            (
                Regex::new(r"github_pat_[A-Za-z0-9_]{20,}").unwrap(),
                "***REDACTED***",
            ),
            (Regex::new(r"gho_[A-Za-z0-9]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"ghu_[A-Za-z0-9]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"ghs_[A-Za-z0-9]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"glpat-[A-Za-z0-9\-_]{12,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"npm_[A-Za-z0-9]{20,}").unwrap(), "***REDACTED***"),
            (
                Regex::new(r"xox[baprs]-[A-Za-z0-9-]{10,}").unwrap(),
                "***REDACTED***",
            ),
            (Regex::new(r"ptr_[A-Za-z0-9_-]{8,}").unwrap(), "***REDACTED***"),
            (Regex::new(r"AKIA[0-9A-Z]{16}").unwrap(), "***REDACTED***"),
            (
                Regex::new(
                    r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
                )
                .unwrap(),
                "***REDACTED_PRIVATE_KEY***",
            ),
            (
                Regex::new(r"(?i)Bearer\s+[A-Za-z0-9._\-]{8,}").unwrap(),
                "Bearer ***REDACTED***",
            ),
            // Remote panel auth headers (`1Panel-Token`, `X-API-Key`, etc.)
            (
                Regex::new(
                    r#"(?im)(^|[\s,{])(1Panel-Token|X-API-Key|X-Api-Secret)[ \t]*:[ \t]*([^\r\n"'}\]]+)"#,
                )
                .unwrap(),
                "${1}${2}: ***REDACTED***",
            ),
            // DB / broker URIs (keep user visible, scrub password)
            (
                Regex::new(
                    r"(?i)\b(postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://([^:\s/@]+):([^@\s/]+)@",
                )
                .unwrap(),
                "$1://$2:***REDACTED***@",
            ),
            // Generic URL embedded credentials (`https://user:pass@host` -> `https://***:***@host`)
            (
                Regex::new(
                    r#"(?i)\b(https?|wss?|ftps?)://([^:\s/@"'`<>]+):([^@\s/"'`<>]+)@"#,
                )
                .unwrap(),
                "$1://***:***@",
            ),
            // Sensitive URL query / fragment parameters
            (
                Regex::new(
                    r#"(?i)([?&#])(token|access_token|refresh_token|id_token|api_key|apikey|secret|password|passwd|code|sig|signature|x-amz-(?:credential|signature|security-token))=([^&\s#"'`<>\\]+)"#,
                )
                .unwrap(),
                "${1}${2}=***REDACTED***",
            ),
            // HTTP Cookie / Set-Cookie header lines
            (
                Regex::new(
                    r#"(?im)(^|[\s,{])((?:Set-)?Cookie)[ \t]*:[ \t]*([^\r\n"'}\]]+)"#,
                )
                .unwrap(),
                "${1}${2}: ***REDACTED***",
            ),
            // Environment / key=value secret assignments (skip `?`/`&`/`#` URL query prefixes already handled above)
            (
                Regex::new(
                    r#"(?i)(^|[^A-Za-z0-9_?&#-])([A-Z0-9_-]*(?:PASSWORD|PASSWD|PASS|PASSPHRASE|SECRET|API_KEY|TOKEN|PRIVATE_KEY|PRIVKEY)[A-Z0-9_-]*|DATABASE_URL|REDIS_URL)[ \t]*=[ \t]*(?:"[^"\r\n]+"|'[^'\r\n]+'|[^\s,;'"]+)"#,
                )
                .unwrap(),
                "${1}${2}=***REDACTED***",
            ),
            // JSON string fields
            (
                Regex::new(
                    r#"(?i)"(password|passwd|passphrase|secret|api_key|apikey|api_secret|access_token|refresh_token|auth_token|id_token|session_token|webhook_token|bearer_token|csrf_token|token|jwt|client_secret|client_key|private_key|ssh_privkey|ssh_passphrase|ssh_password|panel_api_token|cookie|set-cookie|set_cookie|authorization)"\s*:\s*"[^"]+""#,
                )
                .unwrap(),
                "\"$1\":\"***REDACTED***\"",
            ),
            // Fallback for bare/truncated JSON-escaped fields without outer enclosing quotes
            (
                Regex::new(
                    r#"(?i)\\"(password|passwd|passphrase|secret|api_key|apikey|api_secret|access_token|refresh_token|auth_token|id_token|session_token|webhook_token|bearer_token|csrf_token|token|jwt|client_secret|client_key|private_key|ssh_privkey|ssh_passphrase|ssh_password|panel_api_token|cookie|set-cookie|set_cookie|authorization)\\"\s*:\s*\\"[^"\\]+\\""#,
                )
                .unwrap(),
                "\\\"$1\\\":\\\"***REDACTED***\\\"",
            ),
            // Generic home directory paths (Windows JSON-escaped, Windows raw, Windows slash, POSIX)
            (
                Regex::new(r#"(?i)[A-Z]:\\\\Users\\\\[^\\\s"'`<>|;,)\]}]+"#).unwrap(),
                "~",
            ),
            (
                Regex::new(r#"(?i)[A-Z]:\\Users\\[^\\\s"'`<>|;,)\]}]+"#).unwrap(),
                "~",
            ),
            (
                Regex::new(r#"(?i)[A-Z]:/Users/[^/\s"'`<>|;,)\]}]+"#).unwrap(),
                "~",
            ),
            (
                Regex::new(r#"(^|[\s"'`(=,:;\[{]|file://)/(?:Users|home)/[^/\s"'`<>|;,)\]}]+"#)
                    .unwrap(),
                "${1}~",
            ),
        ]
    });

    let mut out = redact_json_escaped_strings(input, depth);
    out = replace_current_user_home_paths(out);
    for (re, repl) in regexes {
        out = re.replace_all(&out, *repl).into_owned();
    }
    out
}

/// Scrub API keys, tokens, DB/broker/URL credentials, sensitive URL query params, Cookie headers,
/// env vars, home directory paths, and nested JSON-escaped secrets before logs leave local storage (`A10`).
pub fn redact_secrets(input: &str) -> String {
    redact_secrets_with_depth(input, MAX_JSON_ESCAPE_REDACT_DEPTH)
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

fn read_redacted_log_tail(log_path: &Path, max_lines: usize, max_bytes: usize) -> String {
    let Ok(mut f) = fs::File::open(log_path) else {
        return "(暂无日志输出)".to_string();
    };
    let read_cap: u64 = 16_384;
    if let Ok(meta) = f.metadata()
        && meta.is_file()
        && meta.len() > read_cap
    {
        let _ = f.seek(SeekFrom::End(-(read_cap as i64)));
    }
    let mut buf = Vec::new();
    let _ = f.take(read_cap).read_to_end(&mut buf);
    let raw = String::from_utf8_lossy(&buf);
    if raw.trim().is_empty() {
        return "(暂无日志输出)".to_string();
    }
    // Redact BEFORE truncating so no partial secret leaks across a cut boundary.
    let redacted = redact_secrets(&raw);
    let lines: Vec<&str> = redacted.lines().collect();
    let start = lines.len().saturating_sub(max_lines);
    let mut tail = lines[start..].join("\n");
    if tail.len() > max_bytes {
        let mut cut = tail.len().saturating_sub(max_bytes);
        while cut < tail.len() && !tail.is_char_boundary(cut) {
            cut += 1;
        }
        tail = format!("... [head trimmed] ...\n{}", &tail[cut..]);
    }
    tail
}

/// Post-spawn readiness probe (`A9`): polls `health_url` (HTTP 2xx) or `port` (TCP connect on
/// `127.0.0.1:<port>`) up to `timeout`. On timeout, returns an actionable error containing the
/// probed URL/port plus the **redacted tail** of `log_path`.
pub async fn probe_service_readiness(
    health_url: Option<&str>,
    port: Option<u16>,
    log_path: &Path,
    timeout: Duration,
) -> Result<(), String> {
    let clean_url = health_url.map(str::trim).filter(|s| !s.is_empty());
    let clean_port = port.filter(|&p| p > 0);
    if clean_url.is_none() && clean_port.is_none() {
        return Ok(());
    }

    let deadline = Instant::now() + timeout;
    let mut last_err = String::from("not ready yet");

    loop {
        if let Some(url) = clean_url {
            let remaining_ms = deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .clamp(200, 1000) as u64;
            let (ok, detail) = probe_http_health(url, remaining_ms).await;
            if ok {
                return Ok(());
            }
            last_err = detail;
        } else if let Some(p) = clean_port {
            let connect_budget = deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_millis(500))
                .max(Duration::from_millis(50));
            match tokio::time::timeout(
                connect_budget,
                tokio::net::TcpStream::connect(("127.0.0.1", p)),
            )
            .await
            {
                Ok(Ok(_stream)) => return Ok(()),
                Ok(Err(e)) => last_err = e.to_string(),
                Err(_) => last_err = "TCP connect timed out".to_string(),
            }
        }

        let now = Instant::now();
        if now >= deadline {
            let target_desc = match (clean_url, clean_port) {
                (Some(u), _) => u.to_string(),
                (None, Some(p)) => format!("127.0.0.1:{p}"),
                (None, None) => unreachable!(),
            };
            let redacted_tail = read_redacted_log_tail(log_path, 30, 4096);
            return Err(format!(
                "服务就绪探针超时 ({target_desc}, last_error={last_err})。最近日志(已脱敏):\n{redacted_tail}"
            ));
        }
        let sleep_dur = Duration::from_millis(80).min(deadline.saturating_duration_since(now));
        tokio::time::sleep(sleep_dur).await;
    }
}

/// Result of shared JS package manager resolution (`A9`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsPackageManagerResolution {
    pub manager: String,
    pub source: String,
    #[serde(default)]
    pub version: Option<String>,
    pub binary_path: PathBuf,
    pub install_args: Vec<String>,
    #[serde(default)]
    pub lockfile: Option<String>,
}

fn parse_js_pm_spec(raw: &str) -> Option<(String, Option<String>)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let without_hash = trimmed.split('+').next().unwrap_or(trimmed).trim();
    let (name_raw, ver_opt) = match without_hash.split_once('@') {
        Some((n, v)) => {
            let v_clean = v.trim();
            (n.trim(), (!v_clean.is_empty()).then(|| v_clean.to_string()))
        }
        None => (without_hash, None),
    };
    let normalized = name_raw.to_ascii_lowercase();
    if matches!(normalized.as_str(), "pnpm" | "yarn" | "bun" | "npm") {
        Some((normalized, ver_opt))
    } else {
        None
    }
}

fn detect_declared_js_pm(
    project_root: &Path,
) -> (String, String, Option<String>, Option<String>) {
    // Priority 1: `workspace.toml` (`[extensions].package_manager`, `[services.extensions].package_manager`, or `[services.runtimes]`)
    if let Ok(recipe) = load_workspace_recipe(project_root) {
        if let Some(raw) = recipe
            .extensions
            .get("package_manager")
            .and_then(|v| v.as_str())
            && let Some((mgr, ver)) = parse_js_pm_spec(raw)
        {
            return (mgr, "workspace.toml".to_string(), ver, None);
        }
        for svc in &recipe.services {
            if let Some(raw) = svc
                .extensions
                .get("package_manager")
                .and_then(|v| v.as_str())
                && let Some((mgr, ver)) = parse_js_pm_spec(raw)
            {
                return (mgr, "workspace.toml".to_string(), ver, None);
            }
            if let Some(raw) = svc.runtimes.get("package_manager")
                && let Some((mgr, ver)) = parse_js_pm_spec(raw)
            {
                return (mgr, "workspace.toml".to_string(), ver, None);
            }
            for mgr_key in ["pnpm", "yarn", "bun", "npm"] {
                if let Some(ver) = svc.runtimes.get(mgr_key) {
                    let clean_ver = ver.trim();
                    return (
                        mgr_key.to_string(),
                        "workspace.toml".to_string(),
                        (!clean_ver.is_empty()).then(|| clean_ver.to_string()),
                        None,
                    );
                }
            }
        }
    }

    // Priority 2: `package.json#packageManager`
    let pkg_json = project_root.join("package.json");
    if pkg_json.is_file()
        && let Ok(raw) = fs::read_to_string(&pkg_json)
        && let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(pm_str) = val.get("packageManager").and_then(|v| v.as_str())
        && let Some((mgr, ver)) = parse_js_pm_spec(pm_str)
    {
        return (mgr, "package.json".to_string(), ver, None);
    }

    // Priority 3: Lockfiles (`pnpm-lock.yaml`, `yarn.lock`, `bun.lockb`/`bun.lock`, `package-lock.json`)
    for (lock_name, mgr) in [
        ("pnpm-lock.yaml", "pnpm"),
        ("yarn.lock", "yarn"),
        ("bun.lockb", "bun"),
        ("bun.lock", "bun"),
        ("package-lock.json", "npm"),
    ] {
        if project_root.join(lock_name).is_file() {
            return (
                mgr.to_string(),
                "lockfile".to_string(),
                None,
                Some(lock_name.to_string()),
            );
        }
    }

    // Priority 4: Default `npm`
    ("npm".to_string(), "default".to_string(), None, None)
}

/// Resolve the JS package manager for `project_root` (`A9`), checking priority:
/// `workspace.toml` -> `package.json#packageManager` -> lockfiles -> `npm`.
/// If the declared tool is missing on `PATH`/managed runtimes, returns an actionable error
/// instead of silently swapping to a different package manager.
pub fn resolve_js_package_manager(
    project_root: &Path,
) -> Result<JsPackageManagerResolution, EnvError> {
    resolve_js_package_manager_with_env(project_root, &BTreeMap::new())
}

/// Resolve the JS package manager using `scoped_env` (`WPMMCC_BIN_DIR` + `PATH`).
pub fn resolve_js_package_manager_with_env(
    project_root: &Path,
    scoped_env: &BTreeMap<String, String>,
) -> Result<JsPackageManagerResolution, EnvError> {
    let (manager, source, version, lockfile) = detect_declared_js_pm(project_root);
    let Some(binary_path) = detect_binary_in_path(&manager, scoped_env) else {
        let ver_hint = version
            .as_deref()
            .map(|v| format!("@{v}"))
            .unwrap_or_default();
        let src_desc = match lockfile.as_deref() {
            Some(lf) => format!("{source} ({lf})"),
            None => source,
        };
        return Err(EnvError::RuntimeMissing(format!(
            "runtime missing: `{manager}{ver_hint}`（由 {src_desc} 声明，但未在 PATH 或托管运行时目录中找到 `{manager}`；拒绝静默替换为其他包管理器，请先安装 `{manager}` 后重试）"
        )));
    };
    Ok(JsPackageManagerResolution {
        manager,
        source,
        version,
        binary_path,
        install_args: vec!["install".to_string()],
        lockfile,
    })
}

pub const PREPARE_PENDING_REL_PATH: &str = ".wpmmcc-dev/prepare-pending.json";
pub const PREPARE_FINGERPRINT_REL_PATH: &str = ".wpmmcc-dev/prepare-fingerprint.json";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PreparePendingMarker {
    pub started_at: String,
    pub target_service: String,
    pub fingerprint: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrepareFingerprintRecord {
    pub completed_at: String,
    pub target_service: String,
    pub fingerprint: String,
}

const DEPENDENCY_FINGERPRINT_FILES: &[&str] = &[
    "Cargo.lock",
    "Cargo.toml",
    "bun.lock",
    "bun.lockb",
    "composer.json",
    "composer.lock",
    "go.mod",
    "go.sum",
    "package-lock.json",
    "package.json",
    "platformio.ini",
    "pnpm-lock.yaml",
    "pubspec.lock",
    "pubspec.yaml",
    "pyproject.toml",
    "requirements.txt",
    "uv.lock",
    "workspace.toml",
    "yarn.lock",
];

/// Compute a deterministic SHA-256 hex fingerprint over known dependency manifests and lockfiles
/// under `project_root` (`A9`).
pub fn compute_dependency_fingerprint(project_root: &Path) -> Result<String, EnvError> {
    let mut hasher = Sha256::new();
    for rel in DEPENDENCY_FINGERPRINT_FILES {
        let p = project_root.join(rel);
        if p.is_file() {
            let bytes = fs::read(&p)?;
            hasher.update(rel.as_bytes());
            hasher.update([0u8]);
            hasher.update((bytes.len() as u64).to_le_bytes());
            hasher.update(&bytes);
            hasher.update([0xffu8]);
        }
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Read the active `.wpmmcc-dev/prepare-pending.json` marker if an interrupted/failed prepare left one.
pub fn read_prepare_pending_marker(project_root: &Path) -> Option<PreparePendingMarker> {
    let path = project_root.join(PREPARE_PENDING_REL_PATH);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
}

/// Read the last completed `.wpmmcc-dev/prepare-fingerprint.json` record.
pub fn read_prepare_fingerprint(project_root: &Path) -> Option<PrepareFingerprintRecord> {
    let path = project_root.join(PREPARE_FINGERPRINT_REL_PATH);
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str(&raw).ok()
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

/// Resolve the effective listening port for `spec`:
/// Priority 1: dynamically leased conflict-free port from `ctx.allocated_ports`.
/// Priority 2: static fallback `spec.port` declared in `workspace.toml`.
pub fn effective_service_port(ctx: &EnvContext, spec: &ServiceSpec) -> Option<u32> {
    ctx.allocated_ports.get(&spec.id).copied().or(spec.port)
}

fn sanitize_env_ident(service_id: &str) -> String {
    service_id
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

/// Build `PORT`, `WPMMCC_PORT`, and `WPMMCC_PORT_<UPPER_SVC_ID>` environment overrides for a service.
pub fn service_port_env_vars(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    override_port: Option<u32>,
) -> BTreeMap<String, String> {
    let mut vars = BTreeMap::new();
    for (sid, port) in &ctx.allocated_ports {
        vars.insert(
            format!("WPMMCC_PORT_{}", sanitize_env_ident(sid)),
            port.to_string(),
        );
    }
    if let Some(port) = override_port.or_else(|| effective_service_port(ctx, spec)) {
        let port_str = port.to_string();
        vars.insert("PORT".to_string(), port_str.clone());
        vars.insert("WPMMCC_PORT".to_string(), port_str.clone());
        vars.insert(
            format!("WPMMCC_PORT_{}", sanitize_env_ident(&spec.id)),
            port_str,
        );
    }
    vars
}

fn should_preserve_scoped_key(ctx: &EnvContext, already_scoped: bool, key: &str) -> bool {
    (ctx.explicit_env_keys.contains(key) || already_scoped) && ctx.scoped_env.contains_key(key)
}

/// Produce a service-scoped `EnvContext` with `WPMMCC_SERVICE_ID` and per-service port vars
/// overwriting any first-service defaults in `ctx.scoped_env` (or clearing them if portless),
/// while preserving explicit user-supplied overrides (`ctx.explicit_env_keys`) identically across
/// both `all` and targeted service calls (and preserving already-scoped caller overrides).
pub fn service_scoped_context(ctx: &EnvContext, spec: &ServiceSpec) -> EnvContext {
    let mut scoped_env = ctx.scoped_env.clone();
    let already_scoped = scoped_env
        .get("WPMMCC_SERVICE_ID")
        .map(|id| id == &spec.id)
        .unwrap_or(false);
    if effective_service_port(ctx, spec).is_none() {
        for key in ["PORT", "WPMMCC_PORT", "APP_PORT"] {
            if !should_preserve_scoped_key(ctx, already_scoped, key) {
                scoped_env.remove(key);
            }
        }
    }
    scoped_env.insert("WPMMCC_SERVICE_ID".to_string(), spec.id.clone());
    for (k, v) in service_port_env_vars(ctx, spec, None) {
        if should_preserve_scoped_key(ctx, already_scoped, &k) {
            scoped_env.entry(k).or_insert(v);
        } else {
            scoped_env.insert(k, v);
        }
    }
    EnvContext {
        project_id: ctx.project_id.clone(),
        project_root: ctx.project_root.clone(),
        scoped_env,
        allocated_ports: ctx.allocated_ports.clone(),
        explicit_env_keys: ctx.explicit_env_keys.clone(),
    }
}

/// Interpolate `{{port}}` (current service's effective port) and `{{port:<other_svc_id>}}`
/// (another service's leased port from `ctx.allocated_ports`) inside commands or health URLs.
pub fn interpolate_service_placeholders(raw: &str, ctx: &EnvContext, spec: &ServiceSpec) -> String {
    static OTHER_PORT_RE: OnceLock<Regex> = OnceLock::new();
    let mut out = if let Some(port) = effective_service_port(ctx, spec) {
        raw.replace("{{port}}", &port.to_string())
    } else {
        raw.to_string()
    };

    if out.contains("{{port:") {
        let re = OTHER_PORT_RE
            .get_or_init(|| Regex::new(r"\{\{port:([A-Za-z0-9_-]+)\}\}").unwrap());
        out = re
            .replace_all(&out, |caps: &regex::Captures<'_>| {
                let target_id = &caps[1];
                if let Some(p) = ctx.allocated_ports.get(target_id) {
                    p.to_string()
                } else if target_id == spec.id
                    && let Some(p) = spec.port
                {
                    p.to_string()
                } else {
                    caps[0].to_string()
                }
            })
            .into_owned();
    }

    out
}

pub(crate) async fn start_managed_provider(
    pm: &ProcessManager,
    ctx: &EnvContext,
    spec: &ServiceSpec,
    label: &str,
) -> Result<String, EnvError> {
    let port = effective_service_port(ctx, spec);
    if let Some(cmd) = spec.start_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
        let interpolated = interpolate_service_placeholders(cmd, ctx, spec);
        let rec = pm.spawn_service(ctx, spec, &interpolated, port).await?;
        Ok(format!(
            "{label} `{}` 已启动 (PID {}{})",
            spec.id,
            rec.pid,
            rec.port.map(|p| format!(", PORT {p}")).unwrap_or_default(),
        ))
    } else {
        Ok(format!(
            "{label} `{}` 仅已登记环境配方（未配置 start_cmd，未启动后台进程）",
            spec.id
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
        detect_binary("uv", ctx)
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
        let docker = detect_binary("docker", ctx);
        if docker.available {
            return ProviderStatus {
                provider_id: "podman-compose".to_string(),
                available: true,
                detail: format!("Docker Engine CLI ({})", docker.detail),
            };
        }
        ProviderStatus {
            provider_id: "podman-compose".to_string(),
            available: false,
            detail: "Docker CLI not found in managed bin_dir or PATH".to_string(),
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
        let container_workdir = spec
            .extensions
            .get("container_workdir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty());
        exec_compose_service_with_options(
            ctx,
            spec,
            command,
            container_workdir,
            &BTreeMap::new(),
            Duration::from_secs(60),
        )
        .await
    }
    async fn health(&self, ctx: &EnvContext, spec: &ServiceSpec) -> ServiceHealth {
        compose_service_health(self.id(), ctx, spec).await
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
        let port = effective_service_port(ctx, spec).unwrap_or(18080);

        if let Some(cmd) = spec.start_cmd.as_deref().filter(|s| !s.trim().is_empty()) {
            let interpolated = interpolate_service_placeholders(cmd, ctx, spec);
            let rec = self.pm.spawn_service(ctx, spec, &interpolated, Some(port)).await?;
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
        let interpolated_health = spec
            .health_url
            .as_deref()
            .map(|u| interpolate_service_placeholders(u, ctx, spec));
        let upstream = interpolated_health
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
            "{} run --config {} --adapter caddyfile",
            quote_executable_for_shell(Path::new(&caddy_det.detail), cfg!(target_os = "windows")),
            quote_executable_for_shell(&caddyfile_path, cfg!(target_os = "windows")),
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
    /// Strictly resolve a provider name or alias, returning `EnvError::Recipe` for unsupported engines.
    pub fn try_resolve(&self, provider_name: &str) -> Result<&dyn EnvironmentProvider, EnvError> {
        let normalized = normalize_provider_name(provider_name)?;
        self.providers
            .iter()
            .find(|p| p.id() == normalized)
            .map(|p| p.as_ref())
            .ok_or_else(|| {
                EnvError::Recipe(format!("不支持或未注册的环境引擎 `{provider_name}`"))
            })
    }

    pub async fn status(&self, ctx: &EnvContext, recipe: &WorkspaceRecipe) -> Vec<ServiceHealth> {
        let mut out = Vec::new();
        for svc in &recipe.services {
            let svc_ctx = service_scoped_context(ctx, svc);
            let p = match self.try_resolve(&svc.provider) {
                Ok(prov) => prov,
                Err(err) => {
                    out.push(ServiceHealth {
                        service_id: svc.id.clone(),
                        provider: svc.provider.clone(),
                        healthy: false,
                        detail: err.to_string(),
                        port: effective_service_port(&svc_ctx, svc),
                    });
                    continue;
                }
            };
            let det = p.detect(&svc_ctx).await;
            let mut h = p.health(&svc_ctx, svc).await;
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
        self.exec_service_with_cancel(ctx, recipe, service_id, command, None)
            .await
    }

    pub async fn exec_service_with_cancel(
        &self,
        ctx: &EnvContext,
        recipe: &WorkspaceRecipe,
        service_id: Option<&str>,
        command: &str,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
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
                prepare_cmd: None,
                start_cmd: None,
                health_url: None,
                compose_file: None,
                compose_service: None,
                models: vec![],
                optional: false,
                port: None,
                runtimes: BTreeMap::new(),
                exec_allowlist: Vec::new(),
                extensions: BTreeMap::new(),
                extra_unknown_fields: BTreeMap::new(),
            }),
        };
        let svc_ctx = service_scoped_context(ctx, &spec);
        let _ = self.try_resolve(&spec.provider)?;
        if is_compose_provider(&spec.provider) {
            let container_workdir = spec
                .extensions
                .get("container_workdir")
                .and_then(|v| v.as_str())
                .map(str::trim)
                .filter(|s| !s.is_empty());
            exec_compose_service_with_options_and_cancel(
                &svc_ctx,
                &spec,
                command,
                container_workdir,
                &BTreeMap::new(),
                Duration::from_secs(60),
                cancel_rx,
            )
            .await
        } else {
            run_shell_in_service_with_timeout_and_cancel(
                &svc_ctx,
                &spec,
                command,
                Duration::from_secs(60),
                cancel_rx,
            )
            .await
        }
    }

    /// Run `prepare_cmd` or infer safe dependency installation for a service (or all services).
    pub async fn prepare_service(
        &self,
        ctx: &EnvContext,
        recipe: &WorkspaceRecipe,
        target_service: Option<&str>,
    ) -> Result<serde_json::Value, EnvError> {
        self.prepare_service_with_cancel(ctx, recipe, target_service, None)
            .await
    }

    /// Run `prepare_cmd` or infer safe dependency installation with optional cancellation signal.
    pub async fn prepare_service_with_cancel(
        &self,
        ctx: &EnvContext,
        recipe: &WorkspaceRecipe,
        target_service: Option<&str>,
        cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
    ) -> Result<serde_json::Value, EnvError> {
        let targets: Vec<&ServiceSpec> = match target_service.map(str::trim).filter(|s| !s.is_empty()) {
            Some("all") => recipe.services.iter().collect(),
            Some(id) => {
                let svc = recipe
                    .services
                    .iter()
                    .find(|s| s.id == id)
                    .ok_or_else(|| EnvError::Recipe(format!("未找到服务 `{id}`")))?;
                vec![svc]
            }
            None => recipe.services.iter().take(1).collect(),
        };
        if targets.is_empty() {
            return Err(EnvError::Recipe("workspace.toml 中未声明任何服务".to_string()));
        }

        let target_label = target_service
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| {
                recipe
                    .services
                    .first()
                    .map(|s| s.id.as_str())
                    .unwrap_or("default")
            });
        let fingerprint = compute_dependency_fingerprint(&ctx.project_root)?;
        let pending_path = ctx.project_root.join(PREPARE_PENDING_REL_PATH);
        let pending_marker = PreparePendingMarker {
            started_at: chrono::Utc::now().to_rfc3339(),
            target_service: target_label.to_string(),
            fingerprint: fingerprint.clone(),
        };
        let pending_json = serde_json::to_string_pretty(&pending_marker)
            .map_err(|e| EnvError::Exec(format!("序列化 prepare-pending 标记失败: {e}")))?;
        atomic_write_bytes(&pending_path, (pending_json + "\n").as_bytes())?;

        let mut results = Vec::with_capacity(targets.len());
        for svc in targets {
            if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
                return Err(EnvError::Cancelled("操作已取消".to_string()));
            }
            let svc_ctx = service_scoped_context(ctx, svc);
            let _provider = self.try_resolve(&svc.provider)?;
            if is_compose_provider(&svc.provider)
                && svc
                    .prepare_cmd
                    .as_deref()
                    .map(str::trim)
                    .is_none_or(str::is_empty)
                && svc
                    .compose_file
                    .as_deref()
                    .map(str::trim)
                    .is_some_and(|s| !s.is_empty())
            {
                let pull_item =
                    prepare_compose_service_images(&svc_ctx, svc, Some(recipe), cancel_rx.clone())
                        .await?;
                results.push(pull_item);
                continue;
            }
            let inferred_cmd = infer_prepare_command(&svc_ctx, svc)?;
            let Some(cmd) = inferred_cmd else {
                results.push(serde_json::json!({
                    "service_id": svc.id,
                    "provider": svc.provider,
                    "prepared": false,
                    "skipped": true,
                    "exit_code": 0,
                    "message": "未检测到需安装的依赖清单或构建工具尚未安装，已跳过预装步骤。",
                }));
                continue;
            };
            let res = if is_compose_provider(&svc.provider) {
                let container_workdir = svc
                    .extensions
                    .get("container_workdir")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty());
                exec_compose_service_with_options_and_cancel(
                    &svc_ctx,
                    svc,
                    &cmd,
                    container_workdir,
                    &BTreeMap::new(),
                    Duration::from_secs(60),
                    cancel_rx.clone(),
                )
                .await?
            } else {
                run_shell_in_service_with_timeout_and_cancel(
                    &svc_ctx,
                    svc,
                    &cmd,
                    Duration::from_secs(60),
                    cancel_rx.clone(),
                )
                .await?
            };
            let ok = res.exit_code == 0;
            results.push(serde_json::json!({
                "service_id": svc.id,
                "provider": svc.provider,
                "prepared": ok,
                "skipped": false,
                "command": cmd,
                "exit_code": res.exit_code,
                "stdout": res.stdout,
                "stderr": res.stderr,
                "message": if ok {
                    format!("服务 `{}` 依赖预装完成 ({cmd})", svc.id)
                } else {
                    format!("服务 `{}` 依赖预装返回退出码 {}", svc.id, res.exit_code)
                },
            }));
            if !ok {
                return Err(EnvError::Exec(format!(
                    "服务 `{}` 依赖预装失败 ({cmd})",
                    svc.id
                )));
            }
        }

        let fp_path = ctx.project_root.join(PREPARE_FINGERPRINT_REL_PATH);
        let fp_rec = PrepareFingerprintRecord {
            completed_at: chrono::Utc::now().to_rfc3339(),
            target_service: target_label.to_string(),
            fingerprint: fingerprint.clone(),
        };
        let fp_json = serde_json::to_string_pretty(&fp_rec)
            .map_err(|e| EnvError::Exec(format!("序列化 prepare-fingerprint 记录失败: {e}")))?;
        atomic_write_bytes(&fp_path, (fp_json + "\n").as_bytes())?;
        if pending_path.is_file() {
            let _ = fs::remove_file(&pending_path);
        }

        let summary = results
            .iter()
            .filter_map(|r| r.get("message").and_then(|m| m.as_str()))
            .collect::<Vec<_>>()
            .join("；");
        Ok(serde_json::json!({
            "service_id": target_label,
            "dependency_fingerprint": fingerprint,
            "results": results,
            "message": summary,
        }))
    }

    /// Read compressed, secret-redacted logs for `service_id` (or first declared service).
    pub fn logs(&self, ctx: &EnvContext, recipe: &WorkspaceRecipe, service_id: Option<&str>) -> CompressedLog {
        let sid = service_id
            .or_else(|| recipe.services.first().map(|s| s.id.as_str()))
            .unwrap_or("default");
        if let Some(spec) = recipe.services.iter().find(|s| s.id == sid)
            && is_compose_provider(&spec.provider)
            && let Some(compose_rel) = spec
                .compose_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            && let Some(backend) = resolve_compose_backend(ctx)
            && let Ok(workdir) = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)
            && let Ok(compose_path) = resolve_compose_file_path(&ctx.project_root, &workdir, compose_rel)
        {
            let target_svc =
                resolve_compose_target_service_for_lifecycle(ctx, spec, &compose_path, Some(recipe));
            let port = effective_service_port(ctx, spec);
            let project_slug = format!("wpmmcc-{}", ctx.project_id);
            let compose_files = resolve_effective_compose_files(ctx, &compose_path, target_svc.as_deref());
            let compose_refs: Vec<&Path> = compose_files.iter().map(PathBuf::as_path).collect();
            let mut cmd = backend.std_compose_for_files(&compose_refs, &project_slug, &workdir);
            cmd.args(["logs", "--no-color", "--tail", "80"]);
            if let Some(ref svc_name) = target_svc {
                cmd.arg(svc_name);
            }
            apply_compose_env(&mut cmd, ctx, spec, port, &compose_path, Some("__wpmmcc_logs__"));
            let log_dest = ctx
                .project_root
                .join(".wpmmcc-dev/logs")
                .join(format!("{}.log", spec.id));
            return match cmd.output() {
                Ok(out) => {
                    let combined = format!(
                        "{}{}",
                        String::from_utf8_lossy(&out.stdout),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    compress_build_log(&combined, Some(&log_dest))
                }
                Err(e) => compress_build_log(&format!("获取容器日志失败: {e}"), Some(&log_dest)),
            };
        }
        read_service_logs(&ctx.project_root, sid)
    }

    /// Check whether shutting down this orchestrator would stop a native service.
    pub async fn has_live_native_services(&self) -> bool {
        self.pm.has_live_children().await
    }

    /// Stop all background processes held by this orchestrator instance.
    pub async fn stop_all(&self) {
        self.pm.stop_all().await;
    }
}

fn infer_prepare_command(ctx: &EnvContext, spec: &ServiceSpec) -> Result<Option<String>, EnvError> {
    if let Some(explicit) = spec.prepare_cmd.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        return Ok(Some(interpolate_service_placeholders(explicit, ctx, spec)));
    }
    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let is_windows = cfg!(target_os = "windows");
    let normalized = normalize_provider_name(&spec.provider)?;
    let cmd = match normalized {
        "uv" => {
            let has_pyproject = workdir.join("pyproject.toml").is_file();
            let has_requirements = workdir.join("requirements.txt").is_file();
            if !has_pyproject && !has_requirements {
                None
            } else {
                let uv = detect_binary("uv", ctx);
                if !uv.available {
                    return Err(EnvError::Exec(
                        "runtime missing: uv（检测到 Python 依赖清单，请先安装托管运行时 uv）".into(),
                    ));
                }
                let uv_bin = quote_executable_for_shell(Path::new(&uv.detail), is_windows);
                if has_pyproject {
                    Some(format!("{uv_bin} sync"))
                } else {
                    Some(format!("{uv_bin} pip install -r requirements.txt"))
                }
            }
        }
        "mise" => {
            if !workdir.join("package.json").is_file() {
                None
            } else {
                // Check explicit declaration in workdir (and workspace.toml at project_root if workdir is a subdir).
                let (decl_mgr, decl_src, _, _) = detect_declared_js_pm(&workdir);
                let explicit_root = if decl_src == "default" && workdir != ctx.project_root {
                    let (_, root_src, _, _) = detect_declared_js_pm(&ctx.project_root);
                    if root_src != "default" {
                        &ctx.project_root
                    } else {
                        &workdir
                    }
                } else {
                    &workdir
                };
                let (_, eff_src, _, _) = detect_declared_js_pm(explicit_root);
                if eff_src != "default" {
                    let resolved =
                        resolve_js_package_manager_with_env(explicit_root, &ctx.scoped_env)?;
                    let bin = quote_executable_for_shell(&resolved.binary_path, is_windows);
                    Some(format!("{bin} {}", resolved.install_args.join(" ")))
                } else {
                    // No explicit packageManager/lockfile declaration: try shared resolver (`npm`),
                    // falling back to `pnpm` if only `pnpm` is installed (preserving undeclared legacy behavior).
                    let _ = decl_mgr;
                    if let Ok(resolved) =
                        resolve_js_package_manager_with_env(&workdir, &ctx.scoped_env)
                    {
                        let bin = quote_executable_for_shell(&resolved.binary_path, is_windows);
                        Some(format!("{bin} {}", resolved.install_args.join(" ")))
                    } else {
                        let pnpm = detect_binary("pnpm", ctx);
                        if pnpm.available {
                            let pnpm_bin =
                                quote_executable_for_shell(Path::new(&pnpm.detail), is_windows);
                            Some(format!("{pnpm_bin} install"))
                        } else {
                            return Err(EnvError::Exec(
                                "runtime missing: node/npm（检测到 package.json，请先安装 Node/pnpm 运行时）"
                                    .into(),
                            ));
                        }
                    }
                }
            }
        }
        "flutter" => {
            let fl = detect_binary("flutter", ctx);
            if workdir.join("pubspec.yaml").is_file() && fl.available {
                let fl_bin = quote_executable_for_shell(Path::new(&fl.detail), is_windows);
                Some(format!("{fl_bin} pub get"))
            } else {
                None
            }
        }
        "platformio" => {
            let pio = detect_binary("pio", ctx);
            if workdir.join("platformio.ini").is_file() && pio.available {
                let pio_bin = quote_executable_for_shell(Path::new(&pio.detail), is_windows);
                Some(format!("{pio_bin} pkg install"))
            } else {
                None
            }
        }
        _ => None,
    };
    Ok(cmd)
}

const REQUIRED_NO_PROXY_ENTRIES: &[&str] = &[
    "127.0.0.1",
    "localhost",
    "*.localhost",
    "host.docker.internal",
];

fn merge_loopback_no_proxy(existing: Option<&str>) -> String {
    let mut entries: Vec<String> = Vec::new();
    if let Some(raw) = existing {
        for part in raw.split(',') {
            let t = part.trim();
            if !t.is_empty() && !entries.iter().any(|e| e == t) {
                entries.push(t.to_string());
            }
        }
    }
    for req in REQUIRED_NO_PROXY_ENTRIES {
        if !entries.iter().any(|e| e.eq_ignore_ascii_case(req)) {
            entries.push((*req).to_string());
        }
    }
    entries.join(",")
}

fn compose_subcommand_supported(bin: &Path) -> bool {
    std::process::Command::new(bin)
        .args(["compose", "version"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .is_ok_and(|s| s.success())
}

#[derive(Clone, Debug)]
struct ComposeBackend {
    docker_bin: PathBuf,
    compose_bin: Option<PathBuf>,
}

impl ComposeBackend {
    fn engine_name(&self) -> &'static str {
        "docker"
    }

    fn daemon_bin(&self) -> &Path {
        &self.docker_bin
    }

    fn tokio_compose_for_files(
        &self,
        compose_paths: &[&Path],
        project_slug: &str,
        workdir: &Path,
    ) -> tokio::process::Command {
        let mut cmd = match &self.compose_bin {
            Some(cbin) => tokio::process::Command::new(cbin),
            None => {
                let mut c = tokio::process::Command::new(&self.docker_bin);
                c.arg("compose");
                c
            }
        };
        for p in compose_paths {
            cmd.arg("-f").arg(p);
        }
        cmd.arg("-p")
            .arg(project_slug)
            .current_dir(workdir);
        cmd
    }

    fn tokio_compose_for_stdin(
        &self,
        project_dir: &Path,
        project_slug: &str,
        workdir: &Path,
    ) -> tokio::process::Command {
        let mut cmd = match &self.compose_bin {
            Some(cbin) => tokio::process::Command::new(cbin),
            None => {
                let mut c = tokio::process::Command::new(&self.docker_bin);
                c.arg("compose");
                c
            }
        };
        cmd.arg("--project-directory")
            .arg(project_dir)
            .args(["-f", "-", "-p", project_slug])
            .current_dir(workdir);
        cmd
    }

    fn std_compose_for_files(
        &self,
        compose_paths: &[&Path],
        project_slug: &str,
        workdir: &Path,
    ) -> std::process::Command {
        let mut cmd = match &self.compose_bin {
            Some(cbin) => std::process::Command::new(cbin),
            None => {
                let mut c = std::process::Command::new(&self.docker_bin);
                c.arg("compose");
                c
            }
        };
        for p in compose_paths {
            cmd.arg("-f").arg(p);
        }
        cmd.arg("-p")
            .arg(project_slug)
            .current_dir(workdir);
        cmd
    }
}

/// Deterministically resolve the unified Docker Engine + Compose v2 backend.
/// Never allows a dormant `podman` binary in `PATH` to hijack Docker.
fn resolve_compose_backend(ctx: &EnvContext) -> Option<ComposeBackend> {
    let docker = detect_binary("docker", ctx);
    if !docker.available {
        return None;
    }
    let docker_bin = PathBuf::from(docker.detail);
    // Avoid extra `docker compose version` spawn unless standalone `docker-compose` exists as a candidate fallback.
    let standalone = detect_binary("docker-compose", ctx);
    let compose_bin = if standalone.available && !compose_subcommand_supported(&docker_bin) {
        Some(PathBuf::from(standalone.detail))
    } else {
        None
    };
    Some(ComposeBackend {
        docker_bin,
        compose_bin,
    })
}

fn parse_compose_ps_json(raw: &str) -> Result<Vec<serde_json::Value>, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed == "null" {
        return Ok(Vec::new());
    }
    let mut entries = Vec::new();
    for item in serde_json::Deserializer::from_str(trimmed).into_iter::<serde_json::Value>() {
        match item {
            Ok(serde_json::Value::Array(arr)) if arr.iter().all(|v| v.is_object()) => {
                entries.extend(arr);
            }
            Ok(val) if val.is_object() => entries.push(val),
            _ => return Err("无法完整解析 compose ps JSON".into()),
        }
    }
    Ok(entries)
}

fn json_value_ci<'a>(val: &'a serde_json::Value, key: &str) -> Option<&'a serde_json::Value> {
    val.as_object()
        .and_then(|map| map.iter().find(|(k, _)| k.eq_ignore_ascii_case(key)))
        .map(|(_, value)| value)
}

fn json_field_ci<'a>(val: &'a serde_json::Value, key: &str) -> &'a str {
    json_value_ci(val, key)
        .and_then(serde_json::Value::as_str)
        .unwrap_or("")
        .trim()
}

fn parse_compose_service_names(compose_raw: &str) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_services = false;
    let mut child_indent: Option<usize> = None;

    for raw_line in compose_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        let code = trimmed.split('#').next().unwrap_or("").trim();
        if indent == 0 {
            in_services = code == "services:";
            child_indent = None;
            continue;
        }
        if !in_services || code.starts_with('-') || !code.ends_with(':') {
            continue;
        }
        if child_indent.is_none() {
            child_indent = Some(indent);
        }
        if Some(indent) == child_indent {
            let svc = code
                .trim_end_matches(':')
                .trim()
                .trim_matches('"')
                .trim_matches('\'');
            if !svc.is_empty() && !names.iter().any(|existing| existing == svc) {
                names.push(svc.to_string());
            }
        }
    }
    names
}

fn resolve_compose_file_path(
    project_root: &Path,
    workdir: &Path,
    compose_rel: &str,
) -> Result<PathBuf, EnvError> {
    let canonical_root = fs::canonicalize(project_root)?;
    let candidate = if workdir.join(compose_rel).exists() {
        workdir.join(compose_rel)
    } else {
        canonical_root.join(compose_rel)
    };
    let compose_path = fs::canonicalize(&candidate)
        .map_err(|_| EnvError::Recipe(format!("Compose 文件不存在: {compose_rel}")))?;
    if !compose_path.starts_with(&canonical_root) {
        return Err(EnvError::Recipe("Compose 文件越出项目沙箱范围".to_string()));
    }
    Ok(compose_path)
}

fn resolve_compose_target_service_for_lifecycle(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    compose_path: &Path,
    recipe_opt: Option<&WorkspaceRecipe>,
) -> Option<String> {
    if let Some(explicit) = spec
        .compose_service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Some(explicit.to_string());
    }

    let loaded_recipe;
    let recipe = match recipe_opt {
        Some(r) => Some(r),
        None => {
            loaded_recipe = load_workspace_recipe(&ctx.project_root).ok();
            loaded_recipe.as_ref()
        }
    };

    if let Some(r) = recipe {
        let mut sharing_count = 0usize;
        for other in &r.services {
            if !is_compose_provider(&other.provider) {
                continue;
            }
            let Some(other_cf) = other
                .compose_file
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                continue;
            };
            let other_work = resolve_workdir_in_project(&ctx.project_root, &other.workdir)
                .unwrap_or_else(|_| ctx.project_root.clone());
            if let Ok(other_path) = resolve_compose_file_path(&ctx.project_root, &other_work, other_cf)
                && other_path == compose_path
            {
                sharing_count += 1;
            }
        }
        if sharing_count > 1 {
            if let Ok(raw) = fs::read_to_string(compose_path) {
                let declared = parse_compose_service_names(&raw);
                if declared.iter().any(|s| s == &spec.id) {
                    return Some(spec.id.clone());
                }
            }
            return Some(spec.id.clone());
        }
    }

    None
}

fn resolve_compose_exec_target_service(
    spec: &ServiceSpec,
    compose_path: &Path,
) -> Result<String, EnvError> {
    if let Some(explicit) = spec
        .compose_service
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return Ok(explicit.to_string());
    }
    let raw = fs::read_to_string(compose_path).map_err(|e| {
        EnvError::Recipe(format!(
            "无法读取 Compose 文件 `{}`: {e}",
            compose_path.display()
        ))
    })?;
    let declared = parse_compose_service_names(&raw);
    if declared.iter().any(|s| s == &spec.id) {
        return Ok(spec.id.clone());
    }
    if let Some(first) = declared.into_iter().next() {
        return Ok(first);
    }
    Err(EnvError::Recipe(format!(
        "Compose 文件 `{}` 未声明任何 services，无法定位容器目标服务",
        compose_path.display()
    )))
}

fn looks_like_container_unavailable(stderr: &str, stdout: &str) -> bool {
    let combined = format!("{stderr}\n{stdout}").to_ascii_lowercase();
    combined.contains("is not running")
        || combined.contains("not running")
        || combined.contains("no container")
        || combined.contains("no such container")
        || combined.contains("no such service")
        || combined.contains("cannot connect to")
        || combined.contains("is the docker daemon running")
        || combined.contains("podman machine")
        || combined.contains("connection refused")
        || combined.contains("service not found")
        || combined.contains("docker daemon")
        || combined.contains("daemon is not running")
        || combined.contains("engine unavailable")
        || combined.contains("permission denied while trying to connect")
        || combined.contains("blocked")
        || combined.contains("状态未知")
}

/// Public classifier for Engine/daemon blocked messages (status + error mapping).
pub fn is_engine_unavailable_message(message: &str) -> bool {
    looks_like_container_unavailable(message, "")
}

trait ComposeCmdEnv {
    fn set_env(&mut self, key: &str, val: &str);
    fn remove_env(&mut self, key: &str);
}

impl ComposeCmdEnv for tokio::process::Command {
    fn set_env(&mut self, key: &str, val: &str) {
        self.env(key, val);
    }

    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

impl ComposeCmdEnv for std::process::Command {
    fn set_env(&mut self, key: &str, val: &str) {
        self.env(key, val);
    }

    fn remove_env(&mut self, key: &str) {
        self.env_remove(key);
    }
}

fn apply_compose_env<C: ComposeCmdEnv>(
    cmd: &mut C,
    ctx: &EnvContext,
    spec: &ServiceSpec,
    port: Option<u32>,
    compose_path: &Path,
    missing_var_placeholder: Option<&str>,
) {
    // A3: Strip ALL inherited `WPMMCC_*` internal environment variables before projecting scoped contract vars.
    for key in process_mgr::inherited_internal_env_keys_to_strip() {
        cmd.remove_env(&key.to_string_lossy());
    }
    let already_scoped = ctx
        .scoped_env
        .get("WPMMCC_SERVICE_ID")
        .map(String::as_str)
        == Some(spec.id.as_str());
    let mut projected = project_process_env(&ctx.scoped_env);
    projected.insert("WPMMCC_SERVICE_ID".into(), spec.id.clone());
    if port.is_none() {
        for key in ["PORT", "WPMMCC_PORT", "APP_PORT"] {
            if !should_preserve_scoped_key(ctx, already_scoped, key) {
                cmd.remove_env(key);
                projected.remove(key);
            }
        }
    }
    if let Some(p) = port {
        let port_str = p.to_string();
        if !should_preserve_scoped_key(ctx, already_scoped, "PORT") {
            projected.insert("PORT".into(), port_str.clone());
        }
        if !should_preserve_scoped_key(ctx, already_scoped, "APP_PORT") {
            projected.insert("APP_PORT".into(), port_str);
        }
    }
    for (k, v) in service_port_env_vars(ctx, spec, port) {
        if !should_preserve_scoped_key(ctx, already_scoped, &k) {
            projected.insert(k, v);
        }
    }
    let merged_no_proxy = merge_loopback_no_proxy(
        projected
            .get("NO_PROXY")
            .or_else(|| projected.get("no_proxy"))
            .map(String::as_str),
    );
    projected.insert("NO_PROXY".into(), merged_no_proxy.clone());
    projected.insert("no_proxy".into(), merged_no_proxy);
    let preview_port = port.and_then(|p| u16::try_from(p).ok()).filter(|&p| p != 0);
    if (missing_var_placeholder.is_some()
        || (preview_port.is_some() && !projected.contains_key("PUBLIC_URL")))
        && let Ok(raw) = fs::read_to_string(compose_path)
    {
        for var in extract_required_compose_vars(&raw) {
            if var == "PUBLIC_URL"
                && let Some(p) = preview_port
            {
                projected
                    .entry(var)
                    .or_insert_with(|| format!("http://127.0.0.1:{p}"));
            } else if let Some(placeholder) = missing_var_placeholder {
                projected.entry(var).or_insert_with(|| placeholder.into());
            }
        }
    }
    for (k, v) in projected {
        cmd.set_env(&k, &v);
    }
}

/// Execute a command strictly inside an OCI Compose service container (`compose exec -T`).
/// Never falls back to executing on the host shell if the engine or container is unavailable.
pub async fn exec_compose_service_with_options(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    command: &str,
    container_workdir: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    timeout_dur: Duration,
) -> Result<ExecResult, EnvError> {
    exec_compose_service_with_options_and_cancel(
        ctx,
        spec,
        command,
        container_workdir,
        extra_env,
        timeout_dur,
        None,
    )
    .await
}

/// Execute a command strictly inside an OCI Compose service container with optional cancellation.
pub async fn exec_compose_service_with_options_and_cancel(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    command: &str,
    container_workdir: Option<&str>,
    extra_env: &BTreeMap<String, String>,
    timeout_dur: Duration,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<ExecResult, EnvError> {
    let Some(compose_rel) = spec
        .compose_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(EnvError::Unavailable(format!(
            "OCI Compose 服务 `{}` 未配置 compose_file，无法在容器内执行命令",
            spec.id
        )));
    };

    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let compose_path = resolve_compose_file_path(&ctx.project_root, &workdir, compose_rel)?;

    let Some(backend) = resolve_compose_backend(ctx) else {
        return Err(EnvError::Unavailable(format!(
            "runtime missing: Docker Compose `{}` 无法在容器内执行命令：本机未检测到可用 docker CLI（可在“本机环境”一键安装）",
            spec.id
        )));
    };
    let engine_name = backend.engine_name();

    let target_svc = resolve_compose_exec_target_service(spec, &compose_path)?;
    let interpolated = interpolate_service_placeholders(command, ctx, spec);
    let project_slug = format!("wpmmcc-{}", ctx.project_id);

    let compose_files = resolve_effective_compose_files(ctx, &compose_path, Some(&target_svc));
    let compose_refs: Vec<&Path> = compose_files.iter().map(PathBuf::as_path).collect();
    let mut cmd = backend.tokio_compose_for_files(&compose_refs, &project_slug, &workdir);
    cmd.args(["exec", "-T"]);
    for (k, v) in extra_env {
        cmd.arg("-e").arg(format!("{k}={v}"));
    }
    if let Some(cw) = container_workdir.map(str::trim).filter(|s| !s.is_empty()) {
        cmd.arg("-w").arg(cw);
    }
    cmd.arg(&target_svc)
        .args(["sh", "-lc", &interpolated])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    #[cfg(unix)]
    cmd.process_group(0);

    let port = effective_service_port(ctx, spec);
    apply_compose_env(&mut cmd, ctx, spec, port, &compose_path, Some("__wpmmcc_exec__"));

    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut child = cmd.spawn().map_err(|e| {
        EnvError::Unavailable(format!("启动 {engine_name} compose exec 失败: {e}"))
    })?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let out_buf_reader = Arc::clone(&out_buf);
    let err_buf_reader = Arc::clone(&err_buf);

    let mut out_task = tokio::spawn(async move {
        if let Some(mut s) = stdout_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = out_buf_reader.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });
    let mut err_task = tokio::spawn(async move {
        if let Some(mut s) = stderr_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = err_buf_reader.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });

    let status = match process_mgr::wait_child_with_cancel(&mut child, timeout_dur, cancel_rx)
        .await
        .map_err(|e| EnvError::Unavailable(format!("等待 {engine_name} compose exec 进程失败: {e}")))?
    {
        process_mgr::ChildWaitOutcome::Exited(s) => s,
        process_mgr::ChildWaitOutcome::TimedOut => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Exec(format!(
                "容器命令执行超时 ({}s)",
                timeout_dur.as_secs().max(1)
            )));
        }
        process_mgr::ChildWaitOutcome::Cancelled => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Cancelled("容器命令执行已取消".to_string()));
        }
    };

    let drain_out_budget = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(1500));
    let mut pipe_hung = false;
    if tokio::time::timeout(drain_out_budget, &mut out_task)
        .await
        .is_err()
    {
        pipe_hung = true;
        out_task.abort();
    }
    let drain_err_budget = if pipe_hung {
        Duration::from_millis(50)
    } else {
        deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(1500))
    };
    if tokio::time::timeout(drain_err_budget, &mut err_task)
        .await
        .is_err()
    {
        pipe_hung = true;
        err_task.abort();
    }
    if pipe_hung && let Some(pid) = child_pid {
        process_mgr::kill_process_group_force(pid).await;
    }

    let stdout_bytes = out_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr_bytes = err_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stdout_raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let ts_ms = chrono::Utc::now().timestamp_millis();
    let log_dir = ctx.project_root.join(".wpmmcc-dev/logs");
    let stdout_dest = (!stdout_raw.is_empty())
        .then(|| log_dir.join(format!("exec-{}-{ts_ms}-stdout.log", spec.id)));
    let stderr_dest = (!stderr_raw.is_empty())
        .then(|| log_dir.join(format!("exec-{}-{ts_ms}-stderr.log", spec.id)));
    let stdout = compress_build_log(&stdout_raw, stdout_dest.as_deref());
    let stderr = compress_build_log(&stderr_raw, stderr_dest.as_deref());

    if !status.success() && looks_like_container_unavailable(&stderr_raw, &stdout_raw) {
        let detail = if !stderr.excerpt.trim().is_empty() {
            stderr.excerpt.trim().to_string()
        } else {
            stdout.excerpt.trim().to_string()
        };
        return Err(EnvError::Unavailable(format!(
            "容器服务 `{target_svc}` 未运行或容器引擎不可用: {detail}"
        )));
    }

    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

fn extract_compose_service_images(compose_raw: &str, target_service: Option<&str>) -> Vec<(String, String)> {
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut in_services = false;
    let mut svc_indent: Option<usize> = None;
    let mut current_svc: Option<String> = None;

    for raw_line in compose_raw.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let indent = raw_line.len() - raw_line.trim_start_matches(' ').len();
        let code = trimmed.split('#').next().unwrap_or("").trim();
        if indent == 0 {
            in_services = code == "services:";
            svc_indent = None;
            current_svc = None;
            continue;
        }
        if !in_services || code.starts_with('-') {
            continue;
        }
        if let Some(colon_pos) = code.find(':') {
            let key = code[..colon_pos].trim().trim_matches('"').trim_matches('\'');
            let val = code[colon_pos + 1..].trim();
            if val.is_empty() {
                if svc_indent.is_none() || Some(indent) <= svc_indent {
                    svc_indent = Some(indent);
                    current_svc = Some(key.to_string());
                }
            } else if key == "image"
                && let Some(ref svc) = current_svc
                && target_service.is_none_or(|t| t == svc)
            {
                let img = val.trim_matches('"').trim_matches('\'').trim();
                if !img.is_empty() && !img.contains("${") {
                    entries.push((svc.clone(), img.to_string()));
                }
            }
        }
    }
    entries
}

fn extract_compose_images(compose_raw: &str, target_service: Option<&str>) -> Vec<String> {
    let mut images = Vec::new();
    for (_, img) in extract_compose_service_images(compose_raw, target_service) {
        if !images.iter().any(|x| x == &img) {
            images.push(img);
        }
    }
    images
}

fn mirrors_override_path_from_ctx(ctx: &EnvContext) -> Option<&Path> {
    ctx.scoped_env
        .get("WPMMCC_MIRRORS_MANIFEST_PATH")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new)
}

fn mirror_health_path_from_ctx(ctx: &EnvContext) -> Option<&Path> {
    ctx.scoped_env
        .get("WPMMCC_MIRROR_HEALTH_PATH")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new)
}

fn effective_region_from_ctx(ctx: &EnvContext) -> String {
    let preset = ctx
        .scoped_env
        .get("WPMMCC_MIRROR_PRESET")
        .map(String::as_str)
        .unwrap_or("auto");
    if wpmmcc_runtime_mgr::normalize_mirror_preset(preset) == "global" {
        return "na_global".to_string();
    }
    if let Some(region) = ctx
        .scoped_env
        .get("WPMMCC_EFFECTIVE_REGION")
        .map(String::as_str)
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        return region.to_string();
    }
    wpmmcc_runtime_mgr::resolve_effective_region_with_source(
        preset,
        mirrors_override_path_from_ctx(ctx),
    )
    .0
}

fn resolve_effective_compose_files_with_exclusions(
    ctx: &EnvContext,
    compose_path: &Path,
    target_service: Option<&str>,
    exclude_proxy_hosts: &[String],
) -> Result<(Vec<PathBuf>, Vec<String>), EnvError> {
    let mut files = vec![compose_path.to_path_buf()];
    let preset = ctx
        .scoped_env
        .get("WPMMCC_MIRROR_PRESET")
        .map(String::as_str)
        .unwrap_or("auto");
    let effective_region = effective_region_from_ctx(ctx);
    let override_file = ctx
        .project_root
        .join(".wpmmcc-dev")
        .join("runtime")
        .join("compose.mirrors.override.yml");

    if effective_region != "china_mainland"
        || wpmmcc_runtime_mgr::normalize_mirror_preset(preset) == "global"
    {
        let _ = fs::remove_file(&override_file);
        return Ok((files, Vec::new()));
    }

    let Ok(manifest) = wpmmcc_runtime_mgr::load_mirrors_manifest(mirrors_override_path_from_ctx(ctx)) else {
        return Ok((files, Vec::new()));
    };
    let Ok(compose_raw) = fs::read_to_string(compose_path) else {
        return Ok((files, Vec::new()));
    };

    let health = wpmmcc_runtime_mgr::load_mirror_health(mirror_health_path_from_ctx(ctx));
    let (digests, digest_policy) = load_trusted_image_digests(&ctx.project_root);
    let mut rewrites: Vec<(String, String)> = Vec::new();
    let mut used_proxies: Vec<String> = Vec::new();
    for (svc, img) in extract_compose_service_images(&compose_raw, target_service) {
        // T03/H06/MIR-01: pin trusted digest before CN proxy rewrite (digest suffix is preserved).
        let pinned = match digests.is_empty()
            && digest_policy == wpmmcc_runtime_mgr::DigestPinPolicy::Soft
        {
            true => img.clone(),
            false => {
                match wpmmcc_runtime_mgr::apply_trusted_image_digests_with_policy(
                    std::slice::from_ref(&img),
                    &digests,
                    digest_policy,
                ) {
                    Ok(v) => v.into_iter().next().unwrap_or(img.clone()),
                    Err(e) => {
                        let _ = fs::remove_file(&override_file);
                        // MIR-01: DenyUnpinned must fail-closed (never fall back to the
                        // original unpinned compose file for CN acceleration).
                        if digest_policy == wpmmcc_runtime_mgr::DigestPinPolicy::DenyUnpinned {
                            return Err(EnvError::Recipe(format!(
                                "镜像供应链策略 DenyUnpinned 拒绝未钉扎引用，CN 加速覆盖未生成（fail-closed）：{e}"
                            )));
                        }
                        // Soft: skip CN override rather than emit a mismatched pin.
                        return Ok((files, Vec::new()));
                    }
                }
            }
        };
        let (alt, proxy_info) = wpmmcc_runtime_mgr::rewrite_container_image_for_region_with_health(
            &pinned,
            &effective_region,
            &manifest,
            Some(&health),
            exclude_proxy_hosts,
        );
        if alt != img {
            rewrites.push((svc, alt));
            if let Some((_, proxy_host)) = proxy_info
                && !used_proxies.contains(&proxy_host)
            {
                used_proxies.push(proxy_host);
            }
        }
    }

    if rewrites.is_empty() {
        let _ = fs::remove_file(&override_file);
        return Ok((files, Vec::new()));
    }

    if let Some(parent) = override_file.parent()
        && fs::create_dir_all(parent).is_err()
    {
        return Ok((files, Vec::new()));
    }

    let mut yml = String::from(
        "# Managed automatically by wpmmcc-dev for China Mainland non-DockerHub registry acceleration.\nservices:\n",
    );
    for (svc, rewritten) in &rewrites {
        let escaped = rewritten.replace('\'', "''");
        yml.push_str(&format!("  {svc}:\n    image: '{escaped}'\n"));
    }
    if fs::read_to_string(&override_file).ok().as_deref() != Some(yml.as_str()) {
        let tmp = override_file.with_extension("yml.tmp");
        if fs::write(&tmp, yml.as_bytes()).is_ok() && fs::rename(&tmp, &override_file).is_ok() {
            files.push(override_file);
        } else {
            let _ = fs::remove_file(&tmp);
        }
    } else {
        files.push(override_file);
    }
    Ok((files, used_proxies))
}

/// Observational paths (ps/logs/exec): best-effort compose file set; pin failures fall back
/// to the base compose path. Prepare/up use [`try_resolve_effective_compose_files`].
fn resolve_effective_compose_files(
    ctx: &EnvContext,
    compose_path: &Path,
    target_service: Option<&str>,
) -> Vec<PathBuf> {
    resolve_effective_compose_files_with_exclusions(ctx, compose_path, target_service, &[])
        .map(|(files, _)| files)
        .unwrap_or_else(|_| vec![compose_path.to_path_buf()])
}

fn try_resolve_effective_compose_files(
    ctx: &EnvContext,
    compose_path: &Path,
    target_service: Option<&str>,
) -> Result<Vec<PathBuf>, EnvError> {
    Ok(
        resolve_effective_compose_files_with_exclusions(ctx, compose_path, target_service, &[])?
            .0,
    )
}

/// RUN-02: once `compose config` + security validation produced a model, `up` must start from
/// that model on stdin — not re-read compose files from disk (TOCTOU).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ComposeLaunchInput {
    ValidatedModelStdin,
    OnDiskComposeFiles,
}

fn compose_launch_input(up: bool, has_validated_model: bool) -> ComposeLaunchInput {
    if up && has_validated_model {
        ComposeLaunchInput::ValidatedModelStdin
    } else {
        ComposeLaunchInput::OnDiskComposeFiles
    }
}

/// T03 / H06: load trusted image digests (+ optional pin policy) from project-local lock files.
///
/// Supported shapes:
/// - `.wpmmcc-dev/image-digests.json` → `{ "images": { "nginx:1.27-alpine": "sha256:…" }, "policy": "deny_unpinned"? }`
/// - `deploy/image-digests.lock.json` → `{ "images": [ { "image": "…", "pinned_digest": "sha256:…" } ], "policy": "…" }`
fn load_trusted_image_digests(
    project_root: &Path,
) -> (
    BTreeMap<String, String>,
    wpmmcc_runtime_mgr::DigestPinPolicy,
) {
    let mut out = BTreeMap::new();
    let mut policy = wpmmcc_runtime_mgr::DigestPinPolicy::Soft;
    let candidates = [
        project_root.join(".wpmmcc-dev/image-digests.json"),
        project_root.join("deploy/image-digests.lock.json"),
    ];
    for path in candidates {
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(val) = serde_json::from_str::<serde_json::Value>(&raw) else {
            continue;
        };
        if let Some(p) = val.get("policy").and_then(|v| v.as_str()) {
            policy = wpmmcc_runtime_mgr::DigestPinPolicy::parse_lock_value(Some(p));
        }
        if let Some(map) = val.get("images").and_then(|v| v.as_object()) {
            for (k, v) in map {
                if let Some(d) = v.as_str() {
                    out.insert(k.clone(), d.to_string());
                } else if let Some(d) = v.get("pinned_digest").and_then(|x| x.as_str()) {
                    let image = v
                        .get("image")
                        .and_then(|x| x.as_str())
                        .unwrap_or(k.as_str());
                    out.insert(image.to_string(), d.to_string());
                }
            }
        }
        if let Some(arr) = val.get("images").and_then(|v| v.as_array()) {
            for item in arr {
                let Some(image) = item.get("image").and_then(|v| v.as_str()) else {
                    continue;
                };
                let Some(digest) = item.get("pinned_digest").and_then(|v| v.as_str()) else {
                    continue;
                };
                out.insert(image.to_string(), digest.to_string());
            }
        }
    }
    (out, policy)
}

fn pin_declared_compose_images(
    project_root: &Path,
    raw_images: &[String],
) -> Result<Vec<String>, EnvError> {
    let (digests, policy) = load_trusted_image_digests(project_root);
    wpmmcc_runtime_mgr::apply_trusted_image_digests_with_policy(raw_images, &digests, policy)
        .map_err(|e| {
            EnvError::Recipe(format!(
                "可信镜像摘要校验失败（T03/H06）：{e}；请核对 `.wpmmcc-dev/image-digests.json` 或 `deploy/image-digests.lock.json`"
            ))
        })
}

fn effective_declared_compose_images(
    ctx: &EnvContext,
    compose_raw: &str,
    target_service: Option<&str>,
) -> Vec<String> {
    let raw_images = extract_compose_images(compose_raw, target_service);
    let images = match pin_declared_compose_images(&ctx.project_root, &raw_images) {
        Ok(v) => v,
        // Fail closed: do not advertise unpinned/mismatched images as ready to pull.
        Err(_) => return Vec::new(),
    };
    let preset = ctx
        .scoped_env
        .get("WPMMCC_MIRROR_PRESET")
        .map(String::as_str)
        .unwrap_or("auto");
    let effective_region = effective_region_from_ctx(ctx);
    if effective_region != "china_mainland"
        || wpmmcc_runtime_mgr::normalize_mirror_preset(preset) == "global"
    {
        return images;
    }
    let Ok(manifest) = wpmmcc_runtime_mgr::load_mirrors_manifest(mirrors_override_path_from_ctx(ctx)) else {
        return images;
    };
    let health = wpmmcc_runtime_mgr::load_mirror_health(mirror_health_path_from_ctx(ctx));
    images
        .into_iter()
        .map(|img| {
            wpmmcc_runtime_mgr::rewrite_container_image_for_region_with_health(
                &img,
                &effective_region,
                &manifest,
                Some(&health),
                &[],
            )
            .0
        })
        .collect()
}

async fn check_docker_daemon_ready(docker_bin: &Path, ctx: &EnvContext) -> Result<(), EnvError> {
    let mut info_cmd = tokio::process::Command::new(docker_bin);
    info_cmd
        .args(["info", "--format", "{{.ServerVersion}}"])
        .envs(project_process_env(&ctx.scoped_env))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for key in process_mgr::inherited_internal_env_keys_to_strip() {
        info_cmd.env_remove(key);
    }
    let out = tokio::time::timeout(Duration::from_secs(8), info_cmd.output())
        .await
        .map_err(|_| {
            EnvError::RuntimeMissing(
                "Docker daemon 检测超时 (8s)：请确认本机 Colima / Docker Desktop / Docker CE 引擎已就绪。".into(),
            )
        })??;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let log = compress_build_log(&stderr, None);
        return Err(EnvError::RuntimeMissing(format!(
            "Docker daemon 未启动或不可达：请在本机环境面板一键启动 Colima / Docker 服务后重试（{}）。",
            log.excerpt.trim()
        )));
    }
    Ok(())
}

async fn docker_image_cached_locally(docker_bin: &Path, ctx: &EnvContext, image: &str) -> Result<bool, EnvError> {
    let mut cmd = tokio::process::Command::new(docker_bin);
    cmd.args(["image", "inspect", image])
        .envs(project_process_env(&ctx.scoped_env))
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    for key in process_mgr::inherited_internal_env_keys_to_strip() {
        cmd.env_remove(key);
    }
    let out = tokio::time::timeout(Duration::from_secs(8), cmd.output())
        .await
        .map_err(|_| EnvError::Exec("检查本地 Docker 镜像缓存超时 (8s)".into()))??;
    if out.status.success() {
        return Ok(true);
    }
    let stderr = String::from_utf8_lossy(&out.stderr);
    if looks_like_container_unavailable(&stderr, "") {
        return Err(EnvError::RuntimeMissing(format!(
            "Docker daemon 未运行，无法检查镜像 `{image}`：请在本机环境面板一键唤醒或启动后重试。"
        )));
    }
    Ok(false)
}

#[allow(clippy::too_many_arguments)]
async fn run_compose_pull_once(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    backend: &ComposeBackend,
    workdir: &Path,
    compose_path: &Path,
    compose_files: &[PathBuf],
    target_svc: Option<&str>,
    port: Option<u32>,
    project_slug: &str,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<(std::process::ExitStatus, CompressedLog, CompressedLog), EnvError> {
    let compose_refs: Vec<&Path> = compose_files.iter().map(PathBuf::as_path).collect();
    let mut cmd = backend.tokio_compose_for_files(&compose_refs, project_slug, workdir);
    cmd.args(["pull", "--ignore-buildable"]);
    if let Some(svc_name) = target_svc {
        cmd.arg(svc_name);
    }
    cmd.stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .kill_on_drop(true);
    #[cfg(unix)]
    cmd.process_group(0);
    apply_compose_env(&mut cmd, ctx, spec, port, compose_path, Some("__wpmmcc_pull__"));

    let mut child = cmd
        .spawn()
        .map_err(|e| EnvError::RuntimeMissing(format!("启动 docker compose pull 失败: {e}")))?;
    let pull_timeout = Duration::from_secs(600);
    let out_pipe = child.stdout.take();
    let err_pipe = child.stderr.take();
    let out_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let out_buf_r = Arc::clone(&out_buf);
    let err_buf_r = Arc::clone(&err_buf);

    let mut out_task = tokio::spawn(async move {
        if let Some(mut s) = out_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = out_buf_r.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });
    let mut err_task = tokio::spawn(async move {
        if let Some(mut s) = err_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = err_buf_r.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });

    let status = match process_mgr::wait_child_with_cancel(&mut child, pull_timeout, cancel_rx)
        .await
        .map_err(|e| EnvError::Exec(format!("等待 docker compose pull 进程失败: {e}")))?
    {
        process_mgr::ChildWaitOutcome::Exited(s) => s,
        process_mgr::ChildWaitOutcome::TimedOut => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Exec(
                "Docker 镜像预拉取超时 (600s)，建议在本机环境开启或测速 Docker 国内镜像加速后重试。".to_string(),
            ));
        }
        process_mgr::ChildWaitOutcome::Cancelled => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Cancelled("Docker 镜像拉取已取消".to_string()));
        }
    };
    let _ = tokio::time::timeout(Duration::from_millis(800), &mut out_task).await;
    let _ = tokio::time::timeout(Duration::from_millis(800), &mut err_task).await;

    let stdout_raw = String::from_utf8_lossy(&out_buf.lock().map(|g| g.clone()).unwrap_or_default()).into_owned();
    let stderr_raw = String::from_utf8_lossy(&err_buf.lock().map(|g| g.clone()).unwrap_or_default()).into_owned();
    let log_dir = ctx.project_root.join(".wpmmcc-dev/logs");
    let ts_ms = chrono::Utc::now().timestamp_millis();
    let stdout_dest = (!stdout_raw.is_empty()).then(|| log_dir.join(format!("pull-{}-{ts_ms}-stdout.log", spec.id)));
    let stderr_dest = (!stderr_raw.is_empty()).then(|| log_dir.join(format!("pull-{}-{ts_ms}-stderr.log", spec.id)));
    let stdout = compress_build_log(&stdout_raw, stdout_dest.as_deref());
    let stderr = compress_build_log(&stderr_raw, stderr_dest.as_deref());
    Ok((status, stdout, stderr))
}

async fn prepare_compose_service_images(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    recipe: Option<&WorkspaceRecipe>,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<serde_json::Value, EnvError> {
    let Some(compose_rel) = spec
        .compose_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(serde_json::json!({
            "service_id": spec.id,
            "provider": spec.provider,
            "prepared": false,
            "skipped": true,
            "exit_code": 0,
            "message": "Compose 服务未配置 compose_file，已跳过预拉取。",
        }));
    };

    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let compose_path = resolve_compose_file_path(&ctx.project_root, &workdir, compose_rel)?;
    let Some(backend) = resolve_compose_backend(ctx) else {
        return Err(EnvError::RuntimeMissing(format!(
            "Compose 服务 `{}` 无法预拉取镜像：本机尚未检测到可用 Docker CLI（可在“本机环境”一键安装开源 Docker 引擎）。",
            spec.id
        )));
    };

    let target_svc = resolve_compose_target_service_for_lifecycle(ctx, spec, &compose_path, recipe);
    let compose_raw = fs::read_to_string(&compose_path).unwrap_or_default();
    let raw_images = extract_compose_images(&compose_raw, target_svc.as_deref());
    // T03: surface digest mismatch as a hard prepare error (not a silent skip).
    let _pinned = pin_declared_compose_images(&ctx.project_root, &raw_images)?;
    let declared_images =
        effective_declared_compose_images(ctx, &compose_raw, target_svc.as_deref());
    if !declared_images.is_empty() {
        let mut all_cached = true;
        for image in &declared_images {
            if !docker_image_cached_locally(backend.daemon_bin(), ctx, image).await? {
                all_cached = false;
                break;
            }
        }
        if all_cached {
            return Ok(serde_json::json!({
                "service_id": spec.id,
                "provider": spec.provider,
                "prepared": true,
                "skipped": true,
                "reason": "cached_local",
                "images": declared_images,
                "exit_code": 0,
                "message": format!("服务 `{}` 所需镜像已在本地缓存，跳过远程拉取。", spec.id),
            }));
        }
    }

    check_docker_daemon_ready(backend.daemon_bin(), ctx).await?;

    let project_slug = format!("wpmmcc-{}", ctx.project_id);
    let port = effective_service_port(ctx, spec);
    let effective_region = effective_region_from_ctx(ctx);
    let health_path = mirror_health_path_from_ctx(ctx);
    let mut exclude_proxies: Vec<String> = Vec::new();
    const MAX_PULL_FAILOVER_ATTEMPTS: usize = 3;

    for attempt in 0..MAX_PULL_FAILOVER_ATTEMPTS {
        let (compose_files, active_proxies) = resolve_effective_compose_files_with_exclusions(
            ctx,
            &compose_path,
            target_svc.as_deref(),
            &exclude_proxies,
        )?;
        let started = std::time::Instant::now();
        let (status, stdout, stderr) = run_compose_pull_once(
            ctx,
            spec,
            &backend,
            &workdir,
            &compose_path,
            &compose_files,
            target_svc.as_deref(),
            port,
            &project_slug,
            cancel_rx.clone(),
        )
        .await?;
        let elapsed_ms = started.elapsed().as_millis().min(u32::MAX as u128) as u32;
        let exit_code = status.code().unwrap_or(-1);

        if status.success() {
            for proxy_host in &active_proxies {
                wpmmcc_runtime_mgr::record_mirror_outcome(
                    health_path,
                    &wpmmcc_runtime_mgr::MirrorOutcome {
                        url: proxy_host,
                        layer: "containers",
                        region: &effective_region,
                        ok: true,
                        latency_ms: elapsed_ms,
                        error: None,
                    },
                );
            }
            let effective_images = effective_declared_compose_images(ctx, &compose_raw, target_svc.as_deref());
            return Ok(serde_json::json!({
                "service_id": spec.id,
                "provider": spec.provider,
                "prepared": true,
                "skipped": false,
                "command": "docker compose pull --ignore-buildable",
                "images": effective_images,
                "failover_attempts": attempt,
                "exit_code": exit_code,
                "stdout": stdout,
                "stderr": stderr,
                "message": format!("服务 `{}` Docker 镜像预拉取完成", spec.id),
            }));
        }

        let excerpt = if !stderr.excerpt.trim().is_empty() {
            stderr.excerpt.trim()
        } else {
            stdout.excerpt.trim()
        };

        if !active_proxies.is_empty() {
            for proxy_host in &active_proxies {
                wpmmcc_runtime_mgr::record_mirror_outcome(
                    health_path,
                    &wpmmcc_runtime_mgr::MirrorOutcome {
                        url: proxy_host,
                        layer: "containers",
                        region: &effective_region,
                        ok: false,
                        latency_ms: elapsed_ms,
                        error: Some(excerpt),
                    },
                );
                if !exclude_proxies.contains(proxy_host) {
                    exclude_proxies.push(proxy_host.clone());
                }
            }
            if attempt + 1 < MAX_PULL_FAILOVER_ATTEMPTS {
                continue;
            }
        }

        let mut prefix_hint = String::new();
        if let Ok(manifest) =
            wpmmcc_runtime_mgr::load_mirrors_manifest(mirrors_override_path_from_ctx(ctx))
        {
            let raw_declared = extract_compose_images(&compose_raw, target_svc.as_deref());
            let rewritten: Vec<String> = raw_declared
                .iter()
                .filter_map(|img| {
                    let alt = wpmmcc_runtime_mgr::rewrite_container_image_for_cn(img, &manifest);
                    (alt != *img).then_some(alt)
                })
                .collect();
            if !rewritten.is_empty() {
                prefix_hint = format!(
                    "（非 Docker Hub 镜像国内加速等效参考：{}）",
                    rewritten.join(", ")
                );
            }
        }
        return Err(EnvError::Exec(format!(
            "服务 `{}` Docker 镜像预拉取失败 (可检查 mirrors.json 全球多地区镜像与熔断切换配置){prefix_hint}: {excerpt}",
            spec.id
        )));
    }

    Err(EnvError::Exec(format!(
        "服务 `{}` Docker 镜像预拉取失败",
        spec.id
    )))
}

async fn compose_ps(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    port: Option<u32>,
) -> Result<ComposePsResult, EnvError> {
    let Some(compose_rel) = spec
        .compose_file
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Ok(None);
    };

    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let compose_path = resolve_compose_file_path(&ctx.project_root, &workdir, compose_rel)?;
    let Some(backend) = resolve_compose_backend(ctx) else {
        return Err(EnvError::RuntimeMissing("未检测到可用 Docker CLI（Docker Engine + Compose v2）".to_string()));
    };
    let engine_name = backend.engine_name();

    let target_svc = resolve_compose_target_service_for_lifecycle(ctx, spec, &compose_path, None);
    let project_slug = format!("wpmmcc-{}", ctx.project_id);
    let compose_files = resolve_effective_compose_files(ctx, &compose_path, target_svc.as_deref());
    let compose_refs: Vec<&Path> = compose_files.iter().map(PathBuf::as_path).collect();
    let mut cmd = backend.tokio_compose_for_files(&compose_refs, &project_slug, &workdir);
    cmd.args(["ps", "--all", "--format", "json"]);
    if let Some(ref svc_name) = target_svc {
        cmd.arg(svc_name);
    }
    apply_compose_env(&mut cmd, ctx, spec, port, &compose_path, Some("__wpmmcc_ps__"));

    cmd.kill_on_drop(true);
    let out = tokio::time::timeout(Duration::from_secs(10), cmd.output())
        .await
        .map_err(|_| EnvError::Exec(format!("{engine_name} compose ps 超时 (10s)")))??;

    if !out.status.success() {
        let err_raw = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let log = compress_build_log(&err_raw, None);
        if looks_like_container_unavailable(&err_raw, "") {
            return Err(EnvError::Unavailable(format!(
                "容器引擎不可用或状态未知（blocked）：{engine_name} compose ps 失败：{}",
                log.excerpt.trim()
            )));
        }
        return Err(EnvError::Exec(format!(
            "{engine_name} compose ps 失败: {}", log.excerpt.trim()
        )));
    }

    let stdout = String::from_utf8_lossy(&out.stdout);
    let mut entries = parse_compose_ps_json(&stdout).map_err(EnvError::Exec)?;
    for entry in &entries {
        compose_entry_state(entry)?;
    }

    if let Some(ref svc_name) = target_svc {
        if entries.iter().any(|entry| compose_entry_service(entry).is_empty()) {
            return Err(EnvError::Exec("无法确认 compose ps 返回的服务归属".into()));
        }
        entries.retain(|entry| compose_entry_service(entry) == svc_name);
    }
    Ok(Some((engine_name, entries)))
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ComposeState {
    Ready,
    Running,
    Starting,
    Paused,
    Restarting,
    Unhealthy,
    Stopped,
}

fn compose_entry_service(entry: &serde_json::Value) -> &str {
    let docker = json_field_ci(entry, "Service");
    if !docker.is_empty() {
        return docker;
    }
    json_value_ci(entry, "Labels")
        .map(|labels| json_field_ci(labels, "com.docker.compose.service"))
        .unwrap_or_default()
}

fn compose_entry_state(entry: &serde_json::Value) -> Result<ComposeState, EnvError> {
    use ComposeState::*;
    Ok(match json_field_ci(entry, "State").to_ascii_lowercase().as_str() {
        "paused" => Paused,
        "restarting" => Restarting,
        "created" | "configured" | "exited" | "stopped" | "dead" | "removing" => Stopped,
        "running" => {
            let status = json_field_ci(entry, "Status").to_ascii_lowercase();
            match json_field_ci(entry, "Health").to_ascii_lowercase().as_str() {
                "unhealthy" => Unhealthy,
                "starting" => Starting,
                "healthy" => Ready,
                "" if status.contains("(unhealthy)") => Unhealthy,
                "" if status.contains("(health: starting)") || status.contains("(starting)") => Starting,
                "" if status.contains("(healthy)") => Ready,
                _ => Running,
            }
        }
        _ => return Err(EnvError::Exec("compose ps 返回无法识别的容器状态".into())),
    })
}

type ComposePsResult = Option<(&'static str, Vec<serde_json::Value>)>;

fn observed_port_bindings(entry: &serde_json::Value) -> impl Iterator<Item = wpmmcc_protocol::PublishedPort> + '_ {
    let podman = json_value_ci(entry, "Publishers").is_none();
    let published = json_value_ci(entry, if podman { "Ports" } else { "Publishers" })
        .and_then(serde_json::Value::as_array);
    published.into_iter().flatten().flat_map(move |binding| {
        let read_number = |key| json_value_ci(binding, key)
            .and_then(serde_json::Value::as_u64)
            .and_then(|p| u16::try_from(p).ok())
            .filter(|&p| p != 0);
        let host_port = read_number(if podman { "host_port" } else { "PublishedPort" });
        let container_port = read_number(if podman { "container_port" } else { "TargetPort" });
        let host = match json_field_ci(binding, if podman { "host_ip" } else { "URL" }) {
            "" if podman => "0.0.0.0",
            value => value,
        };
        let span = if podman { read_number("range").unwrap_or(1) } else { 1 };
        json_field_ci(binding, "Protocol").split(',').flat_map(move |protocol| {
            let protocol = protocol.trim();
            (0..span).filter_map(move |offset| {
                if !matches!(protocol, "tcp" | "udp" | "sctp") || host.parse::<std::net::IpAddr>().is_err() {
                    return None;
                }
                Some(wpmmcc_protocol::PublishedPort {
                    host: host.to_string(),
                    host_port: u32::from(host_port?.checked_add(offset)?),
                    container_port: u32::from(container_port?.checked_add(offset)?),
                    protocol: protocol.to_string(),
                })
            })
        })
    })
}

pub async fn observe_running_compose_service(
    ctx: &EnvContext,
    spec: &ServiceSpec,
) -> Result<Option<wpmmcc_protocol::ComposeServiceObservation>, EnvError> {
    use wpmmcc_protocol::{ComposeServiceObservation, ServiceRuntimeState};
    let Some((engine, entries)) = compose_ps(ctx, spec, effective_service_port(ctx, spec)).await? else {
        return Ok(None);
    };
    let mut bindings = BTreeSet::new();
    let mut state = None;
    let mut has_stopped = false;
    for entry in &entries {
        let observed = compose_entry_state(entry)?;
        if observed == ComposeState::Stopped {
            has_stopped = true;
            continue;
        }
        state = Some(state.map_or(observed, |prior: ComposeState| prior.max(observed)));
        bindings.extend(observed_port_bindings(entry));
    }
    Ok(state.map(|state| ComposeServiceObservation {
        engine: engine.to_string(),
        state: match state {
            ComposeState::Unhealthy => ServiceRuntimeState::Unhealthy,
            ComposeState::Restarting => ServiceRuntimeState::Restarting,
            ComposeState::Paused => ServiceRuntimeState::Paused,
            ComposeState::Starting => ServiceRuntimeState::Starting,
            _ if has_stopped => ServiceRuntimeState::Degraded,
            ComposeState::Ready => ServiceRuntimeState::Ready,
            _ => ServiceRuntimeState::Running,
        },
        published_ports: bindings.into_iter().collect(),
    }))
}

pub async fn compose_service_is_running(ctx: &EnvContext, spec: &ServiceSpec) -> Result<bool, EnvError> {
    Ok(observe_running_compose_service(ctx, spec).await?.is_some())
}

async fn compose_service_health(
    provider: &str,
    ctx: &EnvContext,
    spec: &ServiceSpec,
) -> ServiceHealth {
    let port = effective_service_port(ctx, spec);
    let entries = match compose_ps(ctx, spec, port).await {
        Ok(Some((_, entries))) => entries,
        Ok(None) => return check_service_health(provider, ctx, spec).await,
        Err(err) => {
            let detail = match &err {
                EnvError::Unavailable(msg) | EnvError::RuntimeMissing(msg) => {
                    if is_engine_unavailable_message(msg) || msg.contains("blocked") || msg.contains("未知")
                    {
                        msg.clone()
                    } else {
                        format!("容器引擎不可用或状态未知（blocked）：{msg}")
                    }
                }
                other => other.to_string(),
            };
            return ServiceHealth {
                service_id: spec.id.clone(),
                provider: provider.to_string(),
                healthy: false,
                detail,
                port,
            };
        }
    };
    if entries.is_empty() {
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: false,
            detail: "容器未启动".to_string(),
            port,
        };
    }

    let mut running_count = 0usize;
    let mut non_running_summaries = Vec::new();
    let mut unhealthy_detail: Option<String> = None;
    let mut starting_detail: Option<String> = None;

    for entry in &entries {
        let name = {
            let svc = compose_entry_service(entry);
            if !svc.is_empty() {
                svc
            } else {
                let n = json_field_ci(entry, "Name");
                if !n.is_empty() { n } else { &spec.id }
            }
        };
        let state = json_field_ci(entry, "State").to_ascii_lowercase();
        let status = json_field_ci(entry, "Status");
        let status_lower = status.to_ascii_lowercase();
        let mut health = json_field_ci(entry, "Health").to_ascii_lowercase();
        if health.is_empty() {
            if status_lower.contains("unhealthy") {
                health = "unhealthy".to_string();
            } else if status_lower.contains("health: starting") || status_lower.contains("(starting)") {
                health = "starting".to_string();
            } else if status_lower.contains("(healthy)") {
                health = "healthy".to_string();
            }
        }

        if state != "running" {
            let desc = if !status.is_empty() {
                format!("{name}: {status}")
            } else if !state.is_empty() {
                format!("{name}: {state}")
            } else {
                format!("{name}: not running")
            };
            non_running_summaries.push(desc);
            continue;
        }

        running_count += 1;
        if health == "unhealthy" {
            unhealthy_detail = Some(format!("容器健康检查未通过 (unhealthy): {name}"));
        } else if health == "starting" {
            starting_detail = Some(format!("容器启动自检中 (starting): {name}"));
        }
    }

    if running_count == 0 {
        let detail = if non_running_summaries.is_empty() {
            "容器未启动".to_string()
        } else {
            format!("容器未启动 ({})", non_running_summaries.join("; "))
        };
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: false,
            detail,
            port,
        };
    }

    if !non_running_summaries.is_empty() {
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: false,
            detail: format!("容器状态异常 ({})", non_running_summaries.join("; ")),
            port,
        };
    }

    if let Some(detail) = unhealthy_detail {
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: false,
            detail,
            port,
        };
    }

    if let Some(detail) = starting_detail {
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: false,
            detail,
            port,
        };
    }

    if let Some(url) = spec
        .health_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        let resolved_url = interpolate_service_placeholders(url, ctx, spec);
        let (healthy, detail) = probe_http_health(&resolved_url, 2500).await;
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy,
            detail,
            port,
        };
    }

    ServiceHealth {
        service_id: spec.id.clone(),
        provider: provider.to_string(),
        healthy: true,
        detail: "OCI 容器运行健康".to_string(),
        port,
    }
}

async fn run_compose_subcommand(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    up: bool,
) -> Result<String, EnvError> {
    let Some(compose_rel) = spec.compose_file.as_deref().filter(|s| !s.trim().is_empty()) else {
        return Ok(format!(
            "OCI Compose `{}` 仅已登记环境配方（未配置 compose_file，未启动容器）",
            spec.id
        ));
    };

    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let compose_path = resolve_compose_file_path(&ctx.project_root, &workdir, compose_rel)?;

    let Some(backend) = resolve_compose_backend(ctx) else {
        if up {
            return Err(EnvError::RuntimeMissing(format!(
                "Docker Compose `{}` 无法启动：本机尚未检测到可用 docker CLI。请在本机环境面板一键安装开源 Docker 引擎（macOS Colima / Windows WSL2 Docker CE / Linux Docker CE），或先配置 Docker Desktop / OrbStack 后重试。",
                spec.id
            )));
        }
        return Err(EnvError::RuntimeMissing(format!(
            "Docker Compose `{}` 无法停止：本机尚未检测到可用 docker CLI。",
            spec.id
        )));
    };
    let engine_name = backend.engine_name();
    let bin_path = backend.daemon_bin().to_path_buf();

    let target_svc = resolve_compose_target_service_for_lifecycle(ctx, spec, &compose_path, None);
    let project_slug = format!("wpmmcc-{}", ctx.project_id);
    let port = effective_service_port(ctx, spec);
    let compose_files = try_resolve_effective_compose_files(ctx, &compose_path, target_svc.as_deref())?;
    let compose_refs: Vec<&Path> = compose_files.iter().map(PathBuf::as_path).collect();

    if !up && let Some(ref svc_name) = target_svc {
        // Service-scoped down: stop + rm ONLY the target service so sibling containers stay alive!
        let mut stop_cmd = backend.tokio_compose_for_files(&compose_refs, &project_slug, &workdir);
        stop_cmd.args(["stop", svc_name]);
        apply_compose_env(
            &mut stop_cmd,
            ctx,
            spec,
            port,
            &compose_path,
            Some("__wpmmcc_down__"),
        );
        let stop_out = tokio::time::timeout(Duration::from_secs(60), stop_cmd.output())
            .await
            .map_err(|_| EnvError::Exec("Compose stop 命令超时 (60s)".to_string()))??;
        let stop_combined = format!(
            "{}{}",
            String::from_utf8_lossy(&stop_out.stdout),
            String::from_utf8_lossy(&stop_out.stderr)
        );
        if !stop_out.status.success() {
            let log = compress_build_log(&stop_combined, None);
            return Err(EnvError::Exec(format!(
                "{engine_name} compose stop {svc_name} 执行失败: {}",
                log.excerpt.trim()
            )));
        }

        let mut rm_cmd = backend.tokio_compose_for_files(&compose_refs, &project_slug, &workdir);
        rm_cmd.args(["rm", "-f", "-s", svc_name]);
        apply_compose_env(
            &mut rm_cmd,
            ctx,
            spec,
            port,
            &compose_path,
            Some("__wpmmcc_down__"),
        );
        let rm_out = tokio::time::timeout(Duration::from_secs(60), rm_cmd.output())
            .await
            .map_err(|_| EnvError::Exec("Compose rm 命令超时 (60s)".to_string()))??;
        let rm_combined = format!(
            "{}{}\n{}{}",
            stop_combined,
            if stop_combined.is_empty() { "" } else { "\n" },
            String::from_utf8_lossy(&rm_out.stdout),
            String::from_utf8_lossy(&rm_out.stderr)
        );
        let log = compress_build_log(&rm_combined, None);
        if rm_out.status.success() {
            return Ok(format!(
                "OCI Compose `{}` (stop+rm {svc_name}) 成功：{}",
                spec.id,
                log.excerpt.trim()
            ));
        }
        return Err(EnvError::Exec(format!(
            "{engine_name} compose rm {svc_name} 执行失败: {}",
            log.excerpt.trim()
        )));
    }

    let compose_command = |placeholder| {
        let mut cmd = backend.tokio_compose_for_files(&compose_refs, &project_slug, &workdir);
        apply_compose_env(&mut cmd, ctx, spec, port, &compose_path, placeholder);
        cmd
    };

    let budget = if up {
        match compose_residency::Policy::load()? {
            Some(policy) => Some(policy.enter(&bin_path).await?),
            None => None,
        }
    } else {
        None
    };
    let model = if up {
        let mut config = compose_command(None);
        config.args(["--profile", "*", "config", "--format", "json"]);
        if let Some(admission) = &budget {
            admission.pin(&mut config);
        } else {
            config.arg("--no-env-resolution");
        }
        Some(compose_isolation::check_docker_config(config, &ctx.project_root, &project_slug).await?)
    } else {
        None
    };

    // RUN-02: after validate_compose_security, `up` must feed the already-validated model via
    // stdin (`-f -`) for both budget and non-budget paths — never re-open on-disk compose files.
    let launch_input = compose_launch_input(up, model.is_some());
    let mut cmd = if launch_input == ComposeLaunchInput::ValidatedModelStdin {
        let compose_dir = compose_path.parent().unwrap_or(&workdir);
        let mut cmd = backend.tokio_compose_for_stdin(compose_dir, &project_slug, &workdir);
        apply_compose_env(&mut cmd, ctx, spec, port, &compose_path, None);
        if let Some(admission) = &budget {
            admission.pin(&mut cmd);
        }
        cmd
    } else {
        compose_command((!up).then_some("__wpmmcc_down__"))
    };
    if up {
        cmd.args(["up", "-d", "--no-build"]);
        if let Some(ref svc_name) = target_svc {
            cmd.arg(svc_name);
        }
    } else {
        cmd.arg("down");
        if ctx
            .scoped_env
            .get("WPMMCC_COMPOSE_REMOVE_VOLUMES")
            .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
            .unwrap_or(false)
        {
            cmd.arg("-v");
        }
    }
    let timeout_secs = if up { 240 } else { 60 };
    let out = if let Some(model) = model {
        debug_assert_eq!(launch_input, ComposeLaunchInput::ValidatedModelStdin);
        if let Some(admission) = &budget {
            admission.check(&model, &project_slug).await?;
            admission.launch(cmd, model).await?
        } else {
            compose_residency::launch_validated_model_stdin(cmd, model, timeout_secs).await?
        }
    } else {
        tokio::time::timeout(Duration::from_secs(timeout_secs), cmd.output())
            .await
            .map_err(|_| EnvError::Exec(format!("Compose 命令超时 ({timeout_secs}s)")))??
    };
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
    } else if looks_like_container_unavailable(&combined, "") {
        Err(EnvError::Unavailable(format!(
            "容器引擎不可用或状态未知（blocked）：{engine_name} compose 执行失败：{}",
            log.excerpt.trim()
        )))
    } else {
        Err(EnvError::Exec(format!(
            "{engine_name} compose 执行失败: {}",
            log.excerpt.trim()
        )))
    }
}

/// PID-verified health check for managed local process services.
/// Always verifies the service's own managed PID is alive FIRST before probing `health_url`,
/// preventing false positives when an unrelated process happens to listen on the same port.
pub async fn check_service_health(
    provider: &str,
    ctx: &EnvContext,
    spec: &ServiceSpec,
) -> ServiceHealth {
    let port = effective_service_port(ctx, spec);
    let has_start_cmd = spec
        .start_cmd
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let has_health_url = spec
        .health_url
        .as_deref()
        .is_some_and(|s| !s.trim().is_empty());
    let pid_rec = read_pid_record(&ctx.project_root, &spec.id);
    let requires_pid = has_start_cmd || has_health_url || provider == "caddy" || pid_rec.is_some();

    if requires_pid {
        let Some(rec) = pid_rec else {
            return ServiceHealth {
                service_id: spec.id.clone(),
                provider: provider.to_string(),
                healthy: false,
                detail: "受管服务进程未启动".to_string(),
                port,
            };
        };
        if !verify_pid_matches_record(&rec) {
            return ServiceHealth {
                service_id: spec.id.clone(),
                provider: provider.to_string(),
                healthy: false,
                detail: format!("受管进程已退出或 PID 已被其他进程复用 (PID {})", rec.pid),
                port: rec.port.or(port),
            };
        }
        let effective_port = rec.port.or(port);
        if let Some(url) = spec
            .health_url
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
        {
            let resolved_url = interpolate_service_placeholders(url, ctx, spec);
            let (healthy, detail) = probe_http_health(&resolved_url, 2500).await;
            return ServiceHealth {
                service_id: spec.id.clone(),
                provider: provider.to_string(),
                healthy,
                detail,
                port: effective_port,
            };
        }
        return ServiceHealth {
            service_id: spec.id.clone(),
            provider: provider.to_string(),
            healthy: true,
            detail: format!("受管进程运行中 (PID {})", rec.pid),
            port: effective_port,
        };
    }

    ServiceHealth {
        service_id: spec.id.clone(),
        provider: provider.to_string(),
        healthy: false,
        detail: "仅登记配方，未配置启动命令 (configured_only)".to_string(),
        port,
    }
}

pub(crate) async fn http_or_ready_health(
    provider: &str,
    ctx: &EnvContext,
    spec: &ServiceSpec,
) -> ServiceHealth {
    check_service_health(provider, ctx, spec).await
}

pub(crate) fn detect_binary(bin: &str, ctx: &EnvContext) -> ProviderStatus {
    if let Some(candidate) = detect_binary_in_path(bin, &ctx.scoped_env) {
        return ProviderStatus {
            provider_id: bin.to_string(),
            available: true,
            detail: candidate.to_string_lossy().to_string(),
        };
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
    run_shell_in_service_with_timeout(ctx, spec, command, Duration::from_secs(60)).await
}

pub(crate) async fn run_shell_in_service_with_timeout(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    command: &str,
    timeout_dur: Duration,
) -> Result<ExecResult, EnvError> {
    run_shell_in_service_with_timeout_and_cancel(ctx, spec, command, timeout_dur, None).await
}

pub(crate) async fn run_shell_in_service_with_timeout_and_cancel(
    ctx: &EnvContext,
    spec: &ServiceSpec,
    command: &str,
    timeout_dur: Duration,
    cancel_rx: Option<tokio::sync::watch::Receiver<bool>>,
) -> Result<ExecResult, EnvError> {
    let workdir = resolve_workdir_in_project(&ctx.project_root, &spec.workdir)?;
    let mut effective_env = ctx.scoped_env.clone();
    if !effective_env.contains_key("UV_PYTHON_INSTALL_DIR")
        && let Some(rt_dir) = effective_env.get("WPMMCC_RUNTIMES_DIR").cloned()
    {
        effective_env.insert(
            "UV_PYTHON_INSTALL_DIR".to_string(),
            Path::new(&rt_dir)
                .join("uv-python")
                .to_string_lossy()
                .to_string(),
        );
    }
    let already_scoped = effective_env
        .get("WPMMCC_SERVICE_ID")
        .map(String::as_str)
        == Some(spec.id.as_str());
    if effective_service_port(ctx, spec).is_none() {
        for key in ["PORT", "WPMMCC_PORT", "APP_PORT"] {
            if !should_preserve_scoped_key(ctx, already_scoped, key) {
                effective_env.remove(key);
            }
        }
    }
    effective_env.insert("WPMMCC_SERVICE_ID".to_string(), spec.id.clone());
    for (k, v) in service_port_env_vars(ctx, spec, None) {
        if should_preserve_scoped_key(ctx, already_scoped, &k) {
            effective_env.entry(k).or_insert(v);
        } else {
            effective_env.insert(k, v);
        }
    }

    let interpolated = interpolate_service_placeholders(command, ctx, spec);
    validate_declared_runtimes_satisfiable(&interpolated, &effective_env, &spec.runtimes)?;
    let effective_cmd =
        rewrite_command_for_managed_runtimes(&interpolated, &effective_env, &spec.runtimes);
    let mut cmd = shell_command(&effective_cmd);
    #[cfg(unix)]
    cmd.process_group(0);

    cmd.current_dir(&workdir)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    sanitize_child_env(&mut cmd, &effective_env);

    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut child = cmd.spawn()?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let out_buf_reader = Arc::clone(&out_buf);
    let err_buf_reader = Arc::clone(&err_buf);

    let mut out_task = tokio::spawn(async move {
        if let Some(mut s) = stdout_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = out_buf_reader.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });
    let mut err_task = tokio::spawn(async move {
        if let Some(mut s) = stderr_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match tokio::io::AsyncReadExt::read(&mut s, &mut chunk).await {
                    Ok(0) | Err(_) => break,
                    Ok(n) => {
                        if let Ok(mut guard) = err_buf_reader.lock() {
                            guard.extend_from_slice(&chunk[..n]);
                        }
                    }
                }
            }
        }
    });

    let status = match process_mgr::wait_child_with_cancel(&mut child, timeout_dur, cancel_rx).await? {
        process_mgr::ChildWaitOutcome::Exited(s) => s,
        process_mgr::ChildWaitOutcome::TimedOut => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Exec(format!(
                "命令执行超时 ({}s)",
                timeout_dur.as_secs().max(1)
            )));
        }
        process_mgr::ChildWaitOutcome::Cancelled => {
            out_task.abort();
            err_task.abort();
            return Err(EnvError::Cancelled("命令执行已取消".to_string()));
        }
    };

    let drain_out_budget = deadline
        .saturating_duration_since(tokio::time::Instant::now())
        .min(Duration::from_millis(1500));
    let mut pipe_hung = false;
    if tokio::time::timeout(drain_out_budget, &mut out_task)
        .await
        .is_err()
    {
        pipe_hung = true;
        out_task.abort();
    }
    let drain_err_budget = if pipe_hung {
        Duration::from_millis(50)
    } else {
        deadline
            .saturating_duration_since(tokio::time::Instant::now())
            .min(Duration::from_millis(1500))
    };
    if tokio::time::timeout(drain_err_budget, &mut err_task)
        .await
        .is_err()
    {
        pipe_hung = true;
        err_task.abort();
    }
    if pipe_hung && let Some(pid) = child_pid {
        process_mgr::kill_process_group_force(pid).await;
    }

    let stdout_bytes = out_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr_bytes = err_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stdout_raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let ts_ms = chrono::Utc::now().timestamp_millis();
    let log_dir = ctx.project_root.join(".wpmmcc-dev/logs");
    let stdout_dest = (!stdout_raw.is_empty())
        .then(|| log_dir.join(format!("exec-{}-{ts_ms}-stdout.log", spec.id)));
    let stderr_dest = (!stderr_raw.is_empty())
        .then(|| log_dir.join(format!("exec-{}-{ts_ms}-stderr.log", spec.id)));
    let stdout = compress_build_log(&stdout_raw, stdout_dest.as_deref());
    let stderr = compress_build_log(&stderr_raw, stderr_dest.as_deref());

    Ok(ExecResult {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{Router, routing::get};

    fn temp_dir(label: &str) -> PathBuf {
        // MIR-05: local harnesses plant unsigned mirrors.json; production refuses them.
        wpmmcc_runtime_mgr::allow_unsigned_mirrors_override_for_tests();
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
            explicit_env_keys: BTreeSet::new(),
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
            prepare_cmd: None,
            start_cmd: Some(start_cmd.to_string()),
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let recipe = WorkspaceRecipe {
            schema_version: "1.0".into(),
            profile: ProjectProfile::Web,
            services: vec![spec.clone()],
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("api".to_string(), 18421);

        let ctx = EnvContext {
            project_id: "proj_managed".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("mise").unwrap();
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
            prepare_cmd: None,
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
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let ctx = EnvContext {
            project_id: "proj_caddy".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("caddy").unwrap();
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
    async fn prepare_service_executes_explicit_prepare_cmd_and_skips_cleanly_when_empty() {
        let dir = temp_dir("prepare");
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
prepare_cmd = "echo deps-installed"
"#,
        )
        .unwrap();
        let recipe = load_workspace_recipe(&dir).unwrap();
        let ctx = EnvContext {
            project_id: "proj_prep".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let orch = EnvOrchestrator::default();
        let res = orch.prepare_service(&ctx, &recipe, Some("web")).await.unwrap();
        assert!(res["message"].as_str().unwrap().contains("依赖预装完成"));
        assert_eq!(res["results"][0]["prepared"], true);
        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn http_or_ready_health_substitutes_dynamic_port_placeholder() {
        let app = Router::new().route("/health", get(|| async { "{\"ok\":true}" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = u32::from(listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = temp_dir("dyn-port");
        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("theme-dev".to_string(), port);
        let ctx = EnvContext {
            project_id: "proj_dyn".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        let spec_allocated = ServiceSpec {
            id: "theme-dev".into(),
            label: "Theme Dev".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: Some("http://127.0.0.1:{{port}}/health".into()),
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        // Without a live PID record, managed local service MUST report unhealthy even if port responds!
        let h_no_pid = http_or_ready_health("mise", &ctx, &spec_allocated).await;
        assert!(!h_no_pid.healthy, "must not report healthy without own PID: {:?}", h_no_pid);

        // Spawn a real dummy managed child process (not std::process::id()) so K25 identity
        // verification passes honestly and probes dynamic {{port}}!
        let mut dummy_child = if cfg!(target_os = "windows") {
            tokio::process::Command::new("cmd")
                .args(["/C", "ping -n 20 127.0.0.1 >nul"])
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        } else {
            tokio::process::Command::new("sleep")
                .arg("20")
                .stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .spawn()
                .unwrap()
        };
        let child_pid = dummy_child.id().unwrap();
        let child_marker = process_mgr::capture_pid_start_marker(child_pid);
        let child_fp = if cfg!(target_os = "windows") {
            format!("exec=cmd|svc=theme-dev|port={port}")
        } else {
            format!("exec=sleep|svc=theme-dev|port={port}")
        };

        let pids_dir = dir.join(".wpmmcc-dev/pids");
        fs::create_dir_all(&pids_dir).unwrap();
        let rec = process_mgr::ManagedProcessRecord {
            service_id: "theme-dev".into(),
            pid: child_pid,
            pgid: None,
            port: Some(port),
            started_at: chrono::Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some(child_fp.clone()),
            os_start_marker: child_marker.clone(),
        };
        fs::write(
            pids_dir.join("theme-dev.json"),
            serde_json::to_string(&rec).unwrap(),
        )
        .unwrap();

        let h1 = http_or_ready_health("mise", &ctx, &spec_allocated).await;
        assert!(h1.healthy, "expected healthy via allocated_ports: {:?}", h1);
        assert_eq!(h1.port, Some(port));
        assert_eq!(h1.detail, "HTTP 200");

        let mut spec_explicit = spec_allocated;
        spec_explicit.id = "other".into();
        spec_explicit.port = Some(port);
        let rec2 = process_mgr::ManagedProcessRecord {
            service_id: "other".into(),
            pid: child_pid,
            pgid: None,
            port: Some(port),
            started_at: chrono::Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some(child_fp),
            os_start_marker: child_marker,
        };
        fs::write(
            pids_dir.join("other.json"),
            serde_json::to_string(&rec2).unwrap(),
        )
        .unwrap();
        let h2 = http_or_ready_health("mise", &ctx, &spec_explicit).await;
        assert!(h2.healthy, "expected healthy via spec.port: {:?}", h2);
        assert_eq!(h2.port, Some(port));

        let _ = dummy_child.kill().await;
        let _ = dummy_child.wait().await;
        srv.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn extract_required_compose_vars_deduplicates_and_ignores_defaults() {
        let compose = r#"
services:
  wp:
    environment:
      WORDPRESS_DB_NAME: ${WORDPRESS_DB_NAME:-wpmmcc_wp}
      WORDPRESS_DB_PASSWORD: ${WP_DB_PASS:?configure WP_DB_PASS in OS Keyring}
  db:
    environment:
      MARIADB_PASSWORD: ${WP_DB_PASS:?configure WP_DB_PASS in OS Keyring}
      MARIADB_ROOT_PASSWORD: ${WP_DB_ROOT_PASS:?configure WP_DB_ROOT_PASS in OS Keyring}
      OPTIONAL_VAR: ${OPT_VAR:-fallback}
"#;
        let vars = extract_required_compose_vars(compose);
        assert_eq!(vars, vec!["WP_DB_PASS".to_string(), "WP_DB_ROOT_PASS".to_string()]);
    }

    #[test]
    fn parse_compose_ps_json_handles_array_ndjson_and_empty() {
        assert!(parse_compose_ps_json("").unwrap().is_empty());
        assert!(parse_compose_ps_json("   \n  ").unwrap().is_empty());
        assert!(parse_compose_ps_json("[]").unwrap().is_empty());

        let arr = parse_compose_ps_json(
            r#"[{"Service":"db","State":"running","Health":"healthy","Status":"Up 10s (healthy)"}]"#,
        )
        .unwrap();
        assert_eq!(arr.len(), 1);
        assert_eq!(json_field_ci(&arr[0], "state"), "running");

        let ndjson = parse_compose_ps_json(
            "{\"Service\":\"db\",\"State\":\"running\",\"Health\":\"healthy\"}\n{\"Service\":\"web\",\"State\":\"running\",\"Health\":\"starting\"}\n",
        )
        .unwrap();
        assert_eq!(ndjson.len(), 2);
        assert_eq!(json_field_ci(&ndjson[1], "Health"), "starting");
        assert!(parse_compose_ps_json("[{}, 42]").is_err());
        assert!(parse_compose_ps_json("{\"State\":\"exited\"}\n{").is_err());
        assert!(compose_entry_state(&serde_json::json!({"State": "unexpected"})).is_err());
    }

    #[test]
    fn podman_ps_uses_service_labels_and_actual_port_bindings() {
        let row = serde_json::json!({
            "Labels": {"com.docker.compose.service": "api"},
            "State": "running", "Status": "Up 4s (starting)",
            "Ports": [
                {"host_ip": "::1", "host_port": 30100, "container_port": 8000, "protocol": "tcp,udp", "range": 2},
                {"host_port": 0, "container_port": 80, "protocol": "tcp"}
            ],
            "ExposedPorts": {"9000": ["tcp"]}
        });
        assert_eq!(compose_entry_service(&row), "api");
        assert!(matches!(compose_entry_state(&row).unwrap(), ComposeState::Starting));
        let bindings: Vec<_> = observed_port_bindings(&row).collect();
        assert_eq!(bindings.len(), 4);
        assert_eq!(bindings[0].host, "::1");
        assert_eq!(bindings[0].host_port, 30100);
        assert_eq!(bindings[3].container_port, 8001);
        assert_eq!(bindings[3].protocol, "udp");
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn podman_compose_up_down_health_and_logs_integration_with_mock_cli() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("compose-mock");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            r#"services:
  db:
    image: docker.io/library/postgres:16-alpine
    environment:
      POSTGRES_PASSWORD: ${PG_PASS:?missing PG_PASS}
    ports:
      - "${APP_PORT:-18332}:5432"
"#,
        )
        .unwrap();

        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let state_file = dir.join("mock_ps_state.json");
        let env_capture = dir.join("mock_env.log");

        let docker_script = format!(
            r#"#!/bin/sh
echo "ARGS=$* PORT=$PORT APP_PORT=$APP_PORT PG_PASS=$PG_PASS" >> "{}"
for arg in "$@"; do
  if [ "$arg" = "ps" ]; then
    cat "{}" 2>/dev/null || true
    exit 0
  fi
  if [ "$arg" = "logs" ]; then
    echo "db-1 | ready with PG_PASS=$PG_PASS token=sk-secretlog1234567890"
    exit 0
  fi
done
echo "compose-ok"
"#,
            env_capture.display(),
            state_file.display()
        );
        let docker_bin = fake_bin.join("docker");
        fs::write(&docker_bin, docker_script).unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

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

        let spec = ServiceSpec {
            id: "db".into(),
            label: "Postgres".into(),
            provider: "podman-compose".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: Some("deploy/docker-compose.yml".into()),
            models: vec![],
            optional: true,
            port: Some(18332),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let recipe = WorkspaceRecipe {
            schema_version: "1.0".into(),
            profile: ProjectProfile::Monorepo,
            services: vec![spec.clone()],
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let ctx = EnvContext {
            project_id: "proj_compose".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("podman-compose").unwrap();

        // 1. Empty ps output => unhealthy ("容器未启动")
        fs::write(&state_file, "").unwrap();
        let h_empty = prov.health(&ctx, &spec).await;
        assert!(!h_empty.healthy);
        assert!(h_empty.detail.contains("容器未启动"));

        // 2. Starting healthcheck => unhealthy
        fs::write(
            &state_file,
            r#"{"Service":"db","State":"running","Health":"starting","Status":"Up 2s (health: starting)"}"#,
        )
        .unwrap();
        let h_start = prov.health(&ctx, &spec).await;
        assert!(!h_start.healthy);
        assert!(h_start.detail.contains("starting"));

        // 3. Unhealthy container => unhealthy
        fs::write(
            &state_file,
            r#"[{"Service":"db","State":"running","Health":"unhealthy","Status":"Up 8s (unhealthy)"}]"#,
        )
        .unwrap();
        let h_bad = prov.health(&ctx, &spec).await;
        assert!(!h_bad.healthy);
        assert!(h_bad.detail.contains("unhealthy"));

        // 4. Exited container => unhealthy
        fs::write(
            &state_file,
            r#"{"Service":"db","State":"exited","Health":"","Status":"Exited (1) 2 seconds ago"}"#,
        )
        .unwrap();
        let h_exit = prov.health(&ctx, &spec).await;
        assert!(!h_exit.healthy);

        // 5. Running + healthy (no health_url) => healthy
        fs::write(
            &state_file,
            "{\"Service\":\"db\",\"State\":\"running\",\"Health\":\"healthy\",\"Status\":\"Up 15s (healthy)\"}\n",
        )
        .unwrap();
        let h_ok = prov.health(&ctx, &spec).await;
        assert!(h_ok.healthy, "expected healthy: {:?}", h_ok);
        assert_eq!(h_ok.detail, "OCI 容器运行健康");
        assert_eq!(h_ok.port, Some(18332));

        // 6. Running + health_url => verifies HTTP endpoint too!
        let app = Router::new().route("/healthz", get(|| async { "ok" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_port = u32::from(listener.local_addr().unwrap().port());
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });
        let mut spec_http = spec.clone();
        spec_http.port = Some(http_port);
        spec_http.health_url = Some("http://127.0.0.1:{{port}}/healthz".into());
        let h_http = prov.health(&ctx, &spec_http).await;
        assert!(h_http.healthy, "expected HTTP healthy: {:?}", h_http);
        assert_eq!(h_http.detail, "HTTP 200");
        srv.abort();

        // 7. Logs uses compose logs, injects dummy PG_PASS, redacts secrets, and writes .wpmmcc-dev/logs/db.log
        let logs = orch.logs(&ctx, &recipe, Some("db"));
        assert!(
            logs.excerpt.contains("PG_PASS=***REDACTED***"),
            "expected PG_PASS redaction in logs: {}",
            logs.excerpt
        );
        assert!(!logs.excerpt.contains("sk-secretlog1234567890"));
        assert!(logs.excerpt.contains("***REDACTED***"));
        assert!(dir.join(".wpmmcc-dev/logs/db.log").is_file());

        // 8. Down injects PORT, APP_PORT, and dummy __wpmmcc_down__
        let down_msg = prov.down(&ctx, &spec).await.unwrap();
        assert!(down_msg.contains("down"));
        let captured = fs::read_to_string(&env_capture).unwrap();
        assert!(captured.contains("PORT=18332 APP_PORT=18332 PG_PASS=__wpmmcc_logs__"));
        assert!(captured.contains("PORT=18332 APP_PORT=18332 PG_PASS=__wpmmcc_down__"));
        assert!(captured.contains("PORT=18332 APP_PORT=18332 PG_PASS=__wpmmcc_ps__"));

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn allocated_ports_override_fixed_spec_port_across_two_contexts_without_collision() {
        let dir_a = temp_dir("port-iso-a");
        let dir_b = temp_dir("port-iso-b");

        let spec = ServiceSpec {
            id: "app".into(),
            label: "Web App".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: Some("echo prep={{port}} api={{port:api}}".into()),
            start_cmd: Some(if cfg!(target_os = "windows") {
                "echo started={{port}} env=%PORT% wpmmcc=%WPMMCC_PORT_APP% & ping -n 5 127.0.0.1 >nul".into()
            } else {
                "echo \"started={{port}} env=$PORT wpmmcc=$WPMMCC_PORT_APP other={{port:api}}\"; sleep 5".into()
            }),
            health_url: Some("http://127.0.0.1:{{port}}/health".into()),
            compose_file: None,
            models: vec![],
            optional: false,
            port: Some(8080),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let mut ports_a = BTreeMap::new();
        ports_a.insert("app".to_string(), 18201);
        ports_a.insert("api".to_string(), 18211);
        let ctx_a = EnvContext {
            project_id: "proj_a".into(),
            project_root: dir_a.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: ports_a,
            explicit_env_keys: BTreeSet::new(),
        };

        let mut ports_b = BTreeMap::new();
        ports_b.insert("app".to_string(), 18202);
        ports_b.insert("api".to_string(), 18212);
        let ctx_b = EnvContext {
            project_id: "proj_b".into(),
            project_root: dir_b.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: ports_b,
            explicit_env_keys: BTreeSet::new(),
        };

        assert_eq!(effective_service_port(&ctx_a, &spec), Some(18201));
        assert_eq!(effective_service_port(&ctx_b, &spec), Some(18202));
        assert_eq!(
            interpolate_service_placeholders(spec.health_url.as_deref().unwrap(), &ctx_a, &spec),
            "http://127.0.0.1:18201/health"
        );
        assert_eq!(
            interpolate_service_placeholders(spec.health_url.as_deref().unwrap(), &ctx_b, &spec),
            "http://127.0.0.1:18202/health"
        );
        assert_eq!(
            infer_prepare_command(&ctx_a, &spec).unwrap().as_deref(),
            Some("echo prep=18201 api=18211")
        );

        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("mise").unwrap();
        let up_a = prov.up(&ctx_a, &spec).await.unwrap();
        let up_b = prov.up(&ctx_b, &spec).await.unwrap();
        assert!(up_a.contains("PORT 18201"), "up_a={up_a}");
        assert!(up_b.contains("PORT 18202"), "up_b={up_b}");

        tokio::time::sleep(Duration::from_millis(250)).await;
        let log_a = read_service_logs(&dir_a, "app");
        let log_b = read_service_logs(&dir_b, "app");
        assert!(log_a.excerpt.contains("started=18201"), "log_a={}", log_a.excerpt);
        assert!(log_a.excerpt.contains("wpmmcc=18201"), "log_a={}", log_a.excerpt);
        assert!(log_b.excerpt.contains("started=18202"), "log_b={}", log_b.excerpt);
        assert!(log_b.excerpt.contains("wpmmcc=18202"), "log_b={}", log_b.excerpt);

        let _ = prov.down(&ctx_a, &spec).await;
        let _ = prov.down(&ctx_b, &spec).await;
        let _ = fs::remove_dir_all(dir_a);
        let _ = fs::remove_dir_all(dir_b);
    }

    #[tokio::test]
    async fn stopping_service_pid_flips_health_false_even_when_other_server_listens_on_spec_port() {
        // Start an unrelated Axum server on an ephemeral port to simulate another process occupying spec.port.
        let app = Router::new().route("/health", get(|| async { "unrelated-server-ok" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let occupied_port = u32::from(listener.local_addr().unwrap().port());
        let unrelated_srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let dir = temp_dir("pid-health");
        let start_cmd = if cfg!(target_os = "windows") {
            "ping -n 15 127.0.0.1 >nul"
        } else {
            "sleep 15"
        };
        let spec = ServiceSpec {
            id: "svc-a".into(),
            label: "Service A".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: Some(start_cmd.into()),
            health_url: Some("http://127.0.0.1:{{port}}/health".into()),
            compose_file: None,
            models: vec![],
            optional: false,
            port: Some(occupied_port),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let ctx = EnvContext {
            project_id: "proj_pid".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("mise").unwrap();

        // Before `up`, even though unrelated server answers 200 on occupied_port, health MUST be false!
        let h_before = prov.health(&ctx, &spec).await;
        assert!(!h_before.healthy, "expected false before up: {:?}", h_before);

        // Start service A -> PID is alive and HTTP responds -> healthy: true
        prov.up(&ctx, &spec).await.unwrap();
        let h_running = prov.health(&ctx, &spec).await;
        assert!(h_running.healthy, "expected true while PID alive: {:?}", h_running);

        // Stop service A -> PID removed -> health MUST immediately flip to false even though unrelated server still listens!
        prov.down(&ctx, &spec).await.unwrap();
        let h_stopped = prov.health(&ctx, &spec).await;
        assert!(!h_stopped.healthy, "expected false after down: {:?}", h_stopped);

        unrelated_srv.abort();
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn scrubbed_path_routes_python3_through_managed_uv_stub_in_wpmmcc_bin_dir() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("uv-rewrite");
        let managed_bin = dir.join("managed bin");
        fs::create_dir_all(&managed_bin).unwrap();
        let uv_stub = managed_bin.join("uv");
        fs::write(
            &uv_stub,
            "#!/bin/sh\necho \"UV_ROUTED UV_PYTHON_INSTALL_DIR=$UV_PYTHON_INSTALL_DIR ARGS=$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&uv_stub, fs::Permissions::from_mode(0o755)).unwrap();

        // Hermetic PATH with ONLY `sh -> /bin/sh` so even Ubuntu/Debian usrmerge runners
        // (`/bin -> /usr/bin`) have zero host `python3` visible on PATH.
        let sh_only_dir = dir.join("sh-only-path");
        fs::create_dir_all(&sh_only_dir).unwrap();
        std::os::unix::fs::symlink("/bin/sh", sh_only_dir.join("sh")).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert(
            "PATH".to_string(),
            sh_only_dir.to_string_lossy().to_string(),
        );
        scoped_env.insert(
            "WPMMCC_BIN_DIR".to_string(),
            managed_bin.to_string_lossy().to_string(),
        );
        scoped_env.insert(
            "WPMMCC_RUNTIMES_DIR".to_string(),
            dir.join("runtimes").to_string_lossy().to_string(),
        );
        assert!(
            detect_binary_in_path("python3", &scoped_env).is_none(),
            "hermetic sh-only PATH must not expose host python3"
        );

        let mut runtimes = BTreeMap::new();
        runtimes.insert("python".to_string(), "3.12".to_string());

        let spec = ServiceSpec {
            id: "worker".into(),
            label: "Worker".into(),
            provider: "uv".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes,
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let recipe = WorkspaceRecipe {
            schema_version: "1.0".into(),
            profile: ProjectProfile::Script,
            services: vec![spec],
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let ctx = EnvContext {
            project_id: "proj_uv_rt".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        let res = orch
            .exec_service(&ctx, &recipe, Some("worker"), "python3 src/main.py --check")
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr={}", res.stderr.excerpt);
        assert!(
            res.stdout
                .excerpt
                .contains("ARGS=run --python 3.12 python src/main.py --check"),
            "stdout={}",
            res.stdout.excerpt
        );
        assert!(
            res.stdout.excerpt.contains("uv-python"),
            "missing UV_PYTHON_INSTALL_DIR in stdout={}",
            res.stdout.excerpt
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn r17_declared_runtime_versions_route_through_managed_uv_and_mise_over_mismatched_host() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("r17-runtime-ver");
        let host_bin = dir.join("host-bin");
        let managed_bin = dir.join("managed-bin");
        fs::create_dir_all(&host_bin).unwrap();
        fs::create_dir_all(&managed_bin).unwrap();

        // Host has Python 3.9.18 and Node 18 on PATH.
        let host_py3 = host_bin.join("python3");
        fs::write(&host_py3, "#!/bin/sh\necho \"Python 3.9.18\"\n").unwrap();
        fs::set_permissions(&host_py3, fs::Permissions::from_mode(0o755)).unwrap();

        let host_node = host_bin.join("node");
        fs::write(&host_node, "#!/bin/sh\necho \"v18.20.0\"\n").unwrap();
        fs::set_permissions(&host_node, fs::Permissions::from_mode(0o755)).unwrap();

        let host_npm = host_bin.join("npm");
        fs::write(&host_npm, "#!/bin/sh\necho \"9.0.0\"\n").unwrap();
        fs::set_permissions(&host_npm, fs::Permissions::from_mode(0o755)).unwrap();

        // Managed bin dir has uv stub.
        let uv_stub = managed_bin.join("uv");
        fs::write(&uv_stub, "#!/bin/sh\necho uv\n").unwrap();
        fs::set_permissions(&uv_stub, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), host_bin.to_string_lossy().to_string());
        scoped_env.insert(
            "WPMMCC_BIN_DIR".to_string(),
            managed_bin.to_string_lossy().to_string(),
        );

        let mut runtimes = BTreeMap::new();
        runtimes.insert("python".to_string(), "3.12".to_string());

        // 1. Declared python = "3.12" MUST route through `uv run --python 3.12 python` even when host python3 (3.9.18) exists!
        let rewritten_uv =
            rewrite_command_for_managed_runtimes("python3 app.py", &scoped_env, &runtimes);
        let expected_uv = format!(
            "{} run --python 3.12 python app.py",
            quote_executable_for_shell(&uv_stub, false)
        );
        assert_eq!(rewritten_uv, expected_uv);

        // 2. Without uv, with managed mise -> MUST route Python 3.12 & Node 22 through mise even when host node/npm/python3 exist!
        fs::remove_file(&uv_stub).unwrap();
        let mise_stub = managed_bin.join("mise");
        fs::write(&mise_stub, "#!/bin/sh\necho mise\n").unwrap();
        fs::set_permissions(&mise_stub, fs::Permissions::from_mode(0o755)).unwrap();
        runtimes.insert("node".to_string(), "22".to_string());

        let mise_q = quote_executable_for_shell(&mise_stub, false);
        let rewritten_py_mise =
            rewrite_command_for_managed_runtimes("python3 app.py", &scoped_env, &runtimes);
        assert_eq!(
            rewritten_py_mise,
            format!("{mise_q} exec python@3.12 -- python3 app.py")
        );

        let rewritten_node_mise = rewrite_command_for_managed_runtimes(
            "node server.js && npm run build",
            &scoped_env,
            &runtimes,
        );
        assert_eq!(
            rewritten_node_mise,
            format!("{mise_q} exec node@22 -- node server.js && {mise_q} exec node@22 -- npm run build")
        );

        // 3. Without uv or mise: mismatched host python3 (3.9.18) is rejected in favor of matching host python (3.12.7).
        fs::remove_file(&mise_stub).unwrap();
        let host_py = host_bin.join("python");
        fs::write(&host_py, "#!/bin/sh\necho \"Python 3.12.7\"\n").unwrap();
        fs::set_permissions(&host_py, fs::Permissions::from_mode(0o755)).unwrap();
        let rewritten_host_match =
            rewrite_command_for_managed_runtimes("python3 app.py", &scoped_env, &runtimes);
        assert_eq!(rewritten_host_match, "python app.py");

        // 4. With no declared python version, a broken host stub (exiting 1 like macOS Xcode shim) falls back to managed uv.
        fs::write(&uv_stub, "#!/bin/sh\necho uv\n").unwrap();
        fs::set_permissions(&uv_stub, fs::Permissions::from_mode(0o755)).unwrap();
        fs::write(&host_py3, "#!/bin/sh\necho \"xcode-select: error\" >&2\nexit 1\n").unwrap();
        fs::set_permissions(&host_py3, fs::Permissions::from_mode(0o755)).unwrap();
        let empty_runtimes = BTreeMap::new();
        let rewritten_broken_stub =
            rewrite_command_for_managed_runtimes("python3 app.py", &scoped_env, &empty_runtimes);
        assert_eq!(
            rewritten_broken_stub,
            format!("{} run python app.py", quote_executable_for_shell(&uv_stub, false))
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn windows_pathext_and_spaced_program_files_binary_resolution() {
        let dir = temp_dir("win-pathext");
        let nodejs_dir = dir.join("Program Files").join("nodejs");
        let tools_dir = dir.join("Tools With Spaces");
        fs::create_dir_all(&nodejs_dir).unwrap();
        fs::create_dir_all(&tools_dir).unwrap();

        fs::write(nodejs_dir.join("node.exe"), b"stub").unwrap();
        fs::write(nodejs_dir.join("npm.cmd"), b"@echo off").unwrap();
        fs::write(nodejs_dir.join("pnpm.CMD"), b"@echo off").unwrap();
        fs::write(tools_dir.join("helper.bat"), b"@echo off").unwrap();

        let search_dirs = vec![nodejs_dir.clone(), tools_dir.clone()];
        let pathext = [".COM", ".EXE", ".BAT", ".CMD"];

        let node = resolve_binary_in_dirs("node", &search_dirs, &pathext, true).unwrap();
        assert_eq!(node.file_name().unwrap().to_string_lossy(), "node.exe");

        let npm = resolve_binary_in_dirs("npm", &search_dirs, &pathext, true).unwrap();
        assert_eq!(npm.file_name().unwrap().to_string_lossy(), "npm.cmd");
        assert!(npm.to_string_lossy().contains("Program Files"));

        let pnpm = resolve_binary_in_dirs("pnpm", &search_dirs, &pathext, true).unwrap();
        assert_eq!(
            pnpm.file_name().unwrap().to_string_lossy().to_ascii_lowercase(),
            "pnpm.cmd"
        );

        let helper = resolve_binary_in_dirs("helper", &search_dirs, &pathext, true).unwrap();
        assert_eq!(helper.file_name().unwrap().to_string_lossy(), "helper.bat");

        // Verify quoting handles spaced Windows and Unix paths cleanly.
        let win_quoted = quote_executable_for_shell(&npm, true);
        assert!(win_quoted.starts_with('"') && win_quoted.ends_with('"'));
        let unix_quoted = quote_executable_for_shell(&npm, false);
        assert!(unix_quoted.starts_with('\'') && unix_quoted.ends_with('\''));

        // Verify WindowsApps stub directory is ignored for Python resolution on Windows.
        let stub_dir = dir.join("AppData/Local/Microsoft/WindowsApps");
        fs::create_dir_all(&stub_dir).unwrap();
        fs::write(stub_dir.join("python3.exe"), b"store-stub").unwrap();
        assert!(resolve_binary_in_dirs("python3", &[stub_dir], &pathext, true).is_none());

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn infer_prepare_command_uses_exact_resolved_binary_path_with_spaces() {
        let dir = temp_dir("prep-spaced");
        let bin_dir = dir.join("Program Files/nodejs");
        fs::create_dir_all(&bin_dir).unwrap();
        fs::write(bin_dir.join("pnpm"), "#!/bin/sh\necho ok\n").unwrap();
        fs::write(dir.join("package.json"), "{\"name\":\"demo\"}").unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), bin_dir.to_string_lossy().to_string());
        let ctx = EnvContext {
            project_id: "proj_prep_path".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "web".into(),
            label: "Web".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let inferred = infer_prepare_command(&ctx, &spec).unwrap().unwrap();
        let expected_bin = bin_dir.join("pnpm");
        assert_eq!(inferred, format!("'{}' install", expected_bin.display()));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn t02_engine_unavailable_message_classifier_covers_daemon_blocked_phrases() {
        assert!(is_engine_unavailable_message(
            "Cannot connect to the Docker daemon at unix:///var/run/docker.sock. Is the docker daemon running?"
        ));
        assert!(is_engine_unavailable_message(
            "容器引擎不可用或状态未知（blocked）：compose ps 失败"
        ));
        assert!(!is_engine_unavailable_message("image pull rate limited"));
    }

    #[tokio::test]
    async fn podman_compose_up_and_down_return_runtime_missing_when_cli_absent() {
        let dir = temp_dir("compose-missing-cli");
        fs::write(
            dir.join("docker-compose.yml"),
            "services:\n  db:\n    image: postgres:16-alpine\n",
        )
        .unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), String::new());
        let ctx = EnvContext {
            project_id: "proj_no_oci".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "db".into(),
            label: "Postgres".into(),
            provider: "podman-compose".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: Some("docker-compose.yml".into()),
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let provider = PodmanComposeProvider;
        let up_err = provider.up(&ctx, &spec).await.unwrap_err();
        assert!(
            matches!(up_err, EnvError::RuntimeMissing(ref msg) if msg.contains("docker") && msg.contains("Docker")),
            "expected RuntimeMissing on up, got: {up_err:?}"
        );

        let down_err = provider.down(&ctx, &spec).await.unwrap_err();
        assert!(
            matches!(down_err, EnvError::RuntimeMissing(ref msg) if msg.contains("无法停止")),
            "expected RuntimeMissing on down, got: {down_err:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn podman_registries_conf_parses_as_valid_toml_with_docker_and_ghcr_mirrors() {
        let manifest = wpmmcc_runtime_mgr::load_mirrors_manifest(None).unwrap();
        let conf = wpmmcc_runtime_mgr::render_podman_registries_conf(&manifest);
        let parsed: toml::Value = toml::from_str(&conf).expect("registries.conf must be valid TOML");
        let search = parsed
            .get("unqualified-search-registries")
            .and_then(|v| v.as_array())
            .expect("unqualified-search-registries array");
        assert!(search.len() >= 2);
        assert!(search.iter().any(|v| v.as_str() == Some("docker.io")));
        assert!(search.iter().any(|v| v.as_str() == Some("ghcr.io")));
        let registries = parsed
            .get("registry")
            .and_then(|v| v.as_array())
            .expect("[[registry]] entries");
        assert!(
            registries
                .iter()
                .all(|r| r.get("prefix").and_then(|v| v.as_str()) != Some("public.ecr.aws")),
            "public.ecr.aws must not be rewritten to CN Docker Hub mirrors: {registries:?}"
        );
        assert!(registries.len() >= 2, "expected docker.io + prefix mirrors, got {registries:?}");
        assert_eq!(registries[0]["prefix"].as_str(), Some("docker.io"));
        let docker_locs: Vec<&str> = registries[0]["mirror"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|m| m.get("location").and_then(|v| v.as_str()))
            .collect();
        assert!(docker_locs.contains(&"docker.m.daocloud.io"));
        assert!(docker_locs.contains(&"docker.1ms.run"));
        assert!(docker_locs.contains(&"mirror.ccs.tencentyun.com"));

        for (prefix, expected_proxy) in [
            ("ghcr.io", "ghcr.m.daocloud.io"),
            ("mcr.microsoft.com", "mcr.m.daocloud.io"),
            ("lscr.io", "lscr.m.daocloud.io"),
            ("quay.io", "quay.m.daocloud.io"),
            ("registry.k8s.io", "k8s.m.daocloud.io"),
        ] {
            let entry = registries
                .iter()
                .find(|r| r.get("prefix").and_then(|v| v.as_str()) == Some(prefix))
                .unwrap_or_else(|| panic!("missing [[registry]] prefix={prefix}"));
            let locs: Vec<&str> = entry["mirror"]
                .as_array()
                .unwrap()
                .iter()
                .filter_map(|m| m.get("location").and_then(|v| v.as_str()))
                .collect();
            assert!(locs.contains(&expected_proxy), "{prefix} missing {expected_proxy}: {locs:?}");
        }
    }

    #[test]
    fn f9_redact_secrets_scrubs_stripe_db_uris_env_vars_and_json_fields() {
        let sample = concat!(
            "stripe=sk_live_AbCdEf1234567890 rk_test_9876543210ZyXw whsec_WebhookSecret12345 ",
            "uri1=postgres://admin:SuperPass123@db.internal:5432/prod ",
            "uri2=mongodb+srv://root:MongoSecret99@cluster.example.com/db ",
            "uri3=rediss://default:RedisPw88@cache.internal:6379/0 ",
            "uri4=amqps://mq:BrokerPass77@mq.internal:5671/vhost ",
            "WP_DB_PASS=wpSecretPass DATABASE_URL=postgres://u:p@h/d REDIS_URL=redis://:pw@h:6379 ",
            "JWT_SECRET=myJwtSecret MY_PRIVATE_KEY=priv12345 ",
            r#"{"password":"jsonPw123","access_token":"tok_abc123","client_secret":"cs_98765","private_key":"pk_xyz","safe":"ok"}"#
        );
        let redacted = redact_secrets(sample);
        for leaked in [
            "sk_live_AbCdEf1234567890",
            "rk_test_9876543210ZyXw",
            "whsec_WebhookSecret12345",
            "SuperPass123",
            "MongoSecret99",
            "RedisPw88",
            "BrokerPass77",
            "wpSecretPass",
            "myJwtSecret",
            "priv12345",
            "jsonPw123",
            "tok_abc123",
            "cs_98765",
            "pk_xyz",
        ] {
            assert!(
                !redacted.contains(leaked),
                "secret `{leaked}` leaked in: {redacted}"
            );
        }
        assert!(redacted.contains("postgres://admin:***REDACTED***@db.internal:5432/prod"));
        assert!(redacted.contains("mongodb+srv://root:***REDACTED***@cluster.example.com/db"));
        assert!(redacted.contains("WP_DB_PASS=***REDACTED***"));
        assert!(redacted.contains("DATABASE_URL=***REDACTED***"));
        assert!(redacted.contains("REDIS_URL=***REDACTED***"));
        assert!(redacted.contains(r#""password":"***REDACTED***""#));
        assert!(redacted.contains(r#""access_token":"***REDACTED***""#));
        assert!(redacted.contains(r#""safe":"ok""#));
    }

    /// H07 first slice: common SCM / chat / package-registry token shapes.
    #[test]
    fn h07_redact_common_scm_and_chat_secret_patterns() {
        let sample = concat!(
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWX ",
            "github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuv ",
            "gho_ABCDEFGHIJKLMNOP q ghu_ABCDEFGHIJKLMNOP ghs_ABCDEFGHIJKLMNOP ",
            "glpat-abcdefghijklmnop_12 ",
            "npm_abcdefghijklmnopqrstuvwx ",
            "xoxb-1234567890-abcdefghij ",
            "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb ",
            "safe=ok"
        );
        let redacted = redact_secrets(sample);
        for leaked in [
            "ghp_ABCDEFGHIJKLMNOPQRSTUVWX",
            "github_pat_11AAAAAAA0123456789_abcdefghijklmnopqrstuv",
            "gho_ABCDEFGHIJKLMNOP",
            "ghu_ABCDEFGHIJKLMNOP",
            "ghs_ABCDEFGHIJKLMNOP",
            "glpat-abcdefghijklmnop_12",
            "npm_abcdefghijklmnopqrstuvwx",
            "xoxb-1234567890-abcdefghij",
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.aaaa.bbbb",
        ] {
            assert!(
                !redacted.contains(leaked),
                "secret `{leaked}` leaked in: {redacted}"
            );
        }
        assert!(redacted.contains("***REDACTED***"));
        assert!(redacted.contains("safe=ok"));
        // compress_build_log already redacts before excerpting (wired log path).
        let compressed = compress_build_log(sample, None);
        assert!(!compressed.excerpt.contains("ghp_ABCDEFGHIJKLMNOPQRSTUVWX"));
        assert!(!compressed.excerpt.contains("xoxb-1234567890-abcdefghij"));
    }

    #[test]
    fn infer_prepare_command_errors_when_manifest_exists_but_runtime_missing() {
        let dir = temp_dir("prep-missing-rt");
        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), String::new());
        let ctx = EnvContext {
            project_id: "proj_prep_missing".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        // 1. No manifest -> Ok(None)
        let uv_spec = ServiceSpec {
            id: "api".into(),
            label: "API".into(),
            provider: "uv".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        assert_eq!(infer_prepare_command(&ctx, &uv_spec).unwrap(), None);

        // 2. requirements.txt exists + uv missing -> Err("runtime missing: uv...")
        fs::write(dir.join("requirements.txt"), "fastapi\n").unwrap();
        let uv_err = infer_prepare_command(&ctx, &uv_spec).unwrap_err();
        assert!(
            matches!(uv_err, EnvError::Exec(ref m) if m.contains("runtime missing: uv")),
            "expected uv missing error, got: {uv_err:?}"
        );

        // 3. package.json exists + node/npm/pnpm missing -> Err("runtime missing: node/npm...")
        let node_spec = ServiceSpec {
            provider: "mise".into(),
            ..uv_spec
        };
        assert_eq!(infer_prepare_command(&ctx, &node_spec).unwrap(), None);
        fs::write(dir.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        let node_err = infer_prepare_command(&ctx, &node_spec).unwrap_err();
        assert!(
            matches!(node_err, EnvError::Exec(ref m) if m.contains("runtime missing: node/npm")),
            "expected node/npm missing error, got: {node_err:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn e2_run_shell_timeout_kills_entire_subprocess_group() {
        let dir = temp_dir("e2-timeout-pg");
        let child_pid_file = dir.join("grandchild.pid");
        let ctx = EnvContext {
            project_id: "proj_timeout".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "worker".into(),
            label: "Worker".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let cmd = format!(
            "sleep 30 & echo $! > '{}' ; wait",
            child_pid_file.display()
        );
        let err = run_shell_in_service_with_timeout(&ctx, &spec, &cmd, Duration::from_millis(350))
            .await
            .unwrap_err();
        assert!(
            matches!(err, EnvError::Exec(ref m) if m.contains("超时")),
            "expected timeout error, got: {err:?}"
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(pid_str) = fs::read_to_string(&child_pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !is_pid_alive(gpid),
                "grandchild process {gpid} MUST be killed when shell times out"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn n04_redact_secrets_scrubs_quoted_and_unquoted_assignments_and_preserves_empty_placeholders() {
        let input = concat!(
            "password=\"secret\" ",
            "WP_DB_PASS='secret' ",
            "API_TOKEN=\"secret with spaces\" ",
            "DB_PASS=unquoted\n",
            "WP_DB_PASS=\n",
            "# comment\n",
            "API_KEY=\n"
        );
        let redacted = redact_secrets(input);
        assert!(!redacted.contains("\"secret\""));
        assert!(!redacted.contains("'secret'"));
        assert!(!redacted.contains("secret with spaces"));
        assert!(!redacted.contains("unquoted"));
        assert!(redacted.contains("password=***REDACTED***"), "redacted={redacted}");
        assert!(redacted.contains("WP_DB_PASS=***REDACTED***"), "redacted={redacted}");
        assert!(redacted.contains("API_TOKEN=***REDACTED***"), "redacted={redacted}");
        assert!(redacted.contains("DB_PASS=***REDACTED***"), "redacted={redacted}");
        // Empty .env.prod.example placeholders MUST stay untouched!
        assert!(
            redacted.contains("\nWP_DB_PASS=\n# comment\nAPI_KEY=\n"),
            "empty placeholders must remain untouched: {redacted}"
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n15_run_shell_reaps_background_grandchild_keeping_pipe_open() {
        let dir = temp_dir("n15-bg-pipe");
        let gpid_file = dir.join("bg.pid");
        let ctx = EnvContext {
            project_id: "proj_bg".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "worker".into(),
            label: "Worker".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            compose_service: None,
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let cmd = format!(
            "echo before-bg; sleep 30 & echo $! > '{}'; exit 0",
            gpid_file.display()
        );
        let started = std::time::Instant::now();
        let res = run_shell_in_service_with_timeout(&ctx, &spec, &cmd, Duration::from_secs(6))
            .await
            .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(res.exit_code, 0);
        assert!(
            res.stdout.excerpt.contains("before-bg"),
            "partial stdout before pipe hang should be preserved: {}",
            res.stdout.excerpt
        );
        assert!(
            elapsed < Duration::from_secs(4),
            "background grandchild holding pipe open must not stall exec: took {elapsed:?}"
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(pid_str) = fs::read_to_string(&gpid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !is_pid_alive(gpid),
                "background grandchild {gpid} MUST be killed when pipe drain times out"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn tl02_sa04_workspace_recipe_validation_rejects_bad_schema_unknown_fields_and_unsupported_providers() {
        // 1. Unsupported schema_version
        let bad_ver = "schema_version = \"99.0\"\nprofile = \"web\"\n";
        let err = parse_and_validate_workspace_recipe(bad_ver).unwrap_err();
        assert!(err.to_string().contains("99.0"), "err={err}");

        // 2. Unknown top-level field
        let bad_top = "schema_version = \"1.0\"\nprofile = \"web\"\nunknown_flag = true\n";
        let err = parse_and_validate_workspace_recipe(bad_top).unwrap_err();
        assert!(err.to_string().contains("unknown_flag"), "err={err}");

        // 3. Unknown service field (e.g. internal_port)
        let bad_svc = r#"
schema_version = "1.0"
profile = "web"

[[services]]
id = "api"
label = "API"
provider = "uv"
internal_port = 8000
"#;
        let err = parse_and_validate_workspace_recipe(bad_svc).unwrap_err();
        assert!(err.to_string().contains("internal_port"), "err={err}");

        // 4. Unsupported providers (pixi, conda, devcontainer, ddev, typos)
        for bad_prov in ["pixi", "conda", "devcontainer", "ddev", "docker_typo"] {
            let raw = format!(
                "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"s\"\nlabel = \"S\"\nprovider = \"{bad_prov}\"\n"
            );
            let err = parse_and_validate_workspace_recipe(&raw).unwrap_err();
            assert!(
                err.to_string().contains(bad_prov),
                "expected error mentioning {bad_prov}, got {err}"
            );
            let orch = EnvOrchestrator::default();
            assert!(orch.try_resolve(bad_prov).is_err());
        }

        // 5. Supported aliases + compose_service + extensions pass cleanly
        let good = r#"
schema_version = "1.0"
profile = "monorepo"

[extensions]
team = "platform"

[[services]]
id = "api"
label = "API"
provider = "native"
workdir = "services/api"

[[services]]
id = "db"
label = "Postgres"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
service_name = "postgres"

[services.extensions]
container_workdir = "/app"
"#;
        let parsed = parse_and_validate_workspace_recipe(good).unwrap();
        assert_eq!(parsed.services.len(), 2);
        assert_eq!(parsed.services[1].compose_service.as_deref(), Some("postgres"));
        assert!(is_compose_provider(&parsed.services[1].provider));
        assert_eq!(normalize_provider_name("native").unwrap(), "mise");
        assert_eq!(normalize_provider_name("compose").unwrap(), "podman-compose");

        // 6. Path traversal in workdir / compose_file rejected
        let bad_work = r#"
schema_version = "1.0"
profile = "web"

[[services]]
id = "api"
label = "API"
provider = "uv"
workdir = "../outside"
"#;
        assert!(parse_and_validate_workspace_recipe(bad_work).is_err());

        let bad_cf = r#"
schema_version = "1.0"
profile = "web"

[[services]]
id = "db"
label = "DB"
provider = "podman-compose"
compose_file = "/etc/docker-compose.yml"
"#;
        assert!(parse_and_validate_workspace_recipe(bad_cf).is_err());
    }

    #[tokio::test]
    async fn tl05_configured_only_service_reports_not_healthy_and_honest_up_message() {
        let dir = temp_dir("tl05-configured-only");
        let spec = ServiceSpec {
            id: "worker".into(),
            label: "Worker".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            compose_service: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let ctx = EnvContext {
            project_id: "proj_tl05".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let orch = EnvOrchestrator::default();
        let prov = orch.try_resolve("mise").unwrap();

        let up_msg = prov.up(&ctx, &spec).await.unwrap();
        assert!(
            up_msg.contains("仅已登记环境配方（未配置 start_cmd，未启动后台进程）"),
            "up_msg={up_msg}"
        );

        let health = prov.health(&ctx, &spec).await;
        assert!(!health.healthy, "configured-only service must NOT report healthy: {health:?}");
        assert!(
            health.detail.contains("configured_only"),
            "health={health:?}"
        );
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn tl01_tl03_compose_exec_runs_in_container_never_falls_back_and_targets_single_service() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("tl01-tl03-compose");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n  db:\n    image: postgres:16-alpine\n",
        )
        .unwrap();
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "api"
label = "API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "api"

[[services]]
id = "db"
label = "DB"
provider = "podman-compose"
compose_file = "deploy/docker-compose.yml"
"#,
        )
        .unwrap();

        // 1. Without docker/podman CLI, PodmanComposeProvider::exec MUST return Err(Unavailable) and NEVER run on host!
        let host_canary = dir.join("host_canary.txt");
        let mut empty_path_env = BTreeMap::new();
        empty_path_env.insert("PATH".to_string(), String::new());
        let ctx_no_cli = EnvContext {
            project_id: "proj_tl01".into(),
            project_root: dir.clone(),
            scoped_env: empty_path_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let recipe = load_workspace_recipe(&dir).unwrap();
        let orch = EnvOrchestrator::default();
        let err = orch
            .exec_service(
                &ctx_no_cli,
                &recipe,
                Some("api"),
                &format!("touch '{}'", host_canary.display()),
            )
            .await
            .unwrap_err();
        assert!(
            matches!(err, EnvError::Unavailable(_)),
            "expected Unavailable when engine missing, got {err:?}"
        );
        assert!(
            !host_canary.exists(),
            "host canary MUST NOT be created when container engine is absent!"
        );

        // 2. With mock docker CLI: verify exec -T, service-scoped up/stop+rm/ps/logs, and dual redacted logs
        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let args_log = dir.join("docker_args.log");
        let fail_flag = dir.join("not_running.flag");
        let docker_script = format!(
            r#"#!/bin/sh
echo "CMD:$*" >> "{}"
for a in "$@"; do
  if [ "$a" = "exec" ]; then
    if [ -f "{}" ]; then
      echo "service \"api\" is not running" >&2
      exit 1
    fi
    echo "CONTAINER_OUT token=sk-secretcontainer1234567890"
    echo '{{"auth_token":"secret_json_tok_999"}}' >&2
    exit 0
  fi
  if [ "$a" = "ps" ]; then
    echo '[{{"Service":"api","State":"running","Health":"healthy"}},{{"Service":"db","State":"exited","Status":"Exited (1)"}}]'
    exit 0
  fi
  if [ "$a" = "config" ]; then
    echo '{{"name":"wpmmcc-proj_tl01","services":{{"api":{{}},"db":{{}}}}}}'
    exit 0
  fi
  if [ "$a" = "logs" ]; then
    echo "api-logs-only"
    exit 0
  fi
done
echo "ok"
"#,
            args_log.display(),
            fail_flag.display()
        );
        let docker_bin = fake_bin.join("docker");
        fs::write(&docker_bin, docker_script).unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        let ctx = EnvContext {
            project_id: "proj_tl01".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        // Container running: exec succeeds, passes `exec -T api sh -lc ...`, persists BOTH redacted stdout & stderr!
        let res = orch
            .exec_service(&ctx, &recipe, Some("api"), "echo hello")
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(res.stdout.excerpt.contains("CONTAINER_OUT"));
        assert!(!res.stdout.excerpt.contains("sk-secretcontainer1234567890"));
        assert!(!res.stderr.excerpt.contains("secret_json_tok_999"));
        let out_log = PathBuf::from(res.stdout.full_log_path.expect("stdout full_log_path"));
        let err_log = PathBuf::from(res.stderr.full_log_path.expect("stderr full_log_path"));
        assert!(out_log.is_file());
        assert!(err_log.is_file());
        assert!(!fs::read_to_string(&out_log).unwrap().contains("sk-secretcontainer1234567890"));
        assert!(!fs::read_to_string(&err_log).unwrap().contains("secret_json_tok_999"));

        // Container NOT running: exec returns Err(Unavailable) and NEVER falls back to host!
        fs::write(&fail_flag, "1").unwrap();
        let down_err = orch
            .exec_service(&ctx, &recipe, Some("api"), "echo hello")
            .await
            .unwrap_err();
        assert!(
            matches!(down_err, EnvError::Unavailable(_)),
            "expected Unavailable when container not running, got {down_err:?}"
        );
        let _ = fs::remove_file(&fail_flag);

        // Service-scoped lifecycle: up -d api, stop api + rm -f -s api (NO compose down!), ps api, logs api!
        let prov = orch.try_resolve("docker-compose").unwrap();
        prov.up(&ctx, &recipe.services[0]).await.unwrap();
        let h_api = prov.health(&ctx, &recipe.services[0]).await;
        assert!(h_api.healthy, "api should be healthy even when sibling db exited: {h_api:?}");
        let _ = orch.logs(&ctx, &recipe, Some("api"));
        prov.down(&ctx, &recipe.services[0]).await.unwrap();

        // Also test implicit multi-service sharing on `db` (no explicit compose_service, shares compose_file!)
        let prov_db = orch.try_resolve("podman-compose").unwrap();
        prov_db.down(&ctx, &recipe.services[1]).await.unwrap();

        let recorded = fs::read_to_string(&args_log).unwrap();
        assert!(recorded.contains("exec -T api sh -lc echo hello"), "recorded={recorded}");
        assert!(recorded.contains("--profile * config --format json --no-env-resolution"));
        // RUN-02 stdin up path may insert `--no-build` between `-d` and the service name.
        assert!(
            recorded.contains("up -d api") || recorded.contains("up -d --no-build api"),
            "recorded={recorded}"
        );
        assert!(recorded.contains("stop api"), "recorded={recorded}");
        assert!(recorded.contains("rm -f -s api"), "recorded={recorded}");
        assert!(recorded.contains("stop db"), "recorded={recorded}");
        assert!(recorded.contains("rm -f -s db"), "recorded={recorded}");
        assert!(recorded.contains("ps --all --format json api"), "recorded={recorded}");
        assert!(recorded.contains("logs --no-color --tail 80 api"), "recorded={recorded}");
        assert!(!recorded.contains(" down"), "must NEVER run global compose down for shared compose_file: {recorded}");

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn il03_il04_dual_redacted_exec_logs_and_expanded_json_token_redaction() {
        let json_sample = r#"{"apikey":"ak_111","api_secret":"as_222","auth_token":"at_333","id_token":"it_444","session_token":"st_555","webhook_token":"wt_666","bearer_token":"bt_777","csrf_token":"ct_888","token":"t_999","jwt":"jwt_000","client_key":"ck_111","ok":"visible"}"#;
        let scrubbed = redact_secrets(json_sample);
        for leaked in [
            "ak_111", "as_222", "at_333", "it_444", "st_555", "wt_666", "bt_777", "ct_888",
            "t_999", "jwt_000", "ck_111",
        ] {
            assert!(!scrubbed.contains(leaked), "leaked `{leaked}` in {scrubbed}");
        }
        assert!(scrubbed.contains(r#""ok":"visible""#));

        let dir = temp_dir("il03-dual-logs");
        let ctx = EnvContext {
            project_id: "proj_il03".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "svc".into(),
            label: "Svc".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            compose_service: None,
            models: vec![],
            optional: false,
            port: None,
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };
        let cmd = if cfg!(target_os = "windows") {
            "echo {\"jwt\":\"secret_out_jwt\"} & echo {\"auth_token\":\"secret_err_tok\"} 1>&2"
        } else {
            "echo '{\"jwt\":\"secret_out_jwt\"}'; echo '{\"auth_token\":\"secret_err_tok\"}' >&2"
        };
        let res = run_shell_in_service(&ctx, &spec, cmd).await.unwrap();
        let out_path = PathBuf::from(res.stdout.full_log_path.expect("stdout full_log_path"));
        let err_path = PathBuf::from(res.stderr.full_log_path.expect("stderr full_log_path"));
        assert!(out_path.to_string_lossy().ends_with("-stdout.log"));
        assert!(err_path.to_string_lossy().ends_with("-stderr.log"));
        let out_disk = fs::read_to_string(&out_path).unwrap();
        let err_disk = fs::read_to_string(&err_path).unwrap();
        assert!(!out_disk.contains("secret_out_jwt"), "out_disk={out_disk}");
        assert!(!err_disk.contains("secret_err_tok"), "err_disk={err_disk}");
        assert!(out_disk.contains("***REDACTED***"));
        assert!(err_disk.contains("***REDACTED***"));

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn m06_prepare_service_all_isolates_port_and_service_id_per_service() {
        let dir = temp_dir("m06-prep-all");
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 41001
prepare_cmd = "echo \"web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""

[[services]]
id = "api"
label = "API"
provider = "mise"
workdir = "."
port = 41002
prepare_cmd = "echo \"api:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
"#,
        )
        .unwrap();
        let recipe = load_workspace_recipe(&dir).unwrap();
        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PORT".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT_WEB".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT_API".to_string(), "41002".to_string());
        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("web".to_string(), 41001);
        allocated_ports.insert("api".to_string(), 41002);

        let ctx = EnvContext {
            project_id: "proj_m06_all".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        let orch = EnvOrchestrator::default();
        let res = orch.prepare_service(&ctx, &recipe, Some("all")).await.unwrap();
        let web_out = res["results"][0]["stdout"]["excerpt"].as_str().unwrap_or("");
        let api_out = res["results"][1]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert!(
            web_out.contains("web:41001:41001:web"),
            "expected web:41001:41001:web, got: {web_out}"
        );
        assert!(
            api_out.contains("api:41002:41002:api"),
            "expected api:41002:41002:api, got: {api_out}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn m06_exec_service_preserves_explicit_port_override_when_already_scoped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("m06-exec-override");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n",
        )
        .unwrap();
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 41001

[[services]]
id = "api"
label = "API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "api"
port = 41002

[[services]]
id = "worker"
label = "Worker"
provider = "mise"
workdir = "."
"#,
        )
        .unwrap();
        let recipe = load_workspace_recipe(&dir).unwrap();

        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let env_log = dir.join("docker_exec_env.log");
        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                "#!/bin/sh\necho \"PORT=${{PORT:-UNSET}} WPMMCC_PORT=${{WPMMCC_PORT:-UNSET}} WPMMCC_PORT_API=${{WPMMCC_PORT_API:-UNSET}} WPMMCC_SERVICE_ID=${{WPMMCC_SERVICE_ID:-UNSET}}\" >> \"{}\"\necho ok\n",
                env_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("web".to_string(), 41001);
        allocated_ports.insert("api".to_string(), 41002);

        // 1. Already scoped to `api` with explicit PORT override `49999` -> MUST preserve 49999!
        let mut scoped_api_override = BTreeMap::new();
        scoped_api_override.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        scoped_api_override.insert("WPMMCC_SERVICE_ID".to_string(), "api".to_string());
        scoped_api_override.insert("PORT".to_string(), "49999".to_string());
        let ctx_override = EnvContext {
            project_id: "proj_m06_ov".into(),
            project_root: dir.clone(),
            scoped_env: scoped_api_override,
            allocated_ports: allocated_ports.clone(),
            explicit_env_keys: BTreeSet::new(),
        };

        let orch = EnvOrchestrator::default();
        orch.exec_service(&ctx_override, &recipe, Some("api"), "echo ok")
            .await
            .unwrap();

        // 2. Scoped to a DIFFERENT service (`web`) -> MUST overwrite PORT to api's 41002 & WPMMCC_SERVICE_ID=api!
        let mut scoped_web = BTreeMap::new();
        scoped_web.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        scoped_web.insert("WPMMCC_SERVICE_ID".to_string(), "web".to_string());
        scoped_web.insert("PORT".to_string(), "41001".to_string());
        scoped_web.insert("WPMMCC_PORT".to_string(), "41001".to_string());
        let ctx_other_svc = EnvContext {
            project_id: "proj_m06_ov".into(),
            project_root: dir.clone(),
            scoped_env: scoped_web,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        orch.exec_service(&ctx_other_svc, &recipe, Some("api"), "echo ok")
            .await
            .unwrap();

        let recorded = fs::read_to_string(&env_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines.len(), 2, "recorded={recorded}");
        assert!(
            lines[0].contains("PORT=49999")
                && lines[0].contains("WPMMCC_PORT=41002")
                && lines[0].contains("WPMMCC_PORT_API=41002")
                && lines[0].contains("WPMMCC_SERVICE_ID=api"),
            "already-scoped explicit PORT override must be preserved while missing port vars are filled: {}",
            lines[0]
        );
        assert!(
            lines[1].contains("PORT=41002")
                && lines[1].contains("WPMMCC_PORT=41002")
                && lines[1].contains("WPMMCC_SERVICE_ID=api"),
            "cross-service context must be overwritten to api's port: {}",
            lines[1]
        );

        // 3. Portless service (`worker`) scoped from `web` MUST clear stale PORT/WPMMCC_PORT/APP_PORT
        let mut scoped_with_app_port = ctx_other_svc.scoped_env.clone();
        scoped_with_app_port.insert("APP_PORT".to_string(), "41001".to_string());
        let ctx_with_app_port = EnvContext {
            project_id: ctx_other_svc.project_id.clone(),
            project_root: ctx_other_svc.project_root.clone(),
            scoped_env: scoped_with_app_port,
            allocated_ports: ctx_other_svc.allocated_ports.clone(),
            explicit_env_keys: BTreeSet::new(),
        };
        let worker_scoped = service_scoped_context(&ctx_with_app_port, &recipe.services[2]);
        assert_eq!(
            worker_scoped.scoped_env.get("WPMMCC_SERVICE_ID").map(String::as_str),
            Some("worker")
        );
        assert!(!worker_scoped.scoped_env.contains_key("PORT"));
        assert!(!worker_scoped.scoped_env.contains_key("WPMMCC_PORT"));
        assert!(!worker_scoped.scoped_env.contains_key("APP_PORT"));

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn m06_logs_preserves_explicit_port_override_when_already_scoped() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("m06-logs-override");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n  worker:\n    image: alpine:3.20\n",
        )
        .unwrap();
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 41001

[[services]]
id = "api"
label = "API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "api"
port = 41002

[[services]]
id = "worker"
label = "Worker"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "worker"
"#,
        )
        .unwrap();
        let recipe = load_workspace_recipe(&dir).unwrap();

        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let env_log = dir.join("docker_logs_env.log");
        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                "#!/bin/sh\necho \"PORT=${{PORT:-UNSET}} APP_PORT=${{APP_PORT:-UNSET}} WPMMCC_PORT=${{WPMMCC_PORT:-UNSET}} WPMMCC_PORT_API=${{WPMMCC_PORT_API:-UNSET}} WPMMCC_SERVICE_ID=${{WPMMCC_SERVICE_ID:-UNSET}}\" >> \"{}\"\necho log-ok\n",
                env_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("web".to_string(), 41001);
        allocated_ports.insert("api".to_string(), 41002);

        let orch = EnvOrchestrator::default();

        // 1. Already scoped to `api` with explicit PORT=49999 -> MUST preserve PORT=49999!
        let mut scoped_api_override = BTreeMap::new();
        scoped_api_override.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        scoped_api_override.insert("WPMMCC_SERVICE_ID".to_string(), "api".to_string());
        scoped_api_override.insert("PORT".to_string(), "49999".to_string());
        let ctx_override = EnvContext {
            project_id: "proj_m06_logs".into(),
            project_root: dir.clone(),
            scoped_env: scoped_api_override,
            allocated_ports: allocated_ports.clone(),
            explicit_env_keys: BTreeSet::new(),
        };
        let _ = orch.logs(&ctx_override, &recipe, Some("api"));

        // 2. Scoped to `web` -> MUST overwrite PORT/APP_PORT/WPMMCC_PORT to api's 41002!
        let mut scoped_web = BTreeMap::new();
        scoped_web.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        scoped_web.insert("WPMMCC_SERVICE_ID".to_string(), "web".to_string());
        scoped_web.insert("PORT".to_string(), "41001".to_string());
        scoped_web.insert("APP_PORT".to_string(), "41001".to_string());
        scoped_web.insert("WPMMCC_PORT".to_string(), "41001".to_string());
        let ctx_web = EnvContext {
            project_id: "proj_m06_logs".into(),
            project_root: dir.clone(),
            scoped_env: scoped_web,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        let _ = orch.logs(&ctx_web, &recipe, Some("api"));

        // 3. Portless compose service `worker` from `web` -> MUST strip stale PORT/APP_PORT/WPMMCC_PORT!
        let _ = orch.logs(&ctx_web, &recipe, Some("worker"));

        let recorded = fs::read_to_string(&env_log).unwrap();
        let lines: Vec<&str> = recorded.lines().collect();
        assert_eq!(lines.len(), 3, "recorded={recorded}");
        assert!(
            lines[0].contains("PORT=49999")
                && lines[0].contains("WPMMCC_PORT=41002")
                && lines[0].contains("WPMMCC_PORT_API=41002")
                && lines[0].contains("WPMMCC_SERVICE_ID=api"),
            "logs must preserve explicit PORT=49999 when already scoped to api: {}",
            lines[0]
        );
        assert!(
            lines[1].contains("PORT=41002")
                && lines[1].contains("APP_PORT=41002")
                && lines[1].contains("WPMMCC_PORT=41002")
                && lines[1].contains("WPMMCC_SERVICE_ID=api"),
            "logs must overwrite cross-service PORT to api's 41002: {}",
            lines[1]
        );
        assert!(
            lines[2].contains("PORT=UNSET")
                && lines[2].contains("APP_PORT=UNSET")
                && lines[2].contains("WPMMCC_PORT=UNSET")
                && lines[2].contains("WPMMCC_SERVICE_ID=worker"),
            "logs must strip stale ports for portless service worker: {}",
            lines[2]
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn r05_explicit_user_port_preserved_across_all_and_targeted_prepare_up_exec_logs() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("r05-explicit-port");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  api:\n    image: alpine:3.20\n",
        )
        .unwrap();
        let up_log = dir.join("up_port.log");
        fs::write(
            dir.join("workspace.toml"),
            format!(
                r#"schema_version = "1.0"
profile = "monorepo"

[[services]]
id = "web"
label = "Web"
provider = "mise"
workdir = "."
port = 41001
prepare_cmd = "echo \"web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
start_cmd = "echo \"up:web:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\" >> \"{}\""

[[services]]
id = "api"
label = "API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "api"
port = 41002
prepare_cmd = "echo \"api:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""

[[services]]
id = "worker"
label = "Worker"
provider = "mise"
workdir = "."
prepare_cmd = "echo \"worker:$PORT:$WPMMCC_PORT:$WPMMCC_SERVICE_ID\""
"#,
                up_log.display()
            ),
        )
        .unwrap();
        let recipe = load_workspace_recipe(&dir).unwrap();

        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let compose_log = dir.join("compose_env.log");
        let stub_script = format!(
            "#!/bin/sh\necho \"PORT=${{PORT:-UNSET}} WPMMCC_PORT=${{WPMMCC_PORT:-UNSET}} WPMMCC_SERVICE_ID=${{WPMMCC_SERVICE_ID:-UNSET}} ARGS=$*\" >> \"{}\"\necho compose-ok\n",
            compose_log.display()
        );
        for bin_name in ["podman", "docker"] {
            let stub_bin = fake_bin.join(bin_name);
            fs::write(&stub_bin, &stub_script).unwrap();
            fs::set_permissions(&stub_bin, fs::Permissions::from_mode(0o755)).unwrap();
        }

        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("web".to_string(), 41001);
        allocated_ports.insert("api".to_string(), 41002);

        let base_path = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_string());
        let combined_path = format!("{}:{base_path}", fake_bin.display());

        // 1. Explicit user PORT=9099 and WPMMCC_PORT=9199 with NO pre-set WPMMCC_SERVICE_ID (`all` call)
        let mut explicit_env = BTreeMap::new();
        explicit_env.insert("PATH".to_string(), combined_path.clone());
        explicit_env.insert("PORT".to_string(), "9099".to_string());
        explicit_env.insert("WPMMCC_PORT".to_string(), "9199".to_string());
        let mut explicit_keys = BTreeSet::new();
        explicit_keys.insert("PORT".to_string());
        explicit_keys.insert("WPMMCC_PORT".to_string());

        let ctx_all = EnvContext {
            project_id: "proj_r05".into(),
            project_root: dir.clone(),
            scoped_env: explicit_env.clone(),
            allocated_ports: allocated_ports.clone(),
            explicit_env_keys: explicit_keys.clone(),
        };
        let mut targeted_env = explicit_env.clone();
        targeted_env.insert("WPMMCC_SERVICE_ID".to_string(), "web".to_string());
        let ctx_targeted_web = EnvContext {
            project_id: "proj_r05".into(),
            project_root: dir.clone(),
            scoped_env: targeted_env,
            allocated_ports: allocated_ports.clone(),
            explicit_env_keys: explicit_keys.clone(),
        };

        // service_scoped_context MUST return identical PORT=9099 & WPMMCC_PORT=9199 for `all` vs targeted (including portless `worker`)
        for svc in &recipe.services {
            let from_all = service_scoped_context(&ctx_all, svc);
            let from_targeted = service_scoped_context(&ctx_targeted_web, svc);
            assert_eq!(from_all.scoped_env.get("PORT").map(String::as_str), Some("9099"));
            assert_eq!(from_targeted.scoped_env.get("PORT").map(String::as_str), Some("9099"));
            assert_eq!(
                from_all.scoped_env.get("WPMMCC_PORT").map(String::as_str),
                Some("9199")
            );
            assert_eq!(
                from_targeted.scoped_env.get("WPMMCC_PORT").map(String::as_str),
                Some("9199")
            );
        }

        let orch = EnvOrchestrator::default();
        // prepare all vs targeted web
        let prep_all = orch.prepare_service(&ctx_all, &recipe, Some("all")).await.unwrap();
        let web_all_stdout = prep_all["results"][0]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert!(web_all_stdout.contains("web:9099:9199:web"), "got: {web_all_stdout}");
        let worker_all_stdout = prep_all["results"][2]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert!(worker_all_stdout.contains("worker:9099:9199:worker"), "got: {worker_all_stdout}");

        let prep_web = orch.prepare_service(&ctx_targeted_web, &recipe, Some("web")).await.unwrap();
        let web_target_stdout = prep_web["results"][0]["stdout"]["excerpt"].as_str().unwrap_or("");
        assert!(web_target_stdout.contains("web:9099:9199:web"), "got: {web_target_stdout}");

        // exec on web (via ctx_all and ctx_targeted_web)
        let exec_all = orch
            .exec_service(&ctx_all, &recipe, Some("web"), "echo \"$PORT:$WPMMCC_PORT\"")
            .await
            .unwrap();
        let exec_target = orch
            .exec_service(&ctx_targeted_web, &recipe, Some("web"), "echo \"$PORT:$WPMMCC_PORT\"")
            .await
            .unwrap();
        assert!(exec_all.stdout.excerpt.contains("9099:9199"), "got: {}", exec_all.stdout.excerpt);
        assert!(exec_target.stdout.excerpt.contains("9099:9199"), "got: {}", exec_target.stdout.excerpt);

        // up on web (ProcessManager::spawn_service MUST also preserve explicit PORT=9099)
        let web_ctx_from_all = service_scoped_context(&ctx_all, &recipe.services[0]);
        let prov = orch.try_resolve("mise").unwrap();
        prov.up(&web_ctx_from_all, &recipe.services[0]).await.unwrap();
        for _ in 0..40 {
            if up_log.is_file() && fs::read_to_string(&up_log).unwrap_or_default().contains("up:web:") {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let up_recorded = fs::read_to_string(&up_log).unwrap_or_default();
        assert!(up_recorded.contains("up:web:9099:9199:web"), "up_recorded={up_recorded}");
        let _ = prov.down(&web_ctx_from_all, &recipe.services[0]).await;

        // logs on api (compose) via ctx_all MUST preserve PORT=9099 & WPMMCC_PORT=9199
        let _ = orch.logs(&ctx_all, &recipe, Some("api"));
        let compose_recorded = fs::read_to_string(&compose_log).unwrap_or_default();
        assert!(
            compose_recorded.contains("PORT=9099 WPMMCC_PORT=9199 WPMMCC_SERVICE_ID=api"),
            "compose_recorded={compose_recorded}"
        );

        // 2. When user did NOT explicitly set PORT (`explicit_env_keys` empty), per-service isolation MUST hold!
        let mut default_env = BTreeMap::new();
        default_env.insert("PATH".to_string(), combined_path);
        default_env.insert("PORT".to_string(), "41001".to_string());
        default_env.insert("WPMMCC_PORT".to_string(), "41001".to_string());
        let ctx_default = EnvContext {
            project_id: "proj_r05_def".into(),
            project_root: dir.clone(),
            scoped_env: default_env,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        let api_default = service_scoped_context(&ctx_default, &recipe.services[1]);
        let worker_default = service_scoped_context(&ctx_default, &recipe.services[2]);
        assert_eq!(api_default.scoped_env.get("PORT").map(String::as_str), Some("41002"));
        assert_eq!(api_default.scoped_env.get("WPMMCC_PORT").map(String::as_str), Some("41002"));
        assert!(!worker_default.scoped_env.contains_key("PORT"));
        assert!(!worker_default.scoped_env.contains_key("WPMMCC_PORT"));

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn k25_check_service_health_rejects_reused_pid_and_stays_strictly_read_only() {
        let dir = temp_dir("k25-health-id");
        let pids_dir = dir.join(".wpmmcc-dev/pids");
        fs::create_dir_all(&pids_dir).unwrap();

        // Spawn an unrelated process (`tail -f /dev/null`) that is alive on OS,
        // and write a stale PID file claiming it's our `python3` API service.
        let mut unrelated = tokio::process::Command::new("tail")
            .args(["-f", "/dev/null"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let unrelated_pid = unrelated.id().unwrap();

        let pid_file = pids_dir.join("api.json");
        let stale_rec = process_mgr::ManagedProcessRecord {
            service_id: "api".into(),
            pid: unrelated_pid,
            pgid: Some(unrelated_pid),
            port: Some(18991),
            started_at: chrono::Utc::now().to_rfc3339(),
            log_path: String::new(),
            command_fingerprint: Some("exec=python3|svc=api|port=18991".into()),
            os_start_marker: Some("1".into()),
        };
        fs::write(&pid_file, serde_json::to_string_pretty(&stale_rec).unwrap()).unwrap();

        let ctx = EnvContext {
            project_id: "proj_k25".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "api".into(),
            label: "API".into(),
            provider: "uv".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: Some("python3 app.py".into()),
            health_url: None,
            compose_file: None,
            compose_service: None,
            models: vec![],
            optional: false,
            port: Some(18991),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let h = check_service_health("uv", &ctx, &spec).await;
        assert!(!h.healthy, "reused unrelated PID MUST report unhealthy: {h:?}");
        assert!(
            h.detail.contains("受管进程已退出或 PID 已被其他进程复用"),
            "unexpected detail: {}",
            h.detail
        );
        assert!(
            pid_file.is_file(),
            "check_service_health MUST remain strictly read-only and NOT delete PID file"
        );
        assert!(
            is_pid_alive(unrelated_pid),
            "check_service_health MUST NOT terminate unrelated process"
        );

        let _ = unrelated.kill().await;
        let _ = unrelated.wait().await;
        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn a3_exec_strips_forbidden_wpmmcc_vars_while_preserving_contract_vars() {
        let dir = temp_dir("a3-env-sanitize");
        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("WPMMCC_OWNER_TOKEN".into(), "top-secret-owner".into());
        scoped_env.insert("WPMMCC_UI_BRIDGE_TOKEN".into(), "top-secret-ui".into());
        scoped_env.insert("WPMMCC_INTERNAL_HMAC_SECRET".into(), "top-secret-hmac".into());
        scoped_env.insert("WPMMCC_RUN_INPUT_0".into(), "safe-input".into());
        scoped_env.insert("APP_CUSTOM_VAR".into(), "hello-app".into());

        let mut allocated_ports = BTreeMap::new();
        allocated_ports.insert("api".to_string(), 19222);

        let ctx = EnvContext {
            project_id: "proj_a3".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports,
            explicit_env_keys: BTreeSet::new(),
        };
        let spec = ServiceSpec {
            id: "api".into(),
            label: "API".into(),
            provider: "mise".into(),
            workdir: ".".into(),
            prepare_cmd: None,
            start_cmd: None,
            health_url: None,
            compose_file: None,
            compose_service: None,
            models: vec![],
            optional: false,
            port: Some(19222),
            runtimes: BTreeMap::new(),
            exec_allowlist: Vec::new(),
            extensions: BTreeMap::new(),
            extra_unknown_fields: BTreeMap::new(),
        };

        let res = run_shell_in_service(
            &ctx,
            &spec,
            "echo \"OWNER=${WPMMCC_OWNER_TOKEN:-UNSET} UI=${WPMMCC_UI_BRIDGE_TOKEN:-UNSET} HMAC=${WPMMCC_INTERNAL_HMAC_SECRET:-UNSET} SVC=$WPMMCC_SERVICE_ID PORT=$WPMMCC_PORT IN=$WPMMCC_RUN_INPUT_0 APP=$APP_CUSTOM_VAR\"",
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);
        let out = &res.stdout.excerpt;
        assert!(out.contains("OWNER=UNSET"), "out={out}");
        assert!(out.contains("UI=UNSET"), "out={out}");
        assert!(out.contains("HMAC=UNSET"), "out={out}");
        assert!(out.contains("SVC=api"), "out={out}");
        assert!(out.contains("PORT=19222"), "out={out}");
        assert!(out.contains("IN=safe-input"), "out={out}");
        assert!(out.contains("APP=hello-app"), "out={out}");

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn a9_resolve_js_package_manager_priority_and_no_silent_swap_when_missing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("a9-js-pm");
        let bin_dir = dir.join("bins");
        fs::create_dir_all(&bin_dir).unwrap();
        for tool in ["npm", "pnpm", "yarn", "bun"] {
            let p = bin_dir.join(tool);
            fs::write(&p, "#!/bin/sh\necho ok\n").unwrap();
            fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let mut env_all = BTreeMap::new();
        env_all.insert("PATH".into(), bin_dir.to_string_lossy().to_string());

        let proj = dir.join("proj");
        fs::create_dir_all(&proj).unwrap();

        // 1. Default -> npm when nothing declared
        fs::write(proj.join("package.json"), r#"{"name":"demo"}"#).unwrap();
        let r_def = resolve_js_package_manager_with_env(&proj, &env_all).unwrap();
        assert_eq!(r_def.manager, "npm");
        assert_eq!(r_def.source, "default");

        // 2. Lockfile -> yarn.lock selects yarn
        fs::write(proj.join("yarn.lock"), "# yarn lockfile\n").unwrap();
        let r_lock = resolve_js_package_manager_with_env(&proj, &env_all).unwrap();
        assert_eq!(r_lock.manager, "yarn");
        assert_eq!(r_lock.source, "lockfile");
        assert_eq!(r_lock.lockfile.as_deref(), Some("yarn.lock"));

        // 3. package.json#packageManager overrides lockfile!
        fs::write(
            proj.join("package.json"),
            r#"{"name":"demo","packageManager":"pnpm@9.12.0+sha512.abc"}"#,
        )
        .unwrap();
        let r_pkg = resolve_js_package_manager_with_env(&proj, &env_all).unwrap();
        assert_eq!(r_pkg.manager, "pnpm");
        assert_eq!(r_pkg.source, "package.json");
        assert_eq!(r_pkg.version.as_deref(), Some("9.12.0"));

        // 4. workspace.toml overrides package.json#packageManager!
        fs::write(
            proj.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"web\"\n\n[extensions]\npackage_manager = \"bun@1.1.20\"\n",
        )
        .unwrap();
        let r_ws = resolve_js_package_manager_with_env(&proj, &env_all).unwrap();
        assert_eq!(r_ws.manager, "bun");
        assert_eq!(r_ws.source, "workspace.toml");
        assert_eq!(r_ws.version.as_deref(), Some("1.1.20"));

        // 5. Missing declared tool MUST fail with actionable error rather than silently swapping to npm!
        let npm_only_dir = dir.join("npm-only-bin");
        fs::create_dir_all(&npm_only_dir).unwrap();
        let npm_bin = npm_only_dir.join("npm");
        fs::write(&npm_bin, "#!/bin/sh\necho npm\n").unwrap();
        fs::set_permissions(&npm_bin, fs::Permissions::from_mode(0o755)).unwrap();
        let mut env_npm_only = BTreeMap::new();
        env_npm_only.insert("PATH".into(), npm_only_dir.to_string_lossy().to_string());

        let err = resolve_js_package_manager_with_env(&proj, &env_npm_only).unwrap_err();
        assert!(
            matches!(err, EnvError::RuntimeMissing(ref m) if m.contains("bun") && m.contains("workspace.toml")),
            "expected actionable RuntimeMissing for missing bun, got: {err:?}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a9_prepare_tracks_pending_marker_and_dependency_fingerprint() {
        let dir = temp_dir("a9-prep-fp");
        fs::write(dir.join("package.json"), r#"{"name":"fp-demo","version":"1.0.0"}"#).unwrap();
        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "web"

[[services]]
id = "ok-svc"
label = "OK"
provider = "mise"
workdir = "."
prepare_cmd = "echo prepared-ok"

[[services]]
id = "fail-svc"
label = "Fail"
provider = "mise"
workdir = "."
prepare_cmd = "exit 1"
"#,
        )
        .unwrap();

        let fp1 = compute_dependency_fingerprint(&dir).unwrap();
        assert_eq!(fp1.len(), 64);

        let recipe = load_workspace_recipe(&dir).unwrap();
        let ctx = EnvContext {
            project_id: "proj_a9_fp".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let orch = EnvOrchestrator::default();

        // 1. Successful prepare updates fingerprint and removes prepare-pending.json!
        let ok_res = orch.prepare_service(&ctx, &recipe, Some("ok-svc")).await.unwrap();
        assert_eq!(ok_res["dependency_fingerprint"].as_str(), Some(fp1.as_str()));
        assert!(
            read_prepare_pending_marker(&dir).is_none(),
            "prepare-pending.json must be removed on success"
        );
        let saved_fp = read_prepare_fingerprint(&dir).expect("fingerprint must be saved");
        assert_eq!(saved_fp.fingerprint, fp1);

        // 2. Modifying dependency manifest changes fingerprint
        fs::write(dir.join("package.json"), r#"{"name":"fp-demo","version":"2.0.0"}"#).unwrap();
        let fp2 = compute_dependency_fingerprint(&dir).unwrap();
        assert_ne!(fp1, fp2);

        // 3. Failing prepare leaves prepare-pending.json in place!
        let fail_err = orch.prepare_service(&ctx, &recipe, Some("fail-svc")).await;
        assert!(fail_err.is_err());
        let pending = read_prepare_pending_marker(&dir)
            .expect("prepare-pending.json must remain when prepare fails");
        assert_eq!(pending.target_service, "fail-svc");
        assert_eq!(pending.fingerprint, fp2);

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn a9_probe_service_readiness_verifies_http_tcp_and_redacts_log_tail_on_timeout() {
        let dir = temp_dir("a9-readiness");
        let log_path = dir.join("svc.log");
        fs::write(
            &log_path,
            "booting...\nAuthorization: Bearer super_secret_token_987654321\nERROR: failed to bind\n",
        )
        .unwrap();

        // 1. Live HTTP + TCP listener passes immediately
        let app = Router::new().route("/ready", get(|| async { "ready" }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = listener.local_addr().unwrap().port();
        let srv = tokio::spawn(async move {
            let _ = axum::serve(listener, app).await;
        });

        let ready_url = format!("http://127.0.0.1:{live_port}/ready");
        probe_service_readiness(Some(&ready_url), Some(live_port), &log_path, Duration::from_secs(2))
            .await
            .unwrap();
        probe_service_readiness(None, Some(live_port), &log_path, Duration::from_secs(2))
            .await
            .unwrap();
        srv.abort();

        // 2. Unused port times out and returns probed port + REDACTED log tail!
        let closed_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let dead_port = closed_listener.local_addr().unwrap().port();
        drop(closed_listener);

        let timeout_err =
            probe_service_readiness(None, Some(dead_port), &log_path, Duration::from_millis(250))
                .await
                .unwrap_err();
        assert!(
            timeout_err.contains(&format!("127.0.0.1:{dead_port}")),
            "timeout error must include probed port: {timeout_err}"
        );
        assert!(
            timeout_err.contains("ERROR: failed to bind"),
            "timeout error must include log tail: {timeout_err}"
        );
        assert!(
            !timeout_err.contains("super_secret_token_987654321"),
            "log tail in readiness error MUST be redacted: {timeout_err}"
        );
        assert!(timeout_err.contains("***REDACTED***"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn a10_redact_secrets_scrubs_home_dirs_urls_query_params_cookies_and_json_escaped_strings() {
        let sample = concat!(
            "mac=/Users/alice/projects/app linux=/home/bob/work ",
            "win=C:\\Users\\Charlie\\repo win_json=\"C:\\\\Users\\\\Dana\\\\repo\" ",
            "safe_url=https://example.com/home/docs ",
            "cred_url=https://deploy:TopSecretPw@git.example.com/org/repo.git ",
            "q_url=https://api.example.com/cb?code=oauth_code_123&access_token=at_secret_99&api_key=ak_44&sig=sig_55&safe=ok#token=frag_tok_77\n",
            r#"msg="download failed: Get \"https://registry.example.com/blob?X-Amz-Credential=fixture_credential%2Fscope&X-Amz-Signature=fixture_sigv4&X-Amz-Security-Token=fixture_security_token&part=1\": blocked""#,
            "\n",
            "Cookie: session_id=cookie_secret_abc; theme=dark\n",
            "Set-Cookie: sid=set_cookie_secret_xyz; HttpOnly; Secure\n",
            r#"{"nested":"{\"Authorization\":\"Bearer nested_bearer_secret_12345\",\"password\":\"nested_pw_88\",\"url\":\"https://u:nested_url_pw@host/p?signature=nested_sig_99\",\"safe\":\"visible\"}"}"#
        );

        let redacted = redact_secrets(sample);
        for leaked in [
            "/Users/alice",
            "/home/bob",
            "C:\\Users\\Charlie",
            "C:\\\\Users\\\\Dana",
            "TopSecretPw",
            "oauth_code_123",
            "at_secret_99",
            "ak_44",
            "sig_55",
            "frag_tok_77",
            "cookie_secret_abc",
            "set_cookie_secret_xyz",
            "nested_bearer_secret_12345",
            "nested_pw_88",
            "nested_url_pw",
            "nested_sig_99",
            "fixture_credential",
            "fixture_sigv4",
            "fixture_security_token",
        ] {
            assert!(
                !redacted.contains(leaked),
                "sensitive value `{leaked}` leaked in redacted output:\n{redacted}"
            );
        }

        assert!(redacted.contains("mac=~/projects/app"), "redacted={redacted}");
        assert!(redacted.contains("linux=~/work"), "redacted={redacted}");
        assert!(redacted.contains("win=~\\repo"), "redacted={redacted}");
        assert!(redacted.contains("win_json=\"~\\\\repo\""), "redacted={redacted}");
        assert!(
            redacted.contains("safe_url=https://example.com/home/docs"),
            "non-home HTTP URL /home/docs must not be corrupted: {redacted}"
        );
        assert!(
            redacted.contains("cred_url=https://***:***@git.example.com/org/repo.git"),
            "redacted={redacted}"
        );
        assert!(
            redacted.contains("?code=***REDACTED***&access_token=***REDACTED***&api_key=***REDACTED***&sig=***REDACTED***&safe=ok#token=***REDACTED***"),
            "redacted={redacted}"
        );
        assert!(redacted.contains("Cookie: ***REDACTED***"), "redacted={redacted}");
        assert!(redacted.contains("Set-Cookie: ***REDACTED***"), "redacted={redacted}");
        assert!(redacted.contains("X-Amz-Signature=***REDACTED***"));
        assert!(redacted.contains("&part=1"));
        assert!(redacted.contains(r#"\"safe\":\"visible\""#), "redacted={redacted}");
    }

    #[test]
    fn no_proxy_merge_preserves_custom_entries_and_adds_loopback_hosts() {
        let merged = merge_loopback_no_proxy(Some("corp.internal,10.0.0.0/8,localhost"));
        for req in REQUIRED_NO_PROXY_ENTRIES {
            assert!(
                merged.split(',').any(|p| p.trim() == *req),
                "missing required NO_PROXY entry `{req}` in `{merged}`"
            );
        }
        assert!(merged.contains("corp.internal"));
        assert!(merged.contains("10.0.0.0/8"));
    }

    #[cfg(not(target_os = "windows"))]
    #[test]
    fn resolve_compose_backend_prefers_docker_even_when_podman_first_in_path() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("backend-prio");
        let pod_dir = dir.join("pod_first");
        let dock_dir = dir.join("dock_second");
        fs::create_dir_all(&pod_dir).unwrap();
        fs::create_dir_all(&dock_dir).unwrap();

        let pod_bin = pod_dir.join("podman");
        fs::write(&pod_bin, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&pod_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let dock_bin = dock_dir.join("docker");
        fs::write(&dock_bin, "#!/bin/sh\nif [ \"$1\" = \"compose\" ]; then exit 0; fi\nexit 0\n").unwrap();
        fs::set_permissions(&dock_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert(
            "PATH".to_string(),
            format!("{}:{}", pod_dir.display(), dock_dir.display()),
        );
        let ctx = EnvContext {
            project_id: "proj_prio".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };

        let backend = resolve_compose_backend(&ctx).expect("must resolve docker");
        assert_eq!(backend.engine_name(), "docker");
        assert_eq!(backend.docker_bin, dock_bin);
        assert!(backend.compose_bin.is_none());

        // Standalone docker-compose fallback when `docker compose version` fails
        fs::write(&dock_bin, "#!/bin/sh\nif [ \"$1\" = \"compose\" ]; then exit 1; fi\nexit 0\n").unwrap();
        let standalone = dock_dir.join("docker-compose");
        fs::write(&standalone, "#!/bin/sh\nexit 0\n").unwrap();
        fs::set_permissions(&standalone, fs::Permissions::from_mode(0o755)).unwrap();
        let backend_standalone = resolve_compose_backend(&ctx).expect("must resolve standalone");
        assert_eq!(backend_standalone.compose_bin, Some(standalone));

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn prepare_compose_service_skips_when_cached_and_pulls_when_missing() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("compose-prepare");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  db:\n    image: docker.io/library/postgres:16-alpine\n",
        )
        .unwrap();
        fs::write(
            dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n[[services]]\nid = \"db\"\nlabel = \"DB\"\nprovider = \"compose\"\nworkdir = \".\"\ncompose_file = \"deploy/docker-compose.yml\"\n",
        )
        .unwrap();

        let fake_bin = dir.join("bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let log_file = dir.join("docker_calls.log");
        let missing_flag = dir.join("missing.flag");

        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                r#"#!/bin/sh
echo "$* NO_PROXY=$NO_PROXY" >> "{}"
if [ "$1" = "compose" ] && [ "$2" = "version" ]; then
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  if [ -f "{}" ]; then
    echo "No such image" >&2
    exit 1
  fi
  exit 0
fi
if [ "$1" = "info" ]; then
  echo "29.9.3"
  exit 0
fi
echo "pulled ok"
exit 0
"#,
                log_file.display(),
                missing_flag.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        let ctx = EnvContext {
            project_id: "proj_prep".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let recipe = load_workspace_recipe(&dir).unwrap();
        let orch = EnvOrchestrator::default();

        // 1. Cached image skips pull cleanly
        let cached = orch.prepare_service(&ctx, &recipe, Some("db")).await.unwrap();
        assert_eq!(cached["results"][0]["reason"], "cached_local");
        assert_eq!(cached["results"][0]["skipped"], true);

        // 2. Missing image triggers bounded compose pull with NO_PROXY injected
        let _ = fs::remove_file(&log_file);
        fs::write(&missing_flag, "1").unwrap();
        let pulled = orch.prepare_service(&ctx, &recipe, Some("db")).await.unwrap();
        assert_eq!(pulled["results"][0]["prepared"], true);
        assert_eq!(pulled["results"][0]["skipped"], false);
        assert_eq!(pulled["results"][0]["command"], "docker compose pull --ignore-buildable");
        let logged = fs::read_to_string(&log_file).unwrap();
        assert!(logged.contains("pull --ignore-buildable"));
        assert!(logged.contains("host.docker.internal"));

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn run02_compose_up_uses_validated_stdin_not_disk_reread() {
        // Full `docker compose up` is heavy; this unit locks the TOCTOU contract:
        // after security validation produced a model, up must use stdin.
        assert_eq!(
            compose_launch_input(true, true),
            ComposeLaunchInput::ValidatedModelStdin
        );
        assert_eq!(
            compose_launch_input(false, true),
            ComposeLaunchInput::OnDiskComposeFiles
        );
        assert_eq!(
            compose_launch_input(true, false),
            ComposeLaunchInput::OnDiskComposeFiles
        );
    }

    #[test]
    fn mir01_cn_deny_unpinned_fails_closed_without_falling_back_to_original() {
        let dir = temp_dir("mir01-deny-unpinned-cn");
        let compose_path = dir.join("deploy/docker-compose.yml");
        fs::create_dir_all(compose_path.parent().unwrap()).unwrap();
        fs::write(
            &compose_path,
            "services:\n  app:\n    image: ghcr.io/example/app:1.0\n",
        )
        .unwrap();
        fs::create_dir_all(dir.join(".wpmmcc-dev")).unwrap();
        fs::write(
            dir.join(".wpmmcc-dev/image-digests.json"),
            serde_json::json!({
                "policy": "deny_unpinned",
                "images": {}
            })
            .to_string(),
        )
        .unwrap();

        let override_manifest = dir.join("hot-mirrors.json");
        fs::write(
            &override_manifest,
            serde_json::json!({
                "schema_version": "2.0",
                "layers": {
                    "binaries": {},
                    "containers": {
                        "registries_cn": ["docker.m.daocloud.io"],
                        "registries_official": ["docker.io"],
                        "prefix_mirrors_cn": {
                            "ghcr.io": "ghcr.custom.mirror.example"
                        }
                    },
                    "package_managers": {}
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let mut scoped = BTreeMap::new();
        scoped.insert("WPMMCC_MIRROR_PRESET".into(), "china_mainland".into());
        scoped.insert(
            "WPMMCC_MIRRORS_MANIFEST_PATH".into(),
            override_manifest.to_string_lossy().into_owned(),
        );
        let ctx = EnvContext {
            project_id: "proj_mir01".into(),
            project_root: dir.clone(),
            scoped_env: scoped,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let err = resolve_effective_compose_files_with_exclusions(&ctx, &compose_path, None, &[])
            .expect_err("DenyUnpinned must fail-closed in CN rewrite path");
        assert!(
            err.to_string().contains("DenyUnpinned") || err.to_string().contains("未钉扎"),
            "{err}"
        );
        let override_file = dir
            .join(".wpmmcc-dev")
            .join("runtime")
            .join("compose.mirrors.override.yml");
        assert!(!override_file.exists(), "must not emit CN override on deny");

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn cn_prefix_mirror_compose_override_generates_and_cleans_up_without_mutating_source() {
        let dir = temp_dir("cn-compose-override");
        let compose_path = dir.join("deploy/docker-compose.yml");
        fs::create_dir_all(compose_path.parent().unwrap()).unwrap();
        let original_yml = r#"services:
  app:
    image: ghcr.io/muchobien/pocketbase:0.22.27
  db:
    image: docker.io/library/postgres:16-alpine
"#;
        fs::write(&compose_path, original_yml).unwrap();

        let override_manifest = dir.join("hot-mirrors.json");
        fs::write(
            &override_manifest,
            serde_json::json!({
                "schema_version": "2.0",
                "layers": {
                    "binaries": {},
                    "containers": {
                        "registries_cn": ["docker.m.daocloud.io"],
                        "registries_official": ["docker.io"],
                        "prefix_mirrors_cn": {
                            "ghcr.io": "ghcr.custom.mirror.example"
                        }
                    },
                    "package_managers": {}
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let mut scoped_cn = BTreeMap::new();
        scoped_cn.insert("WPMMCC_MIRROR_PRESET".into(), "china_mainland".into());
        scoped_cn.insert(
            "WPMMCC_MIRRORS_MANIFEST_PATH".into(),
            override_manifest.to_string_lossy().into_owned(),
        );
        let ctx_cn = EnvContext {
            project_id: "proj_cn".into(),
            project_root: dir.clone(),
            scoped_env: scoped_cn,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let files_cn = resolve_effective_compose_files(&ctx_cn, &compose_path, None);
        assert_eq!(files_cn.len(), 2);
        let override_yml = fs::read_to_string(&files_cn[1]).unwrap();
        assert!(override_yml.contains("ghcr.custom.mirror.example/muchobien/pocketbase:0.22.27"));
        assert!(!override_yml.contains("postgres"));
        assert_eq!(fs::read_to_string(&compose_path).unwrap(), original_yml);

        let eff_imgs = effective_declared_compose_images(&ctx_cn, original_yml, None);
        assert!(eff_imgs.contains(&"ghcr.custom.mirror.example/muchobien/pocketbase:0.22.27".to_string()));
        assert!(eff_imgs.contains(&"docker.io/library/postgres:16-alpine".to_string()));

        // Switching to global cleans up override file
        let mut scoped_global = BTreeMap::new();
        scoped_global.insert("WPMMCC_MIRROR_PRESET".into(), "global".into());
        let ctx_global = EnvContext {
            project_id: "proj_cn".into(),
            project_root: dir.clone(),
            scoped_env: scoped_global,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let files_global = resolve_effective_compose_files(&ctx_global, &compose_path, None);
        assert_eq!(files_global.len(), 1);
        assert!(!files_cn[1].exists());

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn compose_pull_records_failure_and_fails_over_to_next_healthy_proxy() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("compose-pull-failover");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  app:\n    image: ghcr.io/muchobien/pocketbase:0.22.27\n",
        )
        .unwrap();
        fs::write(
            dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"monorepo\"\n\n[[services]]\nid = \"app\"\nlabel = \"App\"\nprovider = \"compose\"\nworkdir = \".\"\ncompose_file = \"deploy/docker-compose.yml\"\n",
        )
        .unwrap();

        let manifest_path = dir.join("mirrors.json");
        let health_path = dir.join("mirror-health.json");
        fs::write(
            &manifest_path,
            serde_json::json!({
                "schema_version": "2.1",
                "layers": {
                    "binaries": {},
                    "containers": {
                        "registries_cn": ["docker.m.daocloud.io"],
                        "registries_official": ["docker.io"],
                        "prefix_mirrors_cn": {
                            "ghcr.io": "ghcr.m.daocloud.io"
                        },
                        "prefix_mirror_candidates_cn": {
                            "ghcr.io": [
                                "ghcr.m.daocloud.io",
                                "ghcr.1ms.run"
                            ]
                        }
                    },
                    "package_managers": {}
                },
                "catalog": []
            })
            .to_string(),
        )
        .unwrap();

        let fake_bin = dir.join("bin");
        fs::create_dir_all(&fake_bin).unwrap();
        let override_yml_path = dir.join(".wpmmcc-dev/runtime/compose.mirrors.override.yml");
        let log_file = dir.join("pull_attempts.log");
        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                r#"#!/bin/sh
if [ "$1" = "compose" ] && [ "$2" = "version" ]; then
  exit 0
fi
if [ "$1" = "info" ]; then
  echo "29.9.3"
  exit 0
fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then
  exit 1
fi
if [ "$1" = "compose" ]; then
  OVR=$(cat "{}" 2>/dev/null || true)
  echo "ARGS=$* OVR=$OVR" >> "{}"
  if echo "$OVR" | grep -q "ghcr.m.daocloud.io"; then
    echo "Error response from daemon: proxy ghcr.m.daocloud.io unavailable" >&2
    exit 1
  fi
  echo "pulled from healthy fallback"
  exit 0
fi
exit 0
"#,
                override_yml_path.display(),
                log_file.display(),
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert(
            "PATH".to_string(),
            format!("{}:/usr/bin:/bin", fake_bin.to_string_lossy()),
        );
        scoped_env.insert("WPMMCC_MIRROR_PRESET".to_string(), "china_mainland".to_string());
        scoped_env.insert(
            "WPMMCC_MIRRORS_MANIFEST_PATH".to_string(),
            manifest_path.to_string_lossy().to_string(),
        );
        scoped_env.insert(
            "WPMMCC_MIRROR_HEALTH_PATH".to_string(),
            health_path.to_string_lossy().to_string(),
        );
        let ctx = EnvContext {
            project_id: "proj_failover".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: BTreeMap::new(),
            explicit_env_keys: BTreeSet::new(),
        };
        let recipe = load_workspace_recipe(&dir).unwrap();
        let orch = EnvOrchestrator::default();

        let res = orch.prepare_service(&ctx, &recipe, Some("app")).await.unwrap();
        assert_eq!(res["results"][0]["prepared"], true);
        assert_eq!(res["results"][0]["failover_attempts"], 1);
        let attempts = fs::read_to_string(&log_file).unwrap();
        assert!(attempts.contains("ghcr.m.daocloud.io"), "first try uses primary proxy");
        assert!(attempts.contains("ghcr.1ms.run"), "retry must failover to ghcr.1ms.run");

        let health = wpmmcc_runtime_mgr::load_mirror_health(Some(&health_path));
        assert_eq!(
            health.endpoints["https://ghcr.m.daocloud.io"].consecutive_failures,
            1
        );
        assert!(health.endpoints["https://ghcr.1ms.run"].ewma_latency_ms.is_some());

        // Subsequent pull resolution skips the degraded primary proxy and routes directly to healthy fallback!
        let files_next = resolve_effective_compose_files(&ctx, &dir.join("deploy/docker-compose.yml"), Some("app"));
        assert_eq!(files_next.len(), 2);
        let next_yml = fs::read_to_string(&files_next[1]).unwrap();
        assert!(next_yml.contains("ghcr.1ms.run/muchobien/pocketbase:0.22.27"));

        let _ = fs::remove_dir_all(dir);
    }
}
