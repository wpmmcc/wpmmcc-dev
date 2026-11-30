//! Axum local reverse proxy stripping framing blocks & injecting a compact DOM/Console probe,
//! plus a safe parameter-validated runner for declarative `run.json` tasks.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Component, Path};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::extract::{Request, State};
use axum::http::{HeaderValue, StatusCode};
use axum::response::Response;
use axum::routing::post;
use axum::{Json, Router};
use chrono::Utc;
use serde::Deserialize;
use thiserror::Error;
use tokio::sync::oneshot;
use wpmmcc_env_providers::{compress_build_log, redact_secrets};
use wpmmcc_protocol::{PreviewProxyInfo, PreviewTelemetryEvent, RunExecutionResult, RunTargetDef};

const MAX_TELEMETRY_EVENTS: usize = 100;

const PROBE_SCRIPT: &str = r#"<script>(function(){if(window.__wpmmccProbe)return;window.__wpmmccProbe=true;const send=(k,m,u,s)=>{try{navigator.sendBeacon("/__wpmmcc/telemetry",new Blob([JSON.stringify({kind:k,message:String(m).slice(0,500),url:u||location.href,status:s??null})],{type:"application/json"}))}catch(_){}};const oe=console.error.bind(console);console.error=function(...a){send("console_error",a.map(String).join(" "));oe(...a)};window.addEventListener("error",e=>send("window_error",e.message||"Script error"));window.addEventListener("unhandledrejection",e=>send("unhandled_rejection",e.reason));const of=window.fetch.bind(window);window.fetch=async function(...a){const r=await of(...a);if(!r.ok)send("http_error","HTTP "+r.status,r.url,r.status);return r};})();</script>"#;

#[derive(Debug, Error)]
pub enum PreviewError {
    #[error("Invalid upstream URL: {0}")]
    InvalidUrl(String),
    #[error("Proxy bind error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Deserialize)]
struct TelemetryPayload {
    kind: String,
    message: String,
    url: Option<String>,
    status: Option<u32>,
}

#[derive(Clone)]
struct ProxyState {
    upstream_base: String,
    client: reqwest::Client,
    events: Arc<Mutex<VecDeque<PreviewTelemetryEvent>>>,
}

/// Running local Axum reverse-proxy instance.
pub struct PreviewProxyServer {
    pub proxy_url: String,
    pub upstream_url: String,
    events: Arc<Mutex<VecDeque<PreviewTelemetryEvent>>>,
    shutdown_tx: Option<oneshot::Sender<()>>,
}

impl PreviewProxyServer {
    /// Start an ephemeral local reverse proxy forwarding to `upstream_url`.
    pub async fn start(upstream_url: String) -> Result<Self, PreviewError> {
        let trimmed = upstream_url.trim().trim_end_matches('/').to_string();
        if !(trimmed.starts_with("http://") || trimmed.starts_with("https://")) {
            return Err(PreviewError::InvalidUrl(
                "仅支持 http:// 或 https:// 本地预览地址".to_string(),
            ));
        }

        let client = reqwest::Client::builder()
            .no_proxy()
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| PreviewError::InvalidUrl(e.to_string()))?;

        let events = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_TELEMETRY_EVENTS)));
        let state = ProxyState {
            upstream_base: trimmed.clone(),
            client,
            events: Arc::clone(&events),
        };

        let app = Router::new()
            .route("/__wpmmcc/telemetry", post(ingest_telemetry))
            .fallback(proxy_handler)
            .with_state(state);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let proxy_url = format!("http://{addr}");

        let (tx, rx) = oneshot::channel::<()>();
        tokio::spawn(async move {
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    let _ = rx.await;
                })
                .await;
        });

        Ok(Self {
            proxy_url,
            upstream_url: trimmed,
            events,
            shutdown_tx: Some(tx),
        })
    }

    /// Snapshot redacted telemetry events captured from the proxied WebView.
    pub fn recent_events(&self) -> Vec<PreviewTelemetryEvent> {
        self.events
            .lock()
            .map(|q| q.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn info(&self) -> PreviewProxyInfo {
        let count = self.events.lock().map(|q| q.len() as u32).unwrap_or(0);
        PreviewProxyInfo {
            running: true,
            proxy_url: Some(self.proxy_url.clone()),
            upstream_url: Some(self.upstream_url.clone()),
            telemetry_count: count,
        }
    }

    pub fn shutdown(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
    }
}

async fn ingest_telemetry(
    State(state): State<ProxyState>,
    Json(payload): Json<TelemetryPayload>,
) -> StatusCode {
    let ev = PreviewTelemetryEvent {
        timestamp: Utc::now().to_rfc3339(),
        kind: redact_secrets(&payload.kind),
        message: redact_secrets(&payload.message),
        url: payload.url.map(|u| redact_secrets(&u)),
        status: payload.status,
    };
    if let Ok(mut q) = state.events.lock() {
        if q.len() >= MAX_TELEMETRY_EVENTS {
            q.pop_front();
        }
        q.push_back(ev);
    }
    StatusCode::NO_CONTENT
}

async fn proxy_handler(State(state): State<ProxyState>, req: Request) -> Response {
    let (parts, body) = req.into_parts();
    let path_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_url = format!("{}{path_query}", state.upstream_base);

    let method = reqwest::Method::from_bytes(parts.method.as_str().as_bytes())
        .unwrap_or(reqwest::Method::GET);

    let req_body = match axum::body::to_bytes(body, 16 * 1024 * 1024).await {
        Ok(b) => b,
        Err(err) => {
            return Response::builder()
                .status(StatusCode::PAYLOAD_TOO_LARGE)
                .body(Body::from(format!("Request body read error: {err}")))
                .unwrap();
        }
    };

    let mut req_builder = state.client.request(method, &target_url);
    for (k, v) in &parts.headers {
        let lower = k.as_str().to_ascii_lowercase();
        if matches!(
            lower.as_str(),
            "host"
                | "connection"
                | "keep-alive"
                | "proxy-authenticate"
                | "proxy-authorization"
                | "te"
                | "trailers"
                | "transfer-encoding"
                | "upgrade"
                | "content-length"
                | "accept-encoding"
        ) {
            continue;
        }
        if let Ok(name) = reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes())
            && let Ok(val) = reqwest::header::HeaderValue::from_bytes(v.as_bytes())
        {
            req_builder = req_builder.header(name, val);
        }
    }
    if !req_body.is_empty() {
        req_builder = req_builder.body(req_body);
    }

    let upstream_resp = match req_builder.send().await {
        Ok(r) => r,
        Err(err) => {
            return Response::builder()
                .status(StatusCode::BAD_GATEWAY)
                .body(Body::from(format!("Upstream proxy error: {err}")))
                .unwrap();
        }
    };

    let status = StatusCode::from_u16(upstream_resp.status().as_u16())
        .unwrap_or(StatusCode::BAD_GATEWAY);
    let mut headers_out = axum::http::HeaderMap::new();
    let mut is_html = false;

    for (k, v) in upstream_resp.headers() {
        let lower = k.as_str().to_ascii_lowercase();
        if lower == "x-frame-options"
            || lower == "content-security-policy"
            || lower == "content-security-policy-report-only"
            || lower == "content-length"
            || lower == "transfer-encoding"
        {
            continue;
        }
        if lower == "content-type"
            && v.to_str()
                .map(|s| s.to_ascii_lowercase().contains("text/html"))
                .unwrap_or(false)
        {
            is_html = true;
        }
        if let Ok(name) = axum::http::header::HeaderName::from_bytes(k.as_str().as_bytes())
            && let Ok(val) = HeaderValue::from_bytes(v.as_bytes())
        {
            headers_out.append(name, val);
        }
    }

    let bytes = upstream_resp.bytes().await.unwrap_or_default();
    let body_bytes = if is_html {
        let html = String::from_utf8_lossy(&bytes);
        let injected = if let Some(idx) = html.rfind("</body>") {
            format!("{}{}{}", &html[..idx], PROBE_SCRIPT, &html[idx..])
        } else {
            format!("{html}{PROBE_SCRIPT}")
        };
        injected.into_bytes()
    } else {
        bytes.to_vec()
    };

    let mut resp = Response::new(Body::from(body_bytes));
    *resp.status_mut() = status;
    *resp.headers_mut() = headers_out;
    resp
}

#[derive(Debug, Deserialize)]
struct RunManifestFile {
    #[serde(default)]
    targets: Vec<RunTargetDef>,
}

/// Load declarative test targets from `<project_root>/run.json`.
pub fn load_run_targets(project_root: &Path) -> Result<Vec<RunTargetDef>, String> {
    let raw = fs::read_to_string(project_root.join("run.json"))
        .map_err(|e| format!("读取 run.json 失败: {e}"))?;
    let parsed: RunManifestFile =
        serde_json::from_str(&raw).map_err(|e| format!("解析 run.json 失败: {e}"))?;
    Ok(parsed.targets)
}

/// Safely execute a `run.json` target with strict injection & sandbox checks.
pub async fn execute_run_target(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
) -> Result<RunExecutionResult, String> {
    execute_run_target_with_timeout(
        project_root,
        target_id,
        inputs,
        scoped_env,
        Duration::from_secs(30),
    )
    .await
}

async fn execute_run_target_with_timeout(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
    timeout_dur: Duration,
) -> Result<RunExecutionResult, String> {
    let targets = load_run_targets(project_root)?;
    let target = targets
        .into_iter()
        .find(|t| t.id == target_id)
        .ok_or_else(|| format!("run.json 中未找到目标 `{target_id}`"))?;

    let mut cmd_str = target.command.clone();
    for field in &target.inputs {
        let val = inputs
            .get(&field.name)
            .cloned()
            .or_else(|| field.default.clone())
            .unwrap_or_default();

        if field.required && val.trim().is_empty() {
            return Err(format!("必填参数 `{}` 不能为空", field.label));
        }

        validate_safe_input(&field.input_type, &val)?;
        cmd_str = cmd_str.replace(&format!("{{{{{}}}}}", field.name), &val);
    }

    if cmd_str.contains("{{") && cmd_str.contains("}}") {
        return Err("存在未填充的命令模板变量占位符".to_string());
    }

    let started = Instant::now();
    let mut declared_runtimes: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(recipe) = wpmmcc_env_providers::load_workspace_recipe(project_root) {
        for svc in recipe.services {
            for (k, v) in svc.runtimes {
                if !v.trim().is_empty() {
                    declared_runtimes.entry(k).or_insert(v);
                }
            }
        }
    }

    let mut effective_env = scoped_env.clone();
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

    let rewritten_cmd = wpmmcc_env_providers::rewrite_command_for_managed_runtimes(
        &cmd_str,
        &effective_env,
        &declared_runtimes,
    );
    let mut cmd = wpmmcc_env_providers::shell_command(&rewritten_cmd);
    #[cfg(unix)]
    cmd.process_group(0);

    cmd.current_dir(project_root)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in &effective_env {
        cmd.env(k, v);
    }

    let mut child = cmd.spawn().map_err(|e| format!("启动脚本失败: {e}"))?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stdout_pipe {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf).await;
        }
        buf
    });
    let err_task = tokio::spawn(async move {
        let mut buf = Vec::new();
        if let Some(mut s) = stderr_pipe {
            let _ = tokio::io::AsyncReadExt::read_to_end(&mut s, &mut buf).await;
        }
        buf
    });

    let status = match tokio::time::timeout(timeout_dur, child.wait()).await {
        Ok(res) => res.map_err(|e| format!("等待脚本进程失败: {e}"))?,
        Err(_) => {
            if let Some(pid) = child_pid {
                wpmmcc_env_providers::process_mgr::kill_process_group_force(pid).await;
            }
            let _ = child.kill().await;
            let _ = child.wait().await;
            out_task.abort();
            err_task.abort();
            return Err(format!(
                "脚本测试执行超时 ({}s)",
                timeout_dur.as_secs().max(1)
            ));
        }
    };

    let stdout_bytes = out_task.await.unwrap_or_default();
    let stderr_bytes = err_task.await.unwrap_or_default();

    let log_file = project_root
        .join(".wpmmcc-dev/logs")
        .join(format!("run-{target_id}.log"));
    let stdout_raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes).into_owned();

    let combined_raw = format!("{stdout_raw}\n{stderr_raw}");
    let out_comp = compress_build_log(&stdout_raw, Some(&log_file));
    let err_comp = compress_build_log(&stderr_raw, None);

    Ok(RunExecutionResult {
        target_id: target_id.to_string(),
        exit_code: status.code().unwrap_or(-1),
        duration_ms: started.elapsed().as_millis().min(u32::MAX as u128) as u32,
        stdout_excerpt: out_comp.excerpt,
        stderr_excerpt: err_comp.excerpt,
        truncated: out_comp.truncated || err_comp.truncated || combined_raw.len() > 4096,
        full_log_path: out_comp.full_log_path,
    })
}

fn validate_safe_input(input_type: &str, val: &str) -> Result<(), String> {
    const FORBIDDEN_METACHARS: &[&str] = &[";", "&&", "||", "|", "`", "$(", "\n", "\r", ">", "<"];
    for seq in FORBIDDEN_METACHARS {
        if val.contains(seq) {
            return Err(format!("输入参数包含禁止的命令注入字符 `{seq}`"));
        }
    }
    if input_type == "file" || input_type == "directory" {
        let p = Path::new(val);
        if p.is_absolute()
            || p.components()
                .any(|c| matches!(c, Component::ParentDir | Component::RootDir | Component::Prefix(_)))
        {
            return Err("文件或目录参数必须限制在项目相对路径内，禁止越权访问".to_string());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use axum::routing::get;

    fn temp_dir(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-prev-{label}-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[tokio::test]
    async fn proxy_strips_frame_headers_injects_probe_and_redacts_telemetry() {
        let upstream = Router::new().route(
            "/",
            get(|| async {
                let mut resp = Response::new(Body::from("<html><body><h1>Hi</h1></body></html>"));
                resp.headers_mut().insert(
                    "Content-Type",
                    HeaderValue::from_static("text/html; charset=utf-8"),
                );
                resp.headers_mut()
                    .insert("X-Frame-Options", HeaderValue::from_static("DENY"));
                resp.headers_mut().insert(
                    "Content-Security-Policy",
                    HeaderValue::from_static("default-src 'self'"),
                );
                resp
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let server = PreviewProxyServer::start(format!("http://{addr}")).await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let res = client.get(&server.proxy_url).send().await.unwrap();
        assert!(!res.headers().contains_key("x-frame-options"));
        assert!(!res.headers().contains_key("content-security-policy"));
        let body = res.text().await.unwrap();
        assert!(body.contains("__wpmmccProbe"));

        // Post telemetry containing sensitive token and assert redaction
        let post_res = client
            .post(format!("{}/__wpmmcc/telemetry", server.proxy_url))
            .json(&serde_json::json!({
                "kind": "console_error",
                "message": "Auth failed: Bearer sk-live1234567890abcdef",
                "url": "http://example.localhost/app",
                "status": 500
            }))
            .send()
            .await
            .unwrap();
        assert_eq!(post_res.status(), StatusCode::NO_CONTENT);

        let events = server.recent_events();
        assert_eq!(events.len(), 1);
        assert!(!events[0].message.contains("sk-live1234567890abcdef"));
        assert!(events[0].message.contains("***REDACTED***"));

        server.shutdown();
    }

    #[tokio::test]
    async fn run_target_executes_valid_and_blocks_shell_injection() {
        let dir = temp_dir("runjson");
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "greet",
                    "label": "Echo Test",
                    "command": "echo {{msg}}",
                    "inputs": [{
                        "name": "msg",
                        "label": "Message",
                        "type": "string",
                        "required": true
                    }]
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let mut ok_inputs = BTreeMap::new();
        ok_inputs.insert("msg".into(), "safe_hello".into());
        let ok_res = execute_run_target(&dir, "greet", &ok_inputs, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(ok_res.exit_code, 0);
        assert!(ok_res.stdout_excerpt.contains("safe_hello"));

        let mut bad_inputs = BTreeMap::new();
        bad_inputs.insert("msg".into(), "ok; echo pwned".into());
        let err = execute_run_target(&dir, "greet", &bad_inputs, &BTreeMap::new())
            .await
            .unwrap_err();
        assert!(err.contains("禁止的命令注入字符"));

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn run_target_routes_python3_through_managed_uv_in_scrubbed_path() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("uv-runjson");
        let managed_bin = dir.join("managed_bin");
        fs::create_dir_all(&managed_bin).unwrap();
        let uv_stub = managed_bin.join("uv");
        fs::write(
            &uv_stub,
            "#!/bin/sh\necho \"PREVIEW_UV_OK UV_PYTHON_INSTALL_DIR=$UV_PYTHON_INSTALL_DIR ARGS=$*\"\n",
        )
        .unwrap();
        fs::set_permissions(&uv_stub, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            dir.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "worker"
label = "Worker"
provider = "uv"
workdir = "."

[services.runtimes]
python = "3.12"
"#,
        )
        .unwrap();
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "py_smoke",
                    "label": "Python Smoke",
                    "command": "python3 src/main.py --check",
                    "inputs": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), "/bin".to_string());
        scoped_env.insert(
            "WPMMCC_BIN_DIR".to_string(),
            managed_bin.to_string_lossy().to_string(),
        );
        scoped_env.insert(
            "WPMMCC_RUNTIMES_DIR".to_string(),
            dir.join("runtimes").to_string_lossy().to_string(),
        );

        let res = execute_run_target(&dir, "py_smoke", &BTreeMap::new(), &scoped_env)
            .await
            .unwrap();
        assert_eq!(res.exit_code, 0, "stderr={}", res.stderr_excerpt);
        assert!(
            res.stdout_excerpt
                .contains("PREVIEW_UV_OK"),
            "stdout={}",
            res.stdout_excerpt
        );
        assert!(
            res.stdout_excerpt
                .contains("ARGS=run --python 3.12 python src/main.py --check"),
            "stdout={}",
            res.stdout_excerpt
        );
        assert!(
            res.stdout_excerpt.contains("uv-python"),
            "missing UV_PYTHON_INSTALL_DIR: {}",
            res.stdout_excerpt
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn f6_proxy_forwards_post_json_body_cookie_and_authorization_headers_intact() {
        use axum::http::HeaderMap;

        let upstream = Router::new().route(
            "/api/login",
            post(|headers: HeaderMap, Json(payload): Json<serde_json::Value>| async move {
                let cookie = headers
                    .get("cookie")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let auth = headers
                    .get("authorization")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let ct = headers
                    .get("content-type")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                let custom = headers
                    .get("x-trace-id")
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("")
                    .to_string();
                Json(serde_json::json!({
                    "cookie": cookie,
                    "authorization": auth,
                    "content_type": ct,
                    "x_trace_id": custom,
                    "body": payload,
                }))
            }),
        );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            let _ = axum::serve(listener, upstream).await;
        });

        let server = PreviewProxyServer::start(format!("http://{addr}")).await.unwrap();
        let client = reqwest::Client::builder().no_proxy().build().unwrap();

        let res = client
            .post(format!("{}/api/login", server.proxy_url))
            .header("Cookie", "sid=abc123; theme=dark")
            .header("Authorization", "Bearer demo-token-42")
            .header("X-Trace-Id", "trace-999")
            .json(&serde_json::json!({"username": "alice", "role": "admin"}))
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);

        let echoed: serde_json::Value = res.json().await.unwrap();
        assert_eq!(echoed["cookie"], "sid=abc123; theme=dark");
        assert_eq!(echoed["authorization"], "Bearer demo-token-42");
        assert!(echoed["content_type"].as_str().unwrap().contains("application/json"));
        assert_eq!(echoed["x_trace_id"], "trace-999");
        assert_eq!(echoed["body"]["username"], "alice");
        assert_eq!(echoed["body"]["role"], "admin");

        server.shutdown();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn f8_run_target_timeout_kills_entire_process_group() {
        let dir = temp_dir("f8-timeout");
        let pid_file = dir.join("child.pid");
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "slow",
                    "label": "Slow Task",
                    "command": format!("sleep 30 & echo $! > '{}' ; wait", pid_file.display()),
                    "inputs": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let err = execute_run_target_with_timeout(
            &dir,
            "slow",
            &BTreeMap::new(),
            &BTreeMap::new(),
            Duration::from_millis(350),
        )
        .await
        .unwrap_err();
        assert!(err.contains("超时"), "expected timeout error, got: {err}");

        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(pid_str) = fs::read_to_string(&pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !wpmmcc_env_providers::is_pid_alive(gpid),
                "grandchild PID {gpid} MUST be dead after run_target timeout"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }
}
