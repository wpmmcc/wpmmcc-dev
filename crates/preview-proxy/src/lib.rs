//! Axum local reverse proxy stripping framing blocks & injecting a compact DOM/Console probe,
//! plus a safe parameter-validated runner for declarative `run.json` tasks.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::io;
use std::net::SocketAddr;
use std::path::{Component, Path};
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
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
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, watch};
use wpmmcc_env_providers::{compress_build_log, redact_secrets};
use wpmmcc_protocol::{PreviewProxyInfo, PreviewTelemetryEvent, RunExecutionResult, RunTargetDef};

const MAX_TELEMETRY_EVENTS: usize = 100;
const MAX_WS_HANDSHAKE_BYTES: usize = 32 * 1024;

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
    proxy_port: u16,
    client: reqwest::Client,
    events: Arc<Mutex<VecDeque<PreviewTelemetryEvent>>>,
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl PrefixedStream {
    fn new(prefix: Vec<u8>, inner: TcpStream) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remaining = &self.prefix[self.pos..];
            let to_copy = remaining.len().min(buf.remaining());
            buf.put_slice(&remaining[..to_copy]);
            self.pos += to_copy;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

struct ChannelListener {
    rx: mpsc::Receiver<(PrefixedStream, SocketAddr)>,
    local_addr: SocketAddr,
}

impl axum::serve::Listener for ChannelListener {
    type Io = PrefixedStream;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        match self.rx.recv().await {
            Some(conn) => conn,
            None => std::future::pending().await,
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        Ok(self.local_addr)
    }
}

/// Running local Axum reverse-proxy instance.
pub struct PreviewProxyServer {
    pub proxy_url: String,
    pub upstream_url: String,
    events: Arc<Mutex<VecDeque<PreviewTelemetryEvent>>>,
    shutdown_tx: Option<watch::Sender<bool>>,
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
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(20))
            .build()
            .map_err(|e| PreviewError::InvalidUrl(e.to_string()))?;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let proxy_url = format!("http://{addr}");

        let events = Arc::new(Mutex::new(VecDeque::with_capacity(MAX_TELEMETRY_EVENTS)));
        let state = ProxyState {
            upstream_base: trimmed.clone(),
            proxy_port: addr.port(),
            client,
            events: Arc::clone(&events),
        };

        let app = Router::new()
            .route("/__wpmmcc/telemetry", post(ingest_telemetry))
            .fallback(proxy_handler)
            .with_state(state);

        let (shutdown_tx, mut accept_shutdown_rx) = watch::channel(false);
        let mut serve_shutdown_rx = shutdown_tx.subscribe();
        let (conn_tx, conn_rx) = mpsc::channel::<(PrefixedStream, SocketAddr)>(128);
        let upstream_for_ws = trimmed.clone();
        let proxy_port = addr.port();

        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = accept_shutdown_rx.changed() => {
                        if *accept_shutdown_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((stream, peer_addr)) = accepted else {
                            break;
                        };
                        let conn_tx = conn_tx.clone();
                        let upstream_base = upstream_for_ws.clone();
                        tokio::spawn(async move {
                            dispatch_incoming_connection(
                                stream,
                                peer_addr,
                                conn_tx,
                                upstream_base,
                                proxy_port,
                            )
                            .await;
                        });
                    }
                }
            }
        });

        let chan_listener = ChannelListener {
            rx: conn_rx,
            local_addr: addr,
        };
        tokio::spawn(async move {
            let _ = axum::serve(chan_listener, app)
                .with_graceful_shutdown(async move {
                    while !*serve_shutdown_rx.borrow() {
                        if serve_shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });

        Ok(Self {
            proxy_url,
            upstream_url: trimmed,
            events,
            shutdown_tx: Some(shutdown_tx),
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
            let _ = tx.send(true);
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|idx| idx + 4)
}

fn is_websocket_upgrade_request(header_block: &str) -> bool {
    let mut has_upgrade_ws = false;
    let mut has_conn_upgrade = false;
    for line in header_block.lines().skip(1) {
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            let v = val.trim();
            if n.eq_ignore_ascii_case("upgrade")
                && v.to_ascii_lowercase().contains("websocket")
            {
                has_upgrade_ws = true;
            } else if n.eq_ignore_ascii_case("connection")
                && v.to_ascii_lowercase().contains("upgrade")
            {
                has_conn_upgrade = true;
            }
        }
    }
    has_upgrade_ws && has_conn_upgrade
}

fn parse_http_host_port(upstream_base: &str) -> Option<(String, u16)> {
    let parsed = reqwest::Url::parse(upstream_base).ok()?;
    if parsed.scheme() != "http" {
        return None;
    }
    let host = parsed.host_str()?.to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    Some((host, port))
}

fn rewrite_proxy_origin_to_upstream(raw: &str, proxy_port: u16, upstream_base: &str) -> Option<String> {
    let trimmed = raw.trim();
    let lower = trimmed.to_ascii_lowercase();
    let candidates = [
        format!("http://127.0.0.1:{proxy_port}"),
        format!("http://localhost:{proxy_port}"),
        format!("https://127.0.0.1:{proxy_port}"),
        format!("https://localhost:{proxy_port}"),
    ];
    for prefix in &candidates {
        if lower.starts_with(prefix) {
            let rest = &trimmed[prefix.len()..];
            if rest.is_empty()
                || rest.starts_with('/')
                || rest.starts_with('?')
                || rest.starts_with('#')
            {
                return Some(format!("{upstream_base}{rest}"));
            }
        }
    }
    None
}

fn rewrite_upstream_location_to_relative(raw: &str, upstream_base: &str) -> String {
    let trimmed = raw.trim();
    let mut origins = vec![upstream_base.trim_end_matches('/').to_string()];
    if let Ok(parsed) = reqwest::Url::parse(upstream_base)
        && let Some(host) = parsed.host_str()
    {
        let scheme = parsed.scheme();
        let port_suffix = parsed.port().map(|p| format!(":{p}")).unwrap_or_default();
        if host == "127.0.0.1" {
            origins.push(format!("{scheme}://localhost{port_suffix}"));
        } else if host.eq_ignore_ascii_case("localhost") {
            origins.push(format!("{scheme}://127.0.0.1{port_suffix}"));
        }
    }

    let lower = trimmed.to_ascii_lowercase();
    for origin in &origins {
        let origin_lower = origin.to_ascii_lowercase();
        if lower.starts_with(&origin_lower) {
            let rest = &trimmed[origin.len()..];
            if rest.is_empty() {
                return "/".to_string();
            }
            if rest.starts_with('/') {
                return rest.to_string();
            }
            if rest.starts_with('?') || rest.starts_with('#') {
                return format!("/{rest}");
            }
        }
    }
    trimmed.to_string()
}

async fn dispatch_incoming_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    conn_tx: mpsc::Sender<(PrefixedStream, SocketAddr)>,
    upstream_base: String,
    proxy_port: u16,
) {
    let mut buf = Vec::with_capacity(2048);
    let mut tmp = [0u8; 2048];
    let mut header_end = None;

    while buf.len() < MAX_WS_HANDSHAKE_BYTES {
        match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut tmp)).await {
            Ok(Ok(0)) => {
                if buf.is_empty() {
                    return;
                }
                break;
            }
            Ok(Ok(n)) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(end) = find_header_end(&buf) {
                    header_end = Some(end);
                    break;
                }
            }
            Ok(Err(_)) | Err(_) => {
                if buf.is_empty() {
                    return;
                }
                break;
            }
        }
    }

    if let Some(end) = header_end {
        let header_str = String::from_utf8_lossy(&buf[..end]);
        if is_websocket_upgrade_request(&header_str) {
            proxy_websocket_tunnel(stream, &buf[..end], &buf[end..], &upstream_base, proxy_port)
                .await;
            return;
        }
    }

    let _ = conn_tx.send((PrefixedStream::new(buf, stream), peer_addr)).await;
}

async fn proxy_websocket_tunnel(
    mut client_stream: TcpStream,
    raw_headers: &[u8],
    trailing_bytes: &[u8],
    upstream_base: &str,
    proxy_port: u16,
) {
    let Some((host, port)) = parse_http_host_port(upstream_base) else {
        let _ = client_stream
            .write_all(
                b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 27\r\nConnection: close\r\n\r\nUnsupported upstream scheme",
            )
            .await;
        return;
    };

    let mut upstream_stream = match tokio::time::timeout(
        Duration::from_secs(5),
        TcpStream::connect((host.as_str(), port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => {
            let _ = client_stream
                .write_all(
                    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 25\r\nConnection: close\r\n\r\nWebSocket upstream failed",
                )
                .await;
            return;
        }
    };

    let header_text = String::from_utf8_lossy(raw_headers);
    let mut lines = header_text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let host_header = if port == 80 {
        host.clone()
    } else {
        format!("{host}:{port}")
    };

    let mut rewritten = String::with_capacity(raw_headers.len() + 64);
    rewritten.push_str(request_line);
    rewritten.push_str("\r\n");
    let mut wrote_host = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let n = name.trim();
            if n.eq_ignore_ascii_case("host") {
                rewritten.push_str(&format!("Host: {host_header}\r\n"));
                wrote_host = true;
                continue;
            }
            if (n.eq_ignore_ascii_case("origin") || n.eq_ignore_ascii_case("referer"))
                && let Some(new_val) =
                    rewrite_proxy_origin_to_upstream(val, proxy_port, upstream_base)
            {
                rewritten.push_str(&format!("{n}: {new_val}\r\n"));
                continue;
            }
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    if !wrote_host {
        rewritten.push_str(&format!("Host: {host_header}\r\n"));
    }
    rewritten.push_str("\r\n");

    if upstream_stream.write_all(rewritten.as_bytes()).await.is_err() {
        return;
    }
    if !trailing_bytes.is_empty() && upstream_stream.write_all(trailing_bytes).await.is_err() {
        return;
    }
    if upstream_stream.flush().await.is_err() {
        return;
    }

    let _ = tokio::io::copy_bidirectional(&mut client_stream, &mut upstream_stream).await;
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
        if (lower == "origin" || lower == "referer")
            && let Ok(val_str) = v.to_str()
            && let Some(rewritten) =
                rewrite_proxy_origin_to_upstream(val_str, state.proxy_port, &state.upstream_base)
            && let Ok(name) = reqwest::header::HeaderName::from_bytes(k.as_str().as_bytes())
            && let Ok(val) = reqwest::header::HeaderValue::from_str(&rewritten)
        {
            req_builder = req_builder.header(name, val);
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
        if lower == "set-cookie" {
            if let Ok(val) = HeaderValue::from_bytes(v.as_bytes()) {
                headers_out.append(axum::http::header::SET_COOKIE, val);
            }
            continue;
        }
        if lower == "location"
            && let Ok(loc_str) = v.to_str()
        {
            let rewritten =
                rewrite_upstream_location_to_relative(loc_str, &state.upstream_base);
            if let Ok(val) = HeaderValue::from_str(&rewritten) {
                headers_out.append(axum::http::header::LOCATION, val);
                continue;
            }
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
    let body_bytes = if is_html && !status.is_redirection() {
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

/// Parse and strictly validate declarative `run.json` manifest content.
pub use wpmmcc_protocol::parse_and_validate_run_manifest;
use wpmmcc_protocol::validate_relative_workdir_str;

/// Load and validate declarative test targets from `<project_root>/run.json`.
pub fn load_run_targets(project_root: &Path) -> Result<Vec<RunTargetDef>, String> {
    let raw = fs::read_to_string(project_root.join("run.json"))
        .map_err(|e| format!("读取 run.json 失败: {e}"))?;
    parse_and_validate_run_manifest(&raw)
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

/// Safely execute a `run.json` target using an optional `EnvContext` (for allocated ports and container exec).
pub async fn execute_run_target_in_context(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
    env_ctx: Option<&wpmmcc_env_providers::EnvContext>,
) -> Result<RunExecutionResult, String> {
    execute_run_target_in_context_with_timeout(
        project_root,
        target_id,
        inputs,
        scoped_env,
        env_ctx,
        Duration::from_secs(30),
    )
    .await
}

/// Safely execute a `run.json` target with an explicit timeout.
pub async fn execute_run_target_with_timeout(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
    timeout_dur: Duration,
) -> Result<RunExecutionResult, String> {
    execute_run_target_in_context_with_timeout(
        project_root,
        target_id,
        inputs,
        scoped_env,
        None,
        timeout_dur,
    )
    .await
}

fn sanitize_log_stem(raw: &str) -> String {
    let cleaned: String = raw
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if cleaned.is_empty() {
        "target".to_string()
    } else {
        cleaned
    }
}

fn read_project_id_fallback(project_root: &Path) -> String {
    fs::read_to_string(project_root.join("wpmmcc.json"))
        .ok()
        .and_then(|raw| serde_json::from_str::<serde_json::Value>(&raw).ok())
        .and_then(|v| v.get("project_id").and_then(|id| id.as_str()).map(ToString::to_string))
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "default".to_string())
}

fn persist_run_logs_and_build_result(
    project_root: &Path,
    target_id: &str,
    exit_code: i32,
    duration_ms: u32,
    stdout_raw: &str,
    stderr_raw: &str,
) -> RunExecutionResult {
    let ts_ms = Utc::now().timestamp_millis();
    let safe_id = sanitize_log_stem(target_id);
    let logs_dir = project_root.join(".wpmmcc-dev/logs");
    let _ = fs::create_dir_all(&logs_dir);

    let combined_doc = format!(
        "=== target: {target_id} | exit_code: {exit_code} ===\n[stdout]\n{stdout_raw}\n[stderr]\n{stderr_raw}\n"
    );
    let redacted_combined = redact_secrets(&combined_doc);
    let ts_log_file = logs_dir.join(format!("run-{safe_id}-{ts_ms}.log"));
    let latest_log_file = logs_dir.join(format!("run-{safe_id}.log"));
    let full_log_path = if fs::write(&ts_log_file, &redacted_combined).is_ok() {
        let _ = fs::write(&latest_log_file, &redacted_combined);
        Some(ts_log_file.to_string_lossy().to_string())
    } else {
        None
    };

    let out_comp = compress_build_log(stdout_raw, None);
    let stderr_dest = (!stderr_raw.is_empty())
        .then(|| logs_dir.join(format!("run-{safe_id}-{ts_ms}-stderr.log")));
    let err_comp = compress_build_log(stderr_raw, stderr_dest.as_deref());

    RunExecutionResult {
        target_id: target_id.to_string(),
        exit_code,
        duration_ms,
        stdout_excerpt: out_comp.excerpt,
        stderr_excerpt: err_comp.excerpt,
        truncated: out_comp.truncated || err_comp.truncated || combined_doc.len() > 4096,
        full_log_path,
        stderr_log_path: err_comp.full_log_path,
    }
}

/// Safely execute a `run.json` target with full service-binding, container exec, and timeout control.
pub async fn execute_run_target_in_context_with_timeout(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
    env_ctx: Option<&wpmmcc_env_providers::EnvContext>,
    timeout_dur: Duration,
) -> Result<RunExecutionResult, String> {
    execute_run_target_in_context_with_timeout_and_cancel(
        project_root,
        target_id,
        inputs,
        scoped_env,
        env_ctx,
        timeout_dur,
        None,
    )
    .await
}

/// Safely execute a `run.json` target with service-binding, container exec, timeout, and cancellation.
pub async fn execute_run_target_in_context_with_timeout_and_cancel(
    project_root: &Path,
    target_id: &str,
    inputs: &BTreeMap<String, String>,
    scoped_env: &BTreeMap<String, String>,
    env_ctx: Option<&wpmmcc_env_providers::EnvContext>,
    timeout_dur: Duration,
    cancel_rx: Option<watch::Receiver<bool>>,
) -> Result<RunExecutionResult, String> {
    if cancel_rx.as_ref().is_some_and(|rx| *rx.borrow()) {
        return Err("操作已取消 (cancelled)".to_string());
    }
    let targets = load_run_targets(project_root)?;
    let target = targets
        .into_iter()
        .find(|t| t.id == target_id)
        .ok_or_else(|| format!("run.json 中未找到目标 `{target_id}`"))?;

    // Resolve bound ServiceSpec up front so we know whether execution targets a POSIX container or host shell.
    let bound_service: Option<wpmmcc_env_providers::ServiceSpec> =
        if let Some(svc_id) = target.service_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            let recipe = wpmmcc_env_providers::load_workspace_recipe(project_root).map_err(|e| {
                format!("目标 `{target_id}` 绑定了服务 `{svc_id}`，但加载 workspace.toml 失败: {e}")
            })?;
            let svc = recipe
                .services
                .into_iter()
                .find(|s| s.id == svc_id)
                .ok_or_else(|| {
                    format!("run.json 目标 `{target_id}` 绑定的服务 `{svc_id}` 未在 workspace.toml 中声明")
                })?;
            Some(svc)
        } else {
            None
        };

    let is_container_target = bound_service
        .as_ref()
        .is_some_and(|svc| wpmmcc_env_providers::is_compose_provider(&svc.provider));

    // Resolve and strictly validate workdir inside project_root sandbox.
    let effective_workdir_rel = target
        .workdir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| bound_service.as_ref().map(|s| s.workdir.as_str()))
        .unwrap_or(".");
    validate_relative_workdir_str(effective_workdir_rel)?;
    let effective_workdir_abs =
        wpmmcc_env_providers::resolve_workdir_in_project(project_root, effective_workdir_rel)
            .map_err(|e| e.to_string())?;

    let mut cmd_str = target.command.clone();
    let mut input_envs: Vec<(String, String)> = Vec::new();
    for (idx, field) in target.inputs.iter().enumerate() {
        let val = inputs
            .get(&field.name)
            .cloned()
            .or_else(|| field.default.clone())
            .unwrap_or_default();

        if field.required && val.trim().is_empty() {
            return Err(format!("必填参数 `{}` 不能为空", field.label));
        }

        validate_safe_input(&field.input_type, &val)?;
        let env_var = format!("WPMMCC_RUN_INPUT_{idx}");
        let placeholder = format!("{{{{{}}}}}", field.name);
        let env_ref = if !is_container_target && cfg!(target_os = "windows") {
            format!("\"%{env_var}%\"")
        } else {
            format!("\"${env_var}\"")
        };
        cmd_str = cmd_str
            .replace(&format!("'{placeholder}'"), &env_ref)
            .replace(&format!("\"{placeholder}\""), &env_ref)
            .replace(&placeholder, &env_ref);
        input_envs.push((env_var, val));
    }

    if cmd_str.contains("{{") && cmd_str.contains("}}") {
        return Err("存在未填充的命令模板变量占位符".to_string());
    }

    let started = Instant::now();

    // Container-bound run target: execute strictly inside the OCI container, NEVER falling back to host.
    if let Some(ref svc) = bound_service
        && is_container_target
    {
        let base_ctx = wpmmcc_env_providers::EnvContext {
            project_id: env_ctx
                .map(|c| c.project_id.clone())
                .unwrap_or_else(|| read_project_id_fallback(project_root)),
            project_root: project_root.to_path_buf(),
            scoped_env: env_ctx.map(|c| c.scoped_env.clone()).unwrap_or_default(),
            allocated_ports: env_ctx
                .map(|c| c.allocated_ports.clone())
                .unwrap_or_default(),
            explicit_env_keys: env_ctx
                .map(|c| c.explicit_env_keys.clone())
                .unwrap_or_default(),
        };
        let mut effective_ctx = wpmmcc_env_providers::service_scoped_context(&base_ctx, svc);
        for (k, v) in scoped_env {
            effective_ctx.scoped_env.insert(k.clone(), v.clone());
        }
        let mut extra_env = BTreeMap::new();
        for (k, v) in input_envs {
            extra_env.insert(k, v);
        }
        let container_workdir = target
            .workdir
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty() && *s != ".")
            .or_else(|| {
                svc.extensions
                    .get("container_workdir")
                    .and_then(|v| v.as_str())
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
            });
        let exec_res = wpmmcc_env_providers::exec_compose_service_with_options_and_cancel(
            &effective_ctx,
            svc,
            &cmd_str,
            container_workdir,
            &extra_env,
            timeout_dur,
            cancel_rx.clone(),
        )
        .await
        .map_err(|e| e.to_string())?;

        let stdout_full = exec_res
            .stdout
            .full_log_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_else(|| exec_res.stdout.excerpt.clone());
        let stderr_full = exec_res
            .stderr
            .full_log_path
            .as_deref()
            .and_then(|p| fs::read_to_string(p).ok())
            .unwrap_or_else(|| exec_res.stderr.excerpt.clone());

        return Ok(persist_run_logs_and_build_result(
            project_root,
            target_id,
            exec_res.exit_code,
            started.elapsed().as_millis().min(u32::MAX as u128) as u32,
            &stdout_full,
            &stderr_full,
        ));
    }

    // Local host execution path.
    let mut declared_runtimes: BTreeMap<String, String> = BTreeMap::new();
    let mut effective_env = env_ctx
        .map(|c| c.scoped_env.clone())
        .unwrap_or_default();

    if let Some(ref svc) = bound_service {
        // Use ONLY the bound service's declared runtimes, service id, and allocated port!
        for (k, v) in &svc.runtimes {
            if !v.trim().is_empty() {
                declared_runtimes.insert(k.clone(), v.clone());
            }
        }
        let base_ctx = wpmmcc_env_providers::EnvContext {
            project_id: env_ctx
                .map(|c| c.project_id.clone())
                .unwrap_or_else(|| read_project_id_fallback(project_root)),
            project_root: project_root.to_path_buf(),
            scoped_env: effective_env,
            allocated_ports: env_ctx
                .map(|c| c.allocated_ports.clone())
                .unwrap_or_default(),
            explicit_env_keys: env_ctx
                .map(|c| c.explicit_env_keys.clone())
                .unwrap_or_default(),
        };
        let scoped_svc = wpmmcc_env_providers::service_scoped_context(&base_ctx, svc);
        effective_env = scoped_svc.scoped_env;
    } else if let Ok(recipe) = wpmmcc_env_providers::load_workspace_recipe(project_root) {
        for svc in recipe.services {
            for (k, v) in svc.runtimes {
                if !v.trim().is_empty() {
                    declared_runtimes.entry(k).or_insert(v);
                }
            }
        }
    }

    for (k, v) in scoped_env {
        effective_env.insert(k.clone(), v.clone());
    }

    for (k, v) in input_envs {
        effective_env.insert(k, v);
    }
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

    wpmmcc_env_providers::process_mgr::validate_declared_runtimes_satisfiable(
        &cmd_str,
        &effective_env,
        &declared_runtimes,
    )
    .map_err(|e| e.to_string())?;

    let rewritten_cmd = wpmmcc_env_providers::rewrite_command_for_managed_runtimes(
        &cmd_str,
        &effective_env,
        &declared_runtimes,
    );
    let mut cmd = wpmmcc_env_providers::shell_command(&rewritten_cmd);
    #[cfg(unix)]
    cmd.process_group(0);

    cmd.current_dir(&effective_workdir_abs)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    for (k, v) in &effective_env {
        cmd.env(k, v);
    }

    let deadline = tokio::time::Instant::now() + timeout_dur;
    let mut child = cmd.spawn().map_err(|e| format!("启动脚本失败: {e}"))?;
    let child_pid = child.id();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let out_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let err_buf = Arc::new(Mutex::new(Vec::<u8>::new()));
    let out_buf_reader = Arc::clone(&out_buf);
    let err_buf_reader = Arc::clone(&err_buf);

    let mut out_task = tokio::spawn(async move {
        if let Some(mut s) = stdout_pipe {
            let mut chunk = [0u8; 4096];
            loop {
                match AsyncReadExt::read(&mut s, &mut chunk).await {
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
                match AsyncReadExt::read(&mut s, &mut chunk).await {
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

    let status = match wpmmcc_env_providers::process_mgr::wait_child_with_cancel(
        &mut child,
        timeout_dur,
        cancel_rx,
    )
    .await
    .map_err(|e| format!("等待脚本进程失败: {e}"))?
    {
        wpmmcc_env_providers::process_mgr::ChildWaitOutcome::Exited(s) => s,
        wpmmcc_env_providers::process_mgr::ChildWaitOutcome::TimedOut => {
            out_task.abort();
            err_task.abort();
            return Err(format!(
                "脚本测试执行超时 ({}s)",
                timeout_dur.as_secs().max(1)
            ));
        }
        wpmmcc_env_providers::process_mgr::ChildWaitOutcome::Cancelled => {
            out_task.abort();
            err_task.abort();
            return Err("操作已取消 (cancelled)".to_string());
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
        wpmmcc_env_providers::process_mgr::kill_process_group_force(pid).await;
    }

    let stdout_bytes = out_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stderr_bytes = err_buf.lock().map(|g| g.clone()).unwrap_or_default();
    let stdout_raw = String::from_utf8_lossy(&stdout_bytes).into_owned();
    let stderr_raw = String::from_utf8_lossy(&stderr_bytes).into_owned();

    Ok(persist_run_logs_and_build_result(
        project_root,
        target_id,
        status.code().unwrap_or(-1),
        started.elapsed().as_millis().min(u32::MAX as u128) as u32,
        &stdout_raw,
        &stderr_raw,
    ))
}

fn validate_safe_input(input_type: &str, val: &str) -> Result<(), String> {
    const FORBIDDEN_METACHARS: &[&str] = &[
        ";", "&&", "||", "|", "&", "`", "$(", "$", "\n", "\r", ">", "<", "'", "\"", "^", "%", "!",
        "(", ")", "{", "}", "\\",
    ];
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

    #[tokio::test]
    async fn n17_proxy_preserves_302_set_cookies_rewrites_location_origin_and_tunnels_websocket() {
        use axum::http::HeaderMap;

        let upstream_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let upstream_addr = upstream_listener.local_addr().unwrap();
        let upstream_origin = format!("http://{upstream_addr}");
        let expected_origin = upstream_origin.clone();
        let loc_target = format!("{upstream_origin}/dashboard?ok=1");

        let upstream = Router::new()
            .route(
                "/login",
                post(move |headers: HeaderMap| {
                    let loc = loc_target.clone();
                    let exp_origin = expected_origin.clone();
                    async move {
                        let got_origin = headers
                            .get("origin")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let got_referer = headers
                            .get("referer")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        assert_eq!(got_origin, exp_origin, "Origin must be rewritten to upstream");
                        assert_eq!(
                            got_referer,
                            format!("{exp_origin}/login-page"),
                            "Referer must be rewritten to upstream"
                        );
                        let mut resp = Response::builder()
                            .status(StatusCode::FOUND)
                            .body(Body::empty())
                            .unwrap();
                        resp.headers_mut()
                            .insert("location", HeaderValue::from_str(&loc).unwrap());
                        resp.headers_mut()
                            .append("set-cookie", HeaderValue::from_static("sid=alpha; Path=/"));
                        resp.headers_mut()
                            .append("set-cookie", HeaderValue::from_static("csrf=beta; Path=/"));
                        resp
                    }
                }),
            );

        tokio::spawn(async move {
            let _ = axum::serve(upstream_listener, upstream).await;
        });

        let server = PreviewProxyServer::start(upstream_origin.clone()).await.unwrap();
        let client = reqwest::Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap();

        let res = client
            .post(format!("{}/login", server.proxy_url))
            .header("Origin", &server.proxy_url)
            .header("Referer", format!("{}/login-page", server.proxy_url))
            .send()
            .await
            .unwrap();

        assert_eq!(res.status(), StatusCode::FOUND);
        assert_eq!(
            res.headers().get("location").and_then(|v| v.to_str().ok()),
            Some("/dashboard?ok=1"),
            "absolute upstream Location must be rewritten to relative path"
        );
        let cookies: Vec<&str> = res
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok())
            .collect();
        assert_eq!(cookies, vec!["sid=alpha; Path=/", "csrf=beta; Path=/"]);
        server.shutdown();

        // Now test WebSocket 101 upgrade + bidirectional echo tunneling through PreviewProxyServer!
        let ws_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let ws_addr = ws_listener.local_addr().unwrap();
        let ws_origin_expected = format!("http://{ws_addr}");
        let ws_task = tokio::spawn(async move {
            let (mut sock, _) = ws_listener.accept().await.unwrap();
            let mut req_buf = vec![0u8; 4096];
            let n = sock.read(&mut req_buf).await.unwrap();
            let req_text = String::from_utf8_lossy(&req_buf[..n]);
            assert!(req_text.contains("GET /ws/hmr HTTP/1.1"));
            assert!(
                req_text.contains(&format!("Origin: {ws_origin_expected}\r\n")),
                "WS Origin must be rewritten to upstream: {req_text}"
            );
            assert!(
                req_text.contains(&format!("Host: {ws_addr}\r\n")),
                "WS Host must be rewritten to upstream: {req_text}"
            );
            sock.write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n",
            )
            .await
            .unwrap();
            sock.flush().await.unwrap();
            // Echo one framed payload back to client
            let mut frame = [0u8; 64];
            let m = sock.read(&mut frame).await.unwrap();
            sock.write_all(&frame[..m]).await.unwrap();
            sock.flush().await.unwrap();
        });

        let ws_proxy = PreviewProxyServer::start(format!("http://{ws_addr}")).await.unwrap();
        let proxy_host_port = ws_proxy.proxy_url.strip_prefix("http://").unwrap();
        let mut client_sock = TcpStream::connect(proxy_host_port).await.unwrap();
        let upgrade_req = format!(
            "GET /ws/hmr HTTP/1.1\r\nHost: {proxy_host_port}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nOrigin: {}\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n",
            ws_proxy.proxy_url
        );
        client_sock.write_all(upgrade_req.as_bytes()).await.unwrap();
        client_sock.flush().await.unwrap();

        let mut resp_buf = vec![0u8; 1024];
        let r = client_sock.read(&mut resp_buf).await.unwrap();
        let resp_text = String::from_utf8_lossy(&resp_buf[..r]);
        assert!(
            resp_text.starts_with("HTTP/1.1 101 Switching Protocols"),
            "expected 101 Switching Protocols, got: {resp_text}"
        );

        // Send a WebSocket text frame payload ("PING_HMR") and verify echo!
        let ws_frame = b"\x81\x08PING_HMR";
        client_sock.write_all(ws_frame).await.unwrap();
        client_sock.flush().await.unwrap();
        let mut echo_buf = [0u8; 32];
        let e = client_sock.read(&mut echo_buf).await.unwrap();
        assert_eq!(&echo_buf[..e], ws_frame);

        ws_task.await.unwrap();
        ws_proxy.shutdown();
    }

    #[tokio::test]
    async fn n23_run_target_blocks_extended_metachars_and_passes_inputs_via_env_vars() {
        let dir = temp_dir("n23-injection");
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "echo_quoted",
                    "label": "Echo Quoted",
                    "command": "echo '{{msg}}' \"{{msg}}\" {{msg}}",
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

        for evil in [
            "a & echo pwn",
            "a'b",
            "a\"b",
            "$HOME",
            "a\\b",
            "(id)",
            "{a,b}",
            "%PATH%",
            "a^b",
            "a!b",
        ] {
            let mut bad = BTreeMap::new();
            bad.insert("msg".into(), evil.into());
            let err = execute_run_target(&dir, "echo_quoted", &bad, &BTreeMap::new())
                .await
                .unwrap_err();
            assert!(
                err.contains("禁止的命令注入字符"),
                "expected injection block for `{evil}`, got: {err}"
            );
        }

        // Safe string with spaces passes cleanly via env var expansion without word-splitting breakage
        let mut safe = BTreeMap::new();
        safe.insert("msg".into(), "hello safe world".into());
        let ok = execute_run_target(&dir, "echo_quoted", &safe, &BTreeMap::new())
            .await
            .unwrap();
        assert_eq!(ok.exit_code, 0);
        assert!(
            ok.stdout_excerpt
                .contains("hello safe world hello safe world hello safe world"),
            "stdout={}",
            ok.stdout_excerpt
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn n32_run_target_rejects_unsatisfiable_declared_python_runtime() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("n32-py-mismatch");
        let host_bin = dir.join("host-bin");
        fs::create_dir_all(&host_bin).unwrap();
        let fake_py3 = host_bin.join("python3");
        fs::write(&fake_py3, "#!/bin/sh\necho \"Python 3.9.6\"\n").unwrap();
        fs::set_permissions(&fake_py3, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            dir.join("workspace.toml"),
            "schema_version = \"1.0\"\nprofile = \"script\"\n\n[[services]]\nid = \"worker\"\nlabel = \"Worker\"\nprovider = \"uv\"\nworkdir = \".\"\n\n[services.runtimes]\npython = \"3.12\"\n",
        )
        .unwrap();
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "smoke",
                    "label": "Smoke",
                    "command": "python3 main.py",
                    "inputs": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PATH".to_string(), host_bin.to_string_lossy().to_string());

        let err = execute_run_target(&dir, "smoke", &BTreeMap::new(), &scoped_env)
            .await
            .unwrap_err();
        assert!(
            err.contains("3.12") && err.contains("uv/mise"),
            "expected declared runtime validation failure, got: {err}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn n15_run_target_reaps_background_grandchild_keeping_pipe_open() {
        let dir = temp_dir("n15-run-bg");
        let pid_file = dir.join("bg.pid");
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "bg",
                    "label": "Background",
                    "command": format!("echo run-ok; sleep 30 & echo $! > '{}'; exit 0", pid_file.display()),
                    "inputs": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let started = Instant::now();
        let res = execute_run_target_with_timeout(
            &dir,
            "bg",
            &BTreeMap::new(),
            &BTreeMap::new(),
            Duration::from_secs(6),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();

        assert_eq!(res.exit_code, 0);
        assert!(res.stdout_excerpt.contains("run-ok"));
        assert!(
            elapsed < Duration::from_secs(4),
            "background grandchild holding pipe open must not stall run_target: took {elapsed:?}"
        );

        tokio::time::sleep(Duration::from_millis(120)).await;
        if let Ok(pid_str) = fs::read_to_string(&pid_file)
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !wpmmcc_env_providers::is_pid_alive(gpid),
                "background grandchild PID {gpid} MUST be killed"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn sa04_parse_and_validate_run_manifest_rejects_bad_schema_unknown_fields_and_escaping_workdir() {
        // 1. Bad schema_version
        let err = parse_and_validate_run_manifest(r#"{"schema_version":"2.0","targets":[]}"#)
            .unwrap_err();
        assert!(err.contains("schema_version"), "err={err}");

        // 2. Unknown top-level field
        let err = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","targets":[],"bogus":123}"#,
        )
        .unwrap_err();
        assert!(err.contains("bogus"), "err={err}");

        // 3. Extensions allowed
        let ok = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","targets":[],"extensions":{"owner":"qa"}}"#,
        )
        .unwrap();
        assert!(ok.is_empty());

        // 4. Escaping workdir rejected
        let err = parse_and_validate_run_manifest(
            r#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"echo hi","workdir":"../outside"}]}"#,
        )
        .unwrap_err();
        assert!(err.contains("workdir"), "err={err}");
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn sa02_il02_run_target_binds_service_workdir_ports_container_exec_and_persists_combined_and_stderr_logs() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("sa02-il02");
        fs::create_dir_all(dir.join("services/api")).unwrap();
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
id = "local_api"
label = "Local API"
provider = "mise"
workdir = "services/api"
port = 18555

[[services]]
id = "box_api"
label = "Container API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "api"
"#,
        )
        .unwrap();
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "local_check",
                        "label": "Local Check",
                        "service_id": "local_api",
                        "command": "pwd; echo \"PORT=$PORT\"; echo '{\"token\":\"secret_out_123\"}'; echo '{\"auth_token\":\"secret_err_456\"}' >&2",
                        "inputs": []
                    },
                    {
                        "id": "missing_svc",
                        "label": "Missing Svc",
                        "service_id": "does_not_exist",
                        "command": "echo hi",
                        "inputs": []
                    },
                    {
                        "id": "box_check",
                        "label": "Container Check",
                        "service_id": "box_api",
                        "command": "echo \"INPUT={{msg}}\"",
                        "inputs": [{
                            "name": "msg",
                            "label": "Msg",
                            "type": "string",
                            "required": true
                        }]
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        // 1. Bound local service runs in `services/api`, injects allocated port, persists combined + stderr redacted logs
        let mut alloc = BTreeMap::new();
        alloc.insert("local_api".to_string(), 18777);
        let ctx = wpmmcc_env_providers::EnvContext {
            project_id: "proj_sa02".into(),
            project_root: dir.clone(),
            scoped_env: BTreeMap::new(),
            allocated_ports: alloc,
            explicit_env_keys: std::collections::BTreeSet::new(),
        };
        let local_res = execute_run_target_in_context(
            &dir,
            "local_check",
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some(&ctx),
        )
        .await
        .unwrap();
        assert_eq!(local_res.exit_code, 0);
        assert!(local_res.stdout_excerpt.contains("services/api"), "stdout={}", local_res.stdout_excerpt);
        assert!(local_res.stdout_excerpt.contains("PORT=18777"), "stdout={}", local_res.stdout_excerpt);

        let full_log = PathBuf::from(local_res.full_log_path.expect("full_log_path"));
        let stderr_log = PathBuf::from(local_res.stderr_log_path.expect("stderr_log_path"));
        assert!(full_log.is_file());
        assert!(stderr_log.is_file());
        let full_body = fs::read_to_string(&full_log).unwrap();
        assert!(full_body.contains("[stdout]") && full_body.contains("[stderr]") && full_body.contains("exit_code: 0"));
        assert!(!full_body.contains("secret_out_123") && !full_body.contains("secret_err_456"));
        let err_body = fs::read_to_string(&stderr_log).unwrap();
        assert!(!err_body.contains("secret_err_456") && err_body.contains("***REDACTED***"));
        assert!(dir.join(".wpmmcc-dev/logs/run-local_check.log").is_file());

        // 2. Missing service_id rejected explicitly
        let miss_err = execute_run_target(&dir, "missing_svc", &BTreeMap::new(), &BTreeMap::new())
            .await
            .unwrap_err();
        assert!(miss_err.contains("does_not_exist"), "miss_err={miss_err}");

        // 3. Compose service fails closed when CLI missing (NEVER falls back to host!)
        let mut no_cli_env = BTreeMap::new();
        no_cli_env.insert("PATH".to_string(), String::new());
        let mut inputs = BTreeMap::new();
        inputs.insert("msg".to_string(), "hello_box".to_string());
        let err_no_cli = execute_run_target(&dir, "box_check", &inputs, &no_cli_env)
            .await
            .unwrap_err();
        assert!(
            err_no_cli.contains("podman") || err_no_cli.contains("docker"),
            "err_no_cli={err_no_cli}"
        );

        // 4. Compose service with mock docker executes inside container forwarding -e WPMMCC_RUN_INPUT_0
        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let args_log = dir.join("box_docker.log");
        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                "#!/bin/sh\necho \"DOCKER:$*\" >> \"{}\"\necho \"IN_CONTAINER_OK\"\necho \"box_warn\" >&2\nexit 0\n",
                args_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut box_env = BTreeMap::new();
        box_env.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        let box_res = execute_run_target_in_context(&dir, "box_check", &inputs, &box_env, Some(&ctx))
            .await
            .unwrap();
        assert_eq!(box_res.exit_code, 0);
        assert!(box_res.stdout_excerpt.contains("IN_CONTAINER_OK"));
        assert!(box_res.stderr_log_path.is_some());
        let recorded = fs::read_to_string(&args_log).unwrap();
        assert!(recorded.contains("exec -T -e WPMMCC_RUN_INPUT_0=hello_box api sh -lc"), "recorded={recorded}");

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(not(target_os = "windows"))]
    #[tokio::test]
    async fn m06_run_target_bound_to_second_service_overrides_first_service_port_and_sets_service_id() {
        use std::os::unix::fs::PermissionsExt;

        let dir = temp_dir("m06-proxy");
        fs::create_dir_all(dir.join("deploy")).unwrap();
        fs::write(
            dir.join("deploy/docker-compose.yml"),
            "services:\n  db_api:\n    image: alpine:3.20\n",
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
provider = "mise"
workdir = "."
port = 41002

[[services]]
id = "db_api"
label = "DB API"
provider = "docker-compose"
compose_file = "deploy/docker-compose.yml"
compose_service = "db_api"
port = 41003
"#,
        )
        .unwrap();
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "api_check",
                        "label": "API Check",
                        "service_id": "api",
                        "command": "echo \"PORT=$PORT WPMMCC_PORT=$WPMMCC_PORT WPMMCC_PORT_API=$WPMMCC_PORT_API WPMMCC_SERVICE_ID=$WPMMCC_SERVICE_ID\"",
                        "inputs": []
                    },
                    {
                        "id": "db_check",
                        "label": "DB Check",
                        "service_id": "db_api",
                        "command": "echo ok",
                        "inputs": []
                    }
                ]
            }))
            .unwrap(),
        )
        .unwrap();

        let mut scoped_env = BTreeMap::new();
        // Simulate build_env_context(..., None) populating first service `web`'s port
        scoped_env.insert("PORT".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT_WEB".to_string(), "41001".to_string());
        scoped_env.insert("WPMMCC_PORT_API".to_string(), "41002".to_string());
        scoped_env.insert("WPMMCC_PORT_DB_API".to_string(), "41003".to_string());

        let mut alloc = BTreeMap::new();
        alloc.insert("web".to_string(), 41001);
        alloc.insert("api".to_string(), 41002);
        alloc.insert("db_api".to_string(), 41003);

        let env_ctx = wpmmcc_env_providers::EnvContext {
            project_id: "proj_m06".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: alloc,
            explicit_env_keys: std::collections::BTreeSet::new(),
        };

        let res = execute_run_target_in_context(
            &dir,
            "api_check",
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some(&env_ctx),
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(
            res.stdout_excerpt.contains("PORT=41002")
                && res.stdout_excerpt.contains("WPMMCC_PORT=41002")
                && res.stdout_excerpt.contains("WPMMCC_PORT_API=41002")
                && res.stdout_excerpt.contains("WPMMCC_SERVICE_ID=api"),
            "expected api port 41002 and WPMMCC_SERVICE_ID=api, got: {}",
            res.stdout_excerpt
        );

        // Explicit caller override still takes highest precedence
        let mut override_env = BTreeMap::new();
        override_env.insert("PORT".to_string(), "49999".to_string());
        let ov_res = execute_run_target_in_context(
            &dir,
            "api_check",
            &BTreeMap::new(),
            &override_env,
            Some(&env_ctx),
        )
        .await
        .unwrap();
        assert!(
            ov_res.stdout_excerpt.contains("PORT=49999")
                && ov_res.stdout_excerpt.contains("WPMMCC_SERVICE_ID=api"),
            "explicit scoped_env override must win, got: {}",
            ov_res.stdout_excerpt
        );

        // Container-bound target also overrides stale first-service port and sets WPMMCC_SERVICE_ID
        let fake_bin = dir.join("fakebin");
        fs::create_dir_all(&fake_bin).unwrap();
        let env_log = dir.join("docker_env.log");
        let docker_bin = fake_bin.join("docker");
        fs::write(
            &docker_bin,
            format!(
                "#!/bin/sh\necho \"PORT=$PORT WPMMCC_PORT=$WPMMCC_PORT WPMMCC_SERVICE_ID=$WPMMCC_SERVICE_ID\" >> \"{}\"\necho ok\n",
                env_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        let mut container_override = BTreeMap::new();
        container_override.insert("PATH".to_string(), fake_bin.to_string_lossy().to_string());
        let box_res = execute_run_target_in_context(
            &dir,
            "db_check",
            &BTreeMap::new(),
            &container_override,
            Some(&env_ctx),
        )
        .await
        .unwrap();
        assert_eq!(box_res.exit_code, 0);
        let recorded = fs::read_to_string(&env_log).unwrap();
        assert!(
            recorded.contains("PORT=41003 WPMMCC_PORT=41003 WPMMCC_SERVICE_ID=db_api"),
            "container path leaked wrong port or lacked WPMMCC_SERVICE_ID: {recorded}"
        );

        // Container-bound target with explicit caller PORT override must preserve PORT=49999
        let mut container_port_override = container_override.clone();
        container_port_override.insert("PORT".to_string(), "49999".to_string());
        let box_ov_res = execute_run_target_in_context(
            &dir,
            "db_check",
            &BTreeMap::new(),
            &container_port_override,
            Some(&env_ctx),
        )
        .await
        .unwrap();
        assert_eq!(box_ov_res.exit_code, 0);
        let recorded2 = fs::read_to_string(&env_log).unwrap();
        assert!(
            recorded2.contains("PORT=49999 WPMMCC_PORT=41003 WPMMCC_SERVICE_ID=db_api"),
            "container path failed to preserve explicit PORT=49999 override: {recorded2}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn m08_rejects_unknown_run_target_and_input_fields_without_host_fallback() {
        let dir = temp_dir("m08-proxy");
        fs::write(
            dir.join("run.json"),
            r#"{
                "schema_version": "1.0",
                "targets": [
                    {
                        "id": "typo_target",
                        "label": "Typo Target",
                        "command": "echo SHOULD_NOT_RUN_ON_HOST",
                        "service_idd": "api"
                    }
                ]
            }"#,
        )
        .unwrap();

        let err = execute_run_target(&dir, "typo_target", &BTreeMap::new(), &BTreeMap::new())
            .await
            .unwrap_err();
        assert!(
            err.contains("service_idd"),
            "expected rejection mentioning `service_idd`, got: {err}"
        );

        let _ = fs::remove_dir_all(dir);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a01_run_target_cancellation_kills_process_group() {
        let dir = temp_dir("a01-cancel");
        let pid_file = dir.join("child.pid");
        fs::write(
            dir.join("run.json"),
            serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "slow_cancel",
                    "label": "Slow Cancel",
                    "command": format!("sleep 30 & echo $! > '{}' ; wait", pid_file.display()),
                    "inputs": []
                }]
            }))
            .unwrap(),
        )
        .unwrap();

        let (tx, rx) = watch::channel(false);
        let cancel_handle = tokio::spawn(async move {
            for _ in 0..80 {
                if pid_file.is_file() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let _ = tx.send(true);
        });

        let err = execute_run_target_in_context_with_timeout_and_cancel(
            &dir,
            "slow_cancel",
            &BTreeMap::new(),
            &BTreeMap::new(),
            None,
            Duration::from_secs(30),
            Some(rx),
        )
        .await
        .unwrap_err();
        assert!(err.contains("cancelled") || err.contains("取消"), "got: {err}");
        cancel_handle.await.unwrap();

        tokio::time::sleep(Duration::from_millis(80)).await;
        if let Ok(pid_str) = fs::read_to_string(dir.join("child.pid"))
            && let Ok(gpid) = pid_str.trim().parse::<u32>()
        {
            assert!(
                !wpmmcc_env_providers::is_pid_alive(gpid),
                "grandchild PID {gpid} must be terminated on cancellation"
            );
        }

        let _ = fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn r05_run_target_preserves_explicit_user_port_from_env_context() {
        let dir = std::env::temp_dir().join(format!(
            "wpmmcc-pp-r05-{}",
            uuid::Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&dir).unwrap();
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
provider = "mise"
workdir = "."
port = 41002
"#,
        )
        .unwrap();
        let cmd_str = if cfg!(windows) {
            "echo PORT=%PORT% WPMMCC_PORT=%WPMMCC_PORT% SVC=%WPMMCC_SERVICE_ID%"
        } else {
            "echo \"PORT=$PORT WPMMCC_PORT=$WPMMCC_PORT SVC=$WPMMCC_SERVICE_ID\""
        };
        fs::write(
            dir.join("run.json"),
            serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "api_check",
                    "label": "API Check",
                    "service_id": "api",
                    "command": cmd_str
                }]
            })
            .to_string(),
        )
        .unwrap();

        let mut alloc = BTreeMap::new();
        alloc.insert("web".to_string(), 41001);
        alloc.insert("api".to_string(), 41002);

        let mut scoped_env = BTreeMap::new();
        scoped_env.insert("PORT".to_string(), "9099".to_string());
        scoped_env.insert("WPMMCC_PORT".to_string(), "9199".to_string());
        let mut explicit_env_keys = std::collections::BTreeSet::new();
        explicit_env_keys.insert("PORT".to_string());
        explicit_env_keys.insert("WPMMCC_PORT".to_string());

        let env_ctx = wpmmcc_env_providers::EnvContext {
            project_id: "proj_r05_pp".into(),
            project_root: dir.clone(),
            scoped_env,
            allocated_ports: alloc,
            explicit_env_keys,
        };

        let res = execute_run_target_in_context(
            &dir,
            "api_check",
            &BTreeMap::new(),
            &BTreeMap::new(),
            Some(&env_ctx),
        )
        .await
        .unwrap();
        assert_eq!(res.exit_code, 0);
        assert!(
            res.stdout_excerpt.contains("PORT=9099")
                && res.stdout_excerpt.contains("WPMMCC_PORT=9199")
                && res.stdout_excerpt.contains("SVC=api"),
            "explicit PORT/WPMMCC_PORT must be preserved in run.json target: {}",
            res.stdout_excerpt
        );
        let _ = fs::remove_dir_all(dir);
    }
}
