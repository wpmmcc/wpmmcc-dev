//! Profile-scoped loopback daemon handshake (`daemon.json`) enabling CLI/MCP -> UI live sync.

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    routing::{get, post},
};
use chrono::Utc;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tokio::task::JoinHandle;
use uuid::Uuid;

use crate::{BusEvent, ProfileConfig};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub pid: u32,
    pub profile: String,
    pub listen_addr: String,
    pub token: String,
    pub started_at: String,
}

#[derive(Clone)]
struct DaemonState {
    expected_token: String,
    events_tx: broadcast::Sender<BusEvent>,
}

/// Active daemon notifier server handle owned by desktop shell.
pub struct DaemonHandle {
    task: Option<JoinHandle<()>>,
    daemon_file: PathBuf,
    info: DaemonInfo,
}

impl DaemonHandle {
    pub fn info(&self) -> &DaemonInfo {
        &self.info
    }

    /// Stop background HTTP listener and delete `daemon.json` cleanly.
    pub fn shutdown(&mut self) {
        if let Some(handle) = self.task.take() {
            handle.abort();
        }
        cleanup_daemon_file(&self.daemon_file, self.info.pid);
    }
}

impl Drop for DaemonHandle {
    fn drop(&mut self) {
        self.shutdown();
    }
}

/// Bind a loopback HTTP notifier and write `<profile.data_dir>/daemon.json`.
pub fn start_daemon_notifier(
    profile: &ProfileConfig,
    events_tx: broadcast::Sender<BusEvent>,
) -> Result<DaemonHandle, String> {
    profile
        .ensure_dirs()
        .map_err(|e| format!("初始化 profile 目录失败: {e}"))?;

    let token = Uuid::new_v4().simple().to_string();
    let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
        .map_err(|e| format!("绑定本地通知端口失败: {e}"))?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("设置非阻塞监听失败: {e}"))?;
    let local_addr = std_listener
        .local_addr()
        .map_err(|e| format!("读取本地监听地址失败: {e}"))?;

    let info = DaemonInfo {
        pid: std::process::id(),
        profile: profile.profile_name.clone(),
        listen_addr: local_addr.to_string(),
        token: token.clone(),
        started_at: Utc::now().to_rfc3339(),
    };

    let bytes = serde_json::to_vec_pretty(&info)
        .map_err(|e| format!("序列化 daemon.json 失败: {e}"))?;
    fs::write(&profile.daemon_file, [bytes.as_slice(), b"\n"].concat())
        .map_err(|e| format!("写入 daemon.json 失败: {e}"))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&profile.daemon_file, fs::Permissions::from_mode(0o600));
    }

    let state = DaemonState {
        expected_token: token,
        events_tx,
    };

    let app = Router::new()
        .route("/health", get(|| async { Json(serde_json::json!({"ok": true})) }))
        .route("/notify", post(handle_notify))
        .with_state(state);

    let task = tokio::spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        let _ = axum::serve(listener, app).await;
    });

    Ok(DaemonHandle {
        task: Some(task),
        daemon_file: profile.daemon_file.clone(),
        info,
    })
}

/// Forward a `BusEvent` from external CLI/MCP process to running desktop daemon if present.
pub async fn notify_daemon_best_effort(profile: &ProfileConfig, event: &BusEvent) {
    let Ok(raw) = fs::read_to_string(&profile.daemon_file) else {
        return;
    };
    let Ok(info) = serde_json::from_str::<DaemonInfo>(&raw) else {
        return;
    };
    let Ok(client) = reqwest::Client::builder()
        .timeout(Duration::from_millis(250))
        .no_proxy()
        .build()
    else {
        return;
    };
    let url = format!("http://{}/notify", info.listen_addr);
    let _ = client
        .post(url)
        .header("X-Wpmmcc-Token", info.token)
        .json(event)
        .send()
        .await;
}

async fn handle_notify(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(event): Json<BusEvent>,
) -> StatusCode {
    let Some(val) = headers
        .get("X-Wpmmcc-Token")
        .and_then(|v| v.to_str().ok())
    else {
        return StatusCode::UNAUTHORIZED;
    };
    if val != state.expected_token {
        return StatusCode::UNAUTHORIZED;
    }
    let _ = state.events_tx.send(event);
    StatusCode::OK
}

fn cleanup_daemon_file(path: &PathBuf, pid: u32) {
    let Ok(raw) = fs::read_to_string(path) else {
        return;
    };
    if let Ok(info) = serde_json::from_str::<DaemonInfo>(&raw)
        && info.pid == pid
    {
        let _ = fs::remove_file(path);
    }
}
