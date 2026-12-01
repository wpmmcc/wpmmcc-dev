//! Profile-scoped loopback daemon handshake (`daemon.json`) enabling CLI/MCP -> UI live sync
//! and runtime owner discovery (`A-01`).

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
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
use wpmmcc_protocol::{BusEvent, MIN_SUPPORTED_PROTOCOL_VERSION, PROTOCOL_VERSION};

use crate::ProfileConfig;

fn default_protocol_version() -> String {
    PROTOCOL_VERSION.to_string()
}

fn default_min_supported_version() -> String {
    MIN_SUPPORTED_PROTOCOL_VERSION.to_string()
}

/// Publicly discoverable profile runtime endpoint metadata persisted atomically (`0600`) to `daemon.json`.
/// NEVER stores `owner_ui_secret`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DaemonInfo {
    pub pid: u32,
    pub profile: String,
    #[serde(default)]
    pub instance_id: String,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
    #[serde(default = "default_min_supported_version")]
    pub min_supported_version: String,
    pub listen_addr: String,
    pub token: String,
    #[serde(default)]
    pub epoch: String,
    pub started_at: String,
}

/// Constant-time string comparison using `ring::constant_time`.
#[allow(deprecated)]
pub fn constant_time_eq(a: &str, b: &str) -> bool {
    ring::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// Atomically write `daemon.json` via temporary file (`0600` on Unix) + `sync_all` + `fs::rename`.
pub fn write_daemon_info_atomic(path: &Path, info: &DaemonInfo) -> Result<(), String> {
    if let Ok(meta) = fs::symlink_metadata(path)
        && meta.file_type().is_symlink()
    {
        return Err(format!(
            "拒绝向符号链接目标写入 daemon.json: {}",
            path.display()
        ));
    }
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|e| format!("创建 daemon.json 父目录失败: {e}"))?;

    let bytes =
        serde_json::to_vec_pretty(info).map_err(|e| format!("序列化 daemon.json 失败: {e}"))?;
    let tmp_path = parent.join(format!(".daemon.{}.tmp", Uuid::new_v4().simple()));

    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&tmp_path)
            .map_err(|e| format!("创建临时 daemon.json 失败: {e}"))?
    };
    #[cfg(not(unix))]
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&tmp_path)
        .map_err(|e| format!("创建临时 daemon.json 失败: {e}"))?;

    if let Err(e) = file
        .write_all(&bytes)
        .and_then(|_| file.write_all(b"\n"))
        .and_then(|_| file.sync_all())
    {
        drop(file);
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("写入临时 daemon.json 失败: {e}"));
    }
    drop(file);

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(e) = fs::set_permissions(&tmp_path, fs::Permissions::from_mode(0o600)) {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("设置 daemon.json 0600 权限失败: {e}"));
        }
    }

    if let Err(e) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("原子提交 daemon.json 失败: {e}"));
    }
    Ok(())
}

/// Read and parse `daemon.json` if present.
pub fn read_daemon_info(path: &Path) -> Option<DaemonInfo> {
    let raw = fs::read_to_string(path).ok()?;
    serde_json::from_str::<DaemonInfo>(&raw).ok()
}

/// Remove `daemon.json` only if its `pid` and optional `instance_id` match this owner.
pub fn cleanup_daemon_file_matching(path: &Path, pid: u32, instance_id: Option<&str>) {
    let Some(info) = read_daemon_info(path) else {
        return;
    };
    if info.pid != pid {
        return;
    }
    if let Some(expected_inst) = instance_id
        && !expected_inst.is_empty()
        && !info.instance_id.is_empty()
        && info.instance_id != expected_inst
    {
        return;
    }
    let _ = fs::remove_file(path);
}

#[derive(Clone)]
struct DaemonState {
    expected_token: String,
    events_tx: broadcast::Sender<BusEvent>,
}

/// Active daemon notifier server handle owned by desktop shell (legacy compatibility).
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
        cleanup_daemon_file_matching(&self.daemon_file, self.info.pid, Some(&self.info.instance_id));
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
    let instance_id = format!("not_{}", Uuid::new_v4().simple());
    let epoch = Uuid::new_v4().simple().to_string();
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
        instance_id,
        protocol_version: PROTOCOL_VERSION.to_string(),
        min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION.to_string(),
        listen_addr: local_addr.to_string(),
        token: token.clone(),
        epoch,
        started_at: Utc::now().to_rfc3339(),
    };

    write_daemon_info_atomic(&profile.daemon_file, &info)?;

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

/// Forward a `BusEvent` from external CLI/MCP process to running desktop daemon/owner if present.
pub async fn notify_daemon_best_effort(profile: &ProfileConfig, event: &BusEvent) {
    let Some(info) = read_daemon_info(&profile.daemon_file) else {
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
        .header("X-Wpmmcc-Token", &info.token)
        .bearer_auth(&info.token)
        .json(event)
        .send()
        .await;
}

async fn handle_notify(
    State(state): State<DaemonState>,
    headers: HeaderMap,
    Json(event): Json<BusEvent>,
) -> StatusCode {
    let token_opt = headers
        .get("X-Wpmmcc-Token")
        .and_then(|v| v.to_str().ok())
        .or_else(|| {
            headers
                .get(axum::http::header::AUTHORIZATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|raw| raw.strip_prefix("Bearer ").or_else(|| raw.strip_prefix("bearer ")))
        });
    let Some(val) = token_opt else {
        return StatusCode::UNAUTHORIZED;
    };
    if !constant_time_eq(val, &state.expected_token) {
        return StatusCode::UNAUTHORIZED;
    }
    let _ = state.events_tx.send(event);
    StatusCode::OK
}
