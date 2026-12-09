//! Single Runtime Execution Owner (`A-01`), exclusive advisory lock (`owner.lock`),
//! operation/execution tracking, cancellation, startup crash reconciliation, and `OwnerClient`.

use std::collections::{HashMap, HashSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::{
    Json, Router,
    extract::{Path as AxumPath, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use chrono::Utc;
use fs2::FileExt;
use serde::{Deserialize, Serialize};
use sysinfo::{Pid, ProcessesToUpdate, System};
use tokio::net::TcpListener;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use uuid::Uuid;
use wpmmcc_protocol::{
    BusEvent, CommandEnvelope, CommandError, CommandRequest, EnvAction, ErrorCode,
    EventsPollResponse, IdempotencyMode, MIN_SUPPORTED_PROTOCOL_VERSION, OperationRecord,
    OperationState, PROTOCOL_VERSION, PermissionLevel, PreviewProxyInfo, PreviewTelemetryEvent,
    ProtocolHandshake, ResponseMeta, RunTargetDef, validate_protocol_version,
};

use crate::daemon::{
    DaemonInfo, cleanup_daemon_file_matching, constant_time_eq, read_daemon_info,
    write_daemon_info_atomic,
};
use crate::{
    record_execution_index_result, CallerContext, CommandBus, L3PendingRequest, ProfileConfig,
    WorkspaceServiceSummary,
    caller_audit_identity, canonical_project_scope, canonical_request_sha256,
    requires_l3_human_approval,
};
use wpmmcc_pm_engine::watcher::ProjectWatcher;

/// Maximum bounded wait duration for `/v1/dispatch?wait_ms=` and `/v1/operations/{id}/wait?wait_ms=` (`A6`).
pub const MAX_BOUNDED_WAIT_MS: u32 = 45_000;

/// Interval for periodic `preview-proxy` lease sweeping (`B6`).
const PREVIEW_LEASE_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// TTL for scoped `preview-proxy` leases (`B6`).
pub const PREVIEW_PROXY_LEASE_TTL: Duration = Duration::from_secs(75);

/// Maximum indexed projects auto-watched on owner startup (`K22`).
const MAX_STARTUP_WATCHED_PROJECTS: usize = 32;

/// Exclusive advisory file lock guard held by the active profile runtime owner (`owner.lock`).
pub struct OwnerLockGuard {
    file: File,
    path: PathBuf,
}

impl OwnerLockGuard {
    /// Attempt to acquire the non-blocking exclusive advisory lock on `path` with `A1` inode hygiene
    /// (rejecting symlinks via `symlink_metadata` + `O_NOFOLLOW`, verifying regular file & `nlink() == 1`).
    /// Fails immediately with `ErrorCode::OwnerUnavailable` if held by another owner.
    pub fn try_acquire(path: &Path) -> Result<Self, CommandError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| {
                owner_unavailable(&format!(
                    "无法创建 owner.lock 目录 `{}`: {e}",
                    parent.display()
                ))
            })?;
        }

        // A1: Reject pre-existing symlinks or non-regular files before opening.
        match fs::symlink_metadata(path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(owner_unavailable(&format!(
                        "owner.lock `{}` 禁止为符号链接",
                        path.display()
                    )));
                }
                if !meta.is_file() {
                    return Err(owner_unavailable(&format!(
                        "owner.lock `{}` 必须是普通文件",
                        path.display()
                    )));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => {
                return Err(owner_unavailable(&format!(
                    "无法检查 owner.lock 元数据 `{}`: {e}",
                    path.display()
                )));
            }
        }

        let mut opts = OpenOptions::new();
        opts.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
            #[cfg(target_os = "macos")]
            opts.custom_flags(0x0100); // O_NOFOLLOW
            #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
            opts.custom_flags(0o400000); // O_NOFOLLOW (0x20000)
            #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
            opts.custom_flags(0o100000); // O_NOFOLLOW (0x8000; 0x10000 on arm64 is O_DIRECT!)
        }

        let mut file = opts.open(path).map_err(|e| {
            #[cfg(unix)]
            if matches!(e.raw_os_error(), Some(40 | 62)) {
                return owner_unavailable(&format!(
                    "owner.lock `{}` 禁止为符号链接 (O_NOFOLLOW)",
                    path.display()
                ));
            }
            owner_unavailable(&format!("无法打开 owner.lock `{}`: {e}", path.display()))
        })?;

        let fd_meta = file.metadata().map_err(|e| {
            owner_unavailable(&format!("读取 owner.lock fd 元数据失败 `{}`: {e}", path.display()))
        })?;
        if !fd_meta.is_file() {
            return Err(owner_unavailable(&format!(
                "owner.lock `{}` 不是普通文件",
                path.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if fd_meta.nlink() != 1 {
                return Err(owner_unavailable(&format!(
                    "owner.lock `{}` 硬链接计数异常 (nlink={})，拒绝加锁",
                    path.display(),
                    fd_meta.nlink()
                )));
            }
            let path_meta = fs::symlink_metadata(path).map_err(|e| {
                owner_unavailable(&format!(
                    "二次校验 owner.lock 元数据失败 `{}`: {e}",
                    path.display()
                ))
            })?;
            if path_meta.file_type().is_symlink()
                || path_meta.ino() != fd_meta.ino()
                || path_meta.dev() != fd_meta.dev()
            {
                return Err(owner_unavailable(&format!(
                    "owner.lock `{}` inode 校验不一致或疑似符号链接替换",
                    path.display()
                )));
            }
        }

        if let Err(e) = file.try_lock_exclusive() {
            return Err(owner_unavailable(&format!(
                "profile runtime owner 锁 `{}` 已被其他进程持有 ({e})",
                path.display()
            )));
        }

        let _ = file.set_len(0);
        let _ = writeln!(file, "{}", std::process::id());
        let _ = file.flush();

        Ok(Self {
            file,
            path: path.to_path_buf(),
        })
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for OwnerLockGuard {
    fn drop(&mut self) {
        let _ = FileExt::unlock(&self.file);
    }
}

/// Probe whether `owner.lock` is currently held by another process/descriptor without waiting.
pub fn is_owner_lock_held(path: &Path) -> bool {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return false;
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return false;
    }
    let Ok(file) = OpenOptions::new().read(true).write(true).open(path) else {
        return false;
    };
    match file.try_lock_exclusive() {
        Ok(()) => {
            let _ = FileExt::unlock(&file);
            false
        }
        Err(_) => true,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerDispatchRequest {
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
    pub caller: CallerContext,
    #[serde(default)]
    pub project_dir: Option<String>,
    pub request: CommandRequest,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub wait_ms: Option<u32>,
}

fn default_protocol_version() -> String {
    PROTOCOL_VERSION.to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerDispatchResponse {
    pub operation_id: String,
    pub state: OperationState,
    pub envelope: CommandEnvelope<serde_json::Value>,
}

/// Response body returned with HTTP `202 Accepted` when a bounded-wait dispatch exceeds `wait_ms` (`A6`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerPendingResponse {
    pub pending: bool,
    pub operation_id: String,
    pub state: OperationState,
    #[serde(default)]
    pub idempotency_key: Option<String>,
    #[serde(default)]
    pub command_id: String,
}

/// Outcome of `OwnerClient::dispatch_with_wait` (`A6`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum OwnerDispatchOutcome {
    Completed(OwnerDispatchResponse),
    Pending(OwnerPendingResponse),
}

/// Response body returned by `GET /v1/operations/{id}/wait` (`A6`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OwnerWaitResponse {
    pub operation: OperationRecord,
    pub completed: bool,
}

#[derive(Debug, Default, Deserialize)]
struct DispatchQuery {
    #[serde(default)]
    wait_ms: Option<u32>,
}

#[derive(Debug, Default, Deserialize)]
struct WaitOperationQuery {
    #[serde(default)]
    wait_ms: Option<u32>,
}

#[derive(Debug, Deserialize)]
struct HandshakeQuery {
    #[serde(default)]
    client_version: Option<String>,
}

#[derive(Debug, Deserialize)]
struct OperationsQuery {
    #[serde(default)]
    project_id: Option<String>,
    #[serde(default)]
    active_only: Option<bool>,
}

#[derive(Debug, Deserialize)]
struct EventsQuery {
    #[serde(default)]
    since_seq: Option<u64>,
    #[serde(default)]
    epoch: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct L3ApproveRequest {
    request_id: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct L3IssueTicketRequest {
    #[serde(default)]
    project_dir: Option<String>,
    request: CommandRequest,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Serialize, Deserialize)]
struct ProjectDirRequest {
    project_dir: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct PreviewStartRequest {
    service_id: String,
    upstream_url: String,
    #[serde(default)]
    project_dir: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PreviewStopRequest {
    service_id: String,
    #[serde(default)]
    project_dir: Option<String>,
}

#[derive(Debug, Deserialize)]
struct PreviewTelemetryQuery {
    service_id: String,
    #[serde(default)]
    project_dir: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct PreviewLeaseRequest {
    service_id: String,
    #[serde(default)]
    project_dir: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct IdempotencyBinding {
    caller_kind: String,
    caller_id: String,
    command_id: String,
    project_scope: String,
    request_fingerprint: String,
}

/// Explicit zero-side-effect allowlist for releasing `idempotency_key` on failure (`G03`).
/// `InternalError` and other post-mutation errors are intentionally EXCLUDED even when `retryable == true`.
pub(crate) fn is_zero_side_effect_error_code(code: ErrorCode) -> bool {
    matches!(
        code,
        ErrorCode::ResourceBusy
            | ErrorCode::OwnerUnavailable
            | ErrorCode::AuthScopeViolation
            | ErrorCode::AuthHumanApprovalRequired
            | ErrorCode::UntrustedProject
            | ErrorCode::KeyringUnavailable
            | ErrorCode::InvalidParams
            | ErrorCode::ValidationFailed
            | ErrorCode::RemoteHostKeyMismatch
            | ErrorCode::RemoteAuthFailed
            | ErrorCode::RemoteDockerMissing
            | ErrorCode::PanelIpWhitelistBlocked
            | ErrorCode::TopologyCycleDetected
    )
}

fn compute_idempotency_project_scope(
    request: &CommandRequest,
    project_dir: Option<&Path>,
    project_id: Option<&str>,
) -> String {
    if let CommandRequest::ProjectInit { dir, .. } = request {
        let trimmed = dir.trim();
        let p = Path::new(trimmed);
        return fs::canonicalize(p)
            .unwrap_or_else(|_| p.to_path_buf())
            .to_string_lossy()
            .to_string();
    }
    project_id
        .map(ToString::to_string)
        .unwrap_or_else(|| canonical_project_scope(project_dir))
}

/// T02: EnvControl Up/Prepare reconnects join an in-flight op by project+service+action fingerprint.
fn is_env_up_or_prepare(request: &CommandRequest) -> bool {
    matches!(
        request,
        CommandRequest::EnvControl {
            action: EnvAction::Up | EnvAction::Prepare,
            ..
        }
    )
}

fn is_engine_unknown_blocked_error(err: &CommandError) -> bool {
    matches!(err.code, ErrorCode::EnvUnavailable | ErrorCode::OwnerUnavailable)
}

#[derive(Clone)]
struct OwnerState {
    bus: CommandBus,
    owner_instance_id: String,
    daemon_info: DaemonInfo,
    owner_ui_secret: Option<String>,
    safe_mode: bool,
    shutdown_tx: watch::Sender<bool>,
    shutting_down: Arc<AtomicBool>,
    cancelled_emitted: Arc<Mutex<HashSet<String>>>,
    watchers: Arc<Mutex<HashMap<PathBuf, ProjectWatcher>>>,
}

/// Active single-runtime-owner server handle. Holds `owner.lock` until shutdown or drop.
pub struct OwnerHandle {
    bus: CommandBus,
    info: DaemonInfo,
    lock_guard: Option<OwnerLockGuard>,
    daemon_file: PathBuf,
    shutdown_tx: Option<watch::Sender<bool>>,
    task: Option<JoinHandle<()>>,
    sweep_task: Option<JoinHandle<()>>,
    watchers: Arc<Mutex<HashMap<PathBuf, ProjectWatcher>>>,
}

impl OwnerHandle {
    pub fn bus(&self) -> &CommandBus {
        &self.bus
    }

    pub fn info(&self) -> &DaemonInfo {
        &self.info
    }

    /// Gracefully stop HTTP listener, watchers, lease sweeper, managed services, preview proxies, `daemon.json`, and `owner.lock`.
    pub async fn shutdown(&mut self) {
        if let Ok(mut map) = self.watchers.lock() {
            map.clear();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(sweep) = self.sweep_task.take() {
            sweep.abort();
        }
        if let Some(task) = self.task.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), task).await;
        }
        self.bus.shutdown_managed_services().await;
        cleanup_daemon_file_matching(
            &self.daemon_file,
            self.info.pid,
            Some(&self.info.instance_id),
        );
        self.lock_guard.take();
    }

    /// Wait until an external `/v1/owner/shutdown` signal triggers shutdown, then clean up.
    pub async fn wait_for_shutdown(&mut self) {
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
        if let Some(sweep) = self.sweep_task.take() {
            sweep.abort();
        }
        if let Ok(mut map) = self.watchers.lock() {
            map.clear();
        }
        self.bus.shutdown_managed_services().await;
        cleanup_daemon_file_matching(
            &self.daemon_file,
            self.info.pid,
            Some(&self.info.instance_id),
        );
        self.lock_guard.take();
    }
}

impl Drop for OwnerHandle {
    fn drop(&mut self) {
        if let Ok(mut map) = self.watchers.lock() {
            map.clear();
        }
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(true);
        }
        if let Some(sweep) = self.sweep_task.take() {
            sweep.abort();
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
        cleanup_daemon_file_matching(
            &self.daemon_file,
            self.info.pid,
            Some(&self.info.instance_id),
        );
        self.lock_guard.take();
    }
}

/// Single Runtime Execution Owner HTTP/IPC server (`A-01`).
pub struct OwnerServer;

impl OwnerServer {
    /// Acquire `owner.lock`, open split `index.sqlite`+`control.sqlite`, reconcile crashed operations,
    /// bind loopback HTTP server, and atomically publish `daemon.json` (excluding `owner_ui_secret`).
    pub fn start(
        profile: ProfileConfig,
        owner_ui_secret: Option<String>,
    ) -> Result<OwnerHandle, CommandError> {
        Self::start_with_options(profile, owner_ui_secret, false)
    }

    /// Start the single runtime execution owner with explicit `safe_mode` control (`A5`).
    /// In `safe_mode`, automatic orphan PGID sweeps and startup project file watchers are skipped.
    pub fn start_with_options(
        profile: ProfileConfig,
        owner_ui_secret: Option<String>,
        safe_mode: bool,
    ) -> Result<OwnerHandle, CommandError> {
        profile
            .ensure_dirs()
            .map_err(|e| owner_unavailable(&format!("初始化 profile 目录失败: {e}")))?;

        let lock_guard = OwnerLockGuard::try_acquire(&profile.owner_lock_file)?;
        let bus = CommandBus::new(profile.clone());
        let owner_instance_id = format!("own_{}", Uuid::new_v4().simple());

        if !bus.has_storage_init_error() {
            reconcile_startup_orphans(&bus, &owner_instance_id, safe_mode);
        }

        let token = Uuid::new_v4().simple().to_string();
        let std_listener = std::net::TcpListener::bind("127.0.0.1:0")
            .map_err(|e| owner_unavailable(&format!("绑定 owner 监听端口失败: {e}")))?;
        std_listener
            .set_nonblocking(true)
            .map_err(|e| owner_unavailable(&format!("设置 owner 非阻塞监听失败: {e}")))?;
        let local_addr = std_listener
            .local_addr()
            .map_err(|e| owner_unavailable(&format!("获取 owner 本地监听地址失败: {e}")))?;

        let info = DaemonInfo {
            pid: std::process::id(),
            profile: profile.profile_name.clone(),
            instance_id: owner_instance_id.clone(),
            protocol_version: PROTOCOL_VERSION.to_string(),
            min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION.to_string(),
            listen_addr: local_addr.to_string(),
            token: token.clone(),
            epoch: bus.epoch().to_string(),
            started_at: Utc::now().to_rfc3339(),
        };

        write_daemon_info_atomic(&profile.daemon_file, &info)
            .map_err(|e| owner_unavailable(&format!("写入 daemon.json 失败: {e}")))?;

        let cleaned_ui_secret = owner_ui_secret
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());

        let watchers = Arc::new(Mutex::new(HashMap::new()));
        if !safe_mode && !bus.has_storage_init_error() {
            register_startup_project_watchers(&bus, &watchers);
        }

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let mut sweep_shutdown_rx = shutdown_tx.subscribe();
        let sweep_bus = bus.clone();
        let sweep_task = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(PREVIEW_LEASE_SWEEP_INTERVAL);
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticker.tick() => {
                        let _ = sweep_bus.sweep_expired_preview_proxies(PREVIEW_PROXY_LEASE_TTL).await;
                    }
                    changed = sweep_shutdown_rx.changed() => {
                        if changed.is_err() || *sweep_shutdown_rx.borrow() {
                            break;
                        }
                    }
                }
            }
        });

        let state = OwnerState {
            bus: bus.clone(),
            owner_instance_id,
            daemon_info: info.clone(),
            owner_ui_secret: cleaned_ui_secret,
            safe_mode,
            shutdown_tx: shutdown_tx.clone(),
            shutting_down: Arc::new(AtomicBool::new(false)),
            cancelled_emitted: Arc::new(Mutex::new(HashSet::new())),
            watchers: watchers.clone(),
        };

        let app = build_owner_router(state);
        let task = tokio::spawn(async move {
            let Ok(listener) = TcpListener::from_std(std_listener) else {
                return;
            };
            let _ = axum::serve(listener, app)
                .with_graceful_shutdown(async move {
                    while !*shutdown_rx.borrow() {
                        if shutdown_rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
                .await;
        });

        Ok(OwnerHandle {
            bus,
            info,
            lock_guard: Some(lock_guard),
            daemon_file: profile.daemon_file,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
            sweep_task: Some(sweep_task),
            watchers,
        })
    }
}

fn register_startup_project_watchers(
    bus: &CommandBus,
    watchers: &Arc<Mutex<HashMap<PathBuf, ProjectWatcher>>>,
) {
    let projects = bus.index().list_projects().unwrap_or_default();
    for proj in projects.into_iter().take(MAX_STARTUP_WATCHED_PROJECTS) {
        let root = PathBuf::from(&proj.root_path);
        if root.is_dir() && root.join("wpmmcc.json").is_file() {
            let _ = start_watcher_for_project_dir(bus, watchers, &root, Some(proj.project_id));
        }
    }
}

fn start_watcher_for_project_dir(
    bus: &CommandBus,
    watchers: &Arc<Mutex<HashMap<PathBuf, ProjectWatcher>>>,
    project_dir: &Path,
    project_id_hint: Option<String>,
) -> Result<PathBuf, CommandError> {
    let canon = fs::canonicalize(project_dir).map_err(|e| CommandError {
        code: ErrorCode::ProjectNotFound,
        message: format!("无法监听项目目录 `{}`: {e}", project_dir.display()),
        hint: "请确认项目目录存在。".to_string(),
        retryable: false,
    })?;
    {
        let map = watchers.lock().unwrap_or_else(|e| e.into_inner());
        if map.contains_key(&canon) {
            return Ok(canon);
        }
    }

    let resolved_pid = project_id_hint.or_else(|| {
        fs::read_to_string(canon.join("wpmmcc.json"))
            .ok()
            .and_then(|raw| serde_json::from_str::<wpmmcc_protocol::WpmmccProject>(&raw).ok())
            .map(|p| p.project_id)
    });
    let bus_cb = bus.clone();
    let canon_str = canon.to_string_lossy().to_string();
    let watcher = ProjectWatcher::start(&canon, bus.echo_suppressor(), move |rel_posix| {
        let _ = bus_cb.emit_scoped(
            "fs.changed",
            resolved_pid.as_deref(),
            None,
            None,
            serde_json::json!({
                "project_dir": canon_str,
                "path": rel_posix,
            }),
        );
    })
    .map_err(|e| CommandError {
        code: ErrorCode::InternalError,
        message: format!("启动项目文件监听器失败 `{}`: {e}", canon.display()),
        hint: "请检查系统文件监听配额与目录权限。".to_string(),
        retryable: true,
    })?;

    let mut map = watchers.lock().unwrap_or_else(|e| e.into_inner());
    map.insert(canon.clone(), watcher);
    Ok(canon)
}

fn stop_watcher_for_project_dir(
    watchers: &Arc<Mutex<HashMap<PathBuf, ProjectWatcher>>>,
    project_dir: &Path,
) -> bool {
    let canon = fs::canonicalize(project_dir).unwrap_or_else(|_| project_dir.to_path_buf());
    let mut map = watchers.lock().unwrap_or_else(|e| e.into_inner());
    map.remove(&canon).is_some() || map.remove(project_dir).is_some()
}

fn reconcile_startup_orphans(bus: &CommandBus, current_owner_instance_id: &str, safe_mode: bool) {
    let active = bus.index().list_active_operations().unwrap_or_default();
    if active.is_empty() {
        return;
    }

    let mut crashed_env_project_ids: HashSet<String> = HashSet::new();
    let mut saw_unscoped_crashed_env_op = false;

    if let Ok(mut sys) = System::new() {
        sys.refresh_processes(ProcessesToUpdate::All, true);
        for op in &active {
            if op.owner_instance_id == current_owner_instance_id {
                continue;
            }
            if op.resource_scope == "env" || op.command_id == "env.control" {
                if let Some(ref pid) = op.project_id {
                    crashed_env_project_ids.insert(pid.clone());
                } else {
                    saw_unscoped_crashed_env_op = true;
                }
            }
            let execs = bus
                .index()
                .list_executions_for_operation(&op.operation_id)
                .unwrap_or_default();
            for exec in execs {
                if let Some(pid) = exec.pid {
                    let alive = sys.process(Pid::from_u32(pid)).is_some();
                    if !alive
                        && let Some(w) = record_execution_index_result(bus.index().update_execution(
                            &exec.execution_id,
                            OperationState::Unknown,
                            None,
                            None,
                            None,
                            Some(Utc::now().timestamp_millis()),
                        ))
                    {
                        tracing::warn!(
                            code = %w.code,
                            message = %w.message,
                            "execution history index update failed on startup orphan reconcile"
                        );
                    }
                }
            }
        }
    } else {
        for op in &active {
            if op.owner_instance_id != current_owner_instance_id
                && (op.resource_scope == "env" || op.command_id == "env.control")
            {
                if let Some(ref pid) = op.project_id {
                    crashed_env_project_ids.insert(pid.clone());
                } else {
                    saw_unscoped_crashed_env_op = true;
                }
            }
        }
    }

    // A4: Reclaim crash-orphaned managed service process groups when NOT in --safe-mode.
    let mut cleaned_orphan_services: Vec<String> = Vec::new();
    if !safe_mode && (!crashed_env_project_ids.is_empty() || saw_unscoped_crashed_env_op) {
        let indexed = bus.index().list_projects().unwrap_or_default();
        for proj in indexed {
            if saw_unscoped_crashed_env_op || crashed_env_project_ids.contains(&proj.project_id) {
                let root = Path::new(&proj.root_path);
                if root.is_dir() {
                    let cleaned =
                        wpmmcc_env_providers::process_mgr::cleanup_orphan_services_for_project(root);
                    for svc in cleaned {
                        cleaned_orphan_services.push(format!("{}:{svc}", proj.project_id));
                    }
                }
            }
        }
    }

    let now_ms = Utc::now().timestamp_millis();
    if let Ok(reconciled) = bus
        .index()
        .reconcile_orphaned_operations(current_owner_instance_id, now_ms)
        && (!reconciled.is_empty() || !cleaned_orphan_services.is_empty())
    {
        let _ = bus.emit_scoped(
            "operation.reconciled",
            None,
            None,
            None,
            serde_json::json!({
                "owner_instance_id": current_owner_instance_id,
                "reconciled_operations": reconciled,
                "cleaned_orphan_services": cleaned_orphan_services,
                "safe_mode": safe_mode,
            }),
        );
    }
}

fn build_owner_router(state: OwnerState) -> Router {
    Router::new()
        .route("/health", get(handle_health))
        .route("/v1/handshake", get(handle_handshake))
        .route("/v1/dispatch", post(handle_dispatch))
        .route("/v1/operations", get(handle_list_operations))
        .route(
            "/v1/operations/by-idempotency-key/{key}",
            get(handle_get_operation_by_idempotency_key),
        )
        .route("/v1/operations/{id}", get(handle_get_operation))
        .route("/v1/operations/{id}/wait", get(handle_wait_operation))
        .route("/v1/operations/{id}/cancel", post(handle_cancel_operation))
        .route("/v1/events", get(handle_poll_events))
        .route("/v1/l3/pending", get(handle_l3_pending))
        .route("/v1/l3/approve", post(handle_l3_approve))
        .route("/v1/l3/issue-ticket", post(handle_l3_issue_ticket))
        .route("/v1/projects/run-targets", post(handle_list_run_targets))
        .route(
            "/v1/projects/workspace-services",
            post(handle_list_workspace_services),
        )
        .route("/v1/preview/start", post(handle_preview_start))
        .route("/v1/preview/stop", post(handle_preview_stop))
        .route("/v1/preview/lease", post(handle_preview_lease))
        .route("/v1/preview/telemetry", get(handle_preview_telemetry))
        .route("/v1/watcher/watch", post(handle_watcher_watch))
        .route("/v1/watcher/unwatch", post(handle_watcher_unwatch))
        .route("/v1/owner/shutdown", post(handle_owner_shutdown))
        .route("/notify", post(handle_owner_notify))
        .with_state(state)
}

fn make_handshake(state: &OwnerState) -> ProtocolHandshake {
    let active_operations = state
        .bus
        .index()
        .list_active_operations()
        .map(|v| v.len() as u32)
        .unwrap_or(0);
    let mut capabilities = vec![
        "single_owner_lock".to_string(),
        "operations_tracking".to_string(),
        "idempotency_dedup".to_string(),
        "sqlite_idempotency".to_string(),
        "operation_cancel".to_string(),
        "bounded_wait_dispatch".to_string(),
        "events_cursor_resync".to_string(),
        "ui_secret_separation".to_string(),
        "in_owner_watcher".to_string(),
        "preview_lease_sweep".to_string(),
    ];
    if state.safe_mode {
        capabilities.push("safe_mode".to_string());
    }
    ProtocolHandshake {
        protocol_version: PROTOCOL_VERSION.to_string(),
        min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION.to_string(),
        capabilities,
        owner_instance_id: state.owner_instance_id.clone(),
        epoch: state.bus.epoch().to_string(),
        pid: state.daemon_info.pid,
        profile: state.daemon_info.profile.clone(),
        active_operations,
        safe_mode: state.safe_mode,
    }
}

fn extract_bearer_token(headers: &HeaderMap) -> Option<&str> {
    headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|raw| {
            raw.strip_prefix("Bearer ")
                .or_else(|| raw.strip_prefix("bearer "))
        })
        .map(str::trim)
        .filter(|s| !s.is_empty())
}

fn check_bearer_auth(state: &OwnerState, headers: &HeaderMap) -> Result<(), (StatusCode, Json<CommandError>)> {
    let Some(tok) = extract_bearer_token(headers) else {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "缺少有效的 Owner Bearer 认证凭据".to_string(),
                hint: "请在 Authorization 请求头中携带 daemon.json 中的 Bearer token。".to_string(),
                retryable: false,
            }),
        ));
    };
    if !constant_time_eq(tok, &state.daemon_info.token) {
        return Err((
            StatusCode::UNAUTHORIZED,
            Json(CommandError {
                code: ErrorCode::AuthScopeViolation,
                message: "Owner Bearer 认证凭据无效".to_string(),
                hint: "请重新读取最新 daemon.json 中的 token 后重试。".to_string(),
                retryable: false,
            }),
        ));
    }
    Ok(())
}

fn check_ui_secret(state: &OwnerState, headers: &HeaderMap) -> Result<(), CommandError> {
    let Some(expected) = state
        .owner_ui_secret
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: "当前 runtime owner 未启用内存级 HumanUi 密钥，拒绝高权限 UI 调用".to_string(),
            hint: "请从桌面端重启或切换受托 owner 会话以完成人类 UI 授权。".to_string(),
            retryable: false,
        });
    };
    let Some(provided) = headers
        .get("X-Wpmmcc-Ui-Secret")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: "缺少 X-Wpmmcc-Ui-Secret，拒绝 HumanUi 特权操作".to_string(),
            hint: "CLI 与外部 MCP 禁止冒充桌面端 HumanUi 上下文。".to_string(),
            retryable: false,
        });
    };
    if !constant_time_eq(provided, expected) {
        return Err(CommandError {
            code: ErrorCode::AuthHumanApprovalRequired,
            message: "X-Wpmmcc-Ui-Secret 校验失败，拒绝 HumanUi 特权操作".to_string(),
            hint: "请由合法桌面端进程携带内存密钥发起操作。".to_string(),
            retryable: false,
        });
    }
    Ok(())
}

async fn handle_health(State(state): State<OwnerState>) -> Response {
    if state.shutting_down.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(owner_unavailable("runtime owner 正在关闭，请稍后重试或重新连接")),
        )
            .into_response();
    }
    Json(make_handshake(&state)).into_response()
}

async fn handle_handshake(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Query(query): Query<HandshakeQuery>,
) -> Response {
    if state.shutting_down.load(Ordering::Acquire) {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(owner_unavailable("runtime owner 正在关闭，请稍后重试或重新连接")),
        )
            .into_response();
    }
    let requested_ver = headers
        .get("X-Wpmmcc-Protocol-Version")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| {
            query
                .client_version
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
        });
    if let Some(ver) = requested_ver
        && let Err(err) = validate_protocol_version(ver)
    {
        return (StatusCode::BAD_REQUEST, Json(err)).into_response();
    }
    Json(make_handshake(&state)).into_response()
}

async fn handle_dispatch(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Query(query): Query<DispatchQuery>,
    Json(payload): Json<OwnerDispatchRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }

    let command_id = payload.request.command_id();
    let bounded_wait_ms = query
        .wait_ms
        .or(payload.wait_ms)
        .map(|ms| ms.clamp(1, MAX_BOUNDED_WAIT_MS));

    if state.shutting_down.load(Ordering::Acquire) {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            None,
            owner_unavailable("runtime owner 正在关闭，请稍后重试或重新连接新 owner"),
            ResponseMeta::default(),
        );
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    if let Err(err) = validate_protocol_version(&payload.protocol_version) {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            None,
            err,
            ResponseMeta::default(),
        );
        return (
            StatusCode::BAD_REQUEST,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    let claimed_ui_header = headers
        .get("X-Wpmmcc-Caller")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.trim().eq_ignore_ascii_case("human_ui"));
    if (matches!(payload.caller, CallerContext::HumanUi) || claimed_ui_header)
        && let Err(err) = check_ui_secret(&state, &headers)
    {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            None,
            err,
            ResponseMeta::default(),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    let project_path = payload
        .project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);

    // A-01: Enforce caller authorization & MCP project scope jail BEFORE any idempotency lookup
    // so unauthorized / cross-project / revoked callers NEVER receive cached responses.
    if let Err(err) = state
        .bus
        .precheck_caller_scope_for_owner(&payload.caller, project_path.as_deref(), &payload.request)
    {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            None,
            err,
            ResponseMeta::default(),
        );
        return (
            StatusCode::FORBIDDEN,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    let clean_idem_key = payload
        .idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string);

    let (project_id, env_project_id, resource_scope) = state
        .bus
        .resolve_operation_scope(project_path.as_deref(), &payload.request);

    let operation_id = format!("op_{}", Uuid::new_v4().simple());
    let (caller_kind, caller_id) = caller_audit_identity(&payload.caller);
    let env_inflight_join = is_env_up_or_prepare(&payload.request);
    let needs_request_fingerprint = clean_idem_key.is_some() || env_inflight_join;
    let (request_fingerprint, project_scope_fp) = if needs_request_fingerprint {
        let request_fingerprint = match canonical_request_sha256(&payload.request) {
            Ok(fp) => fp,
            Err(err) => {
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    command_id,
                    project_id,
                    err,
                    ResponseMeta::default(),
                );
                return (
                    StatusCode::INTERNAL_SERVER_ERROR,
                    Json(OwnerDispatchResponse {
                        operation_id: String::new(),
                        state: OperationState::Failed,
                        envelope: env,
                    }),
                )
                    .into_response();
            }
        };
        let project_scope = compute_idempotency_project_scope(
            &payload.request,
            project_path.as_deref(),
            project_id.as_deref(),
        );
        (Some(request_fingerprint), Some(project_scope))
    } else {
        (None, None)
    };
    let idem_binding = if clean_idem_key.is_some() {
        Some(IdempotencyBinding {
            caller_kind: caller_kind.to_string(),
            caller_id: caller_id.clone(),
            command_id: command_id.to_string(),
            project_scope: project_scope_fp.clone().unwrap_or_default(),
            request_fingerprint: request_fingerprint.clone().unwrap_or_default(),
        })
    } else {
        None
    };

    if let (Some(key), Some(binding)) = (clean_idem_key.as_ref(), idem_binding.as_ref())
        && !state.bus.has_storage_init_error()
        && let Ok(Some(existing)) = state.bus.index().get_operation_by_idempotency_key(key)
    {
        if requires_l3_human_approval(&payload.request)
            && !state
                .bus
                .has_valid_staging_lease_for_cli(project_path.as_deref(), &payload.request)
            && matches!(
                payload.caller,
                CallerContext::LocalCli {
                    ref ui_nonce,
                    ..
                } if ui_nonce.as_deref().map(str::trim).filter(|s| !s.is_empty()).is_none()
            )
        {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                command_id,
                project_id,
                CommandError {
                    code: ErrorCode::AuthHumanApprovalRequired,
                    message: format!(
                        "L3 高危指令 `{command_id}` 未携带有效人类审批票据，禁止通过 idempotency_key 重放缓存结果"
                    ),
                    hint: "请经桌面端人类审批并携带 --ui-ticket 执行。".to_string(),
                    retryable: false,
                },
                ResponseMeta::default(),
            );
            return (
                StatusCode::FORBIDDEN,
                Json(OwnerDispatchResponse {
                    operation_id: String::new(),
                    state: OperationState::Failed,
                    envelope: env,
                }),
            )
                .into_response();
        }
        return idempotency_lookup_response(&state, &existing, binding, &project_id, bounded_wait_ms)
            .await;
    }

    // T02: Same project+service+action fingerprint while Up/Prepare is in-flight → join, don't start a second stack.
    if env_inflight_join
        && !state.bus.has_storage_init_error()
        && let (Some(fp), Some(scope)) = (request_fingerprint.as_deref(), project_scope_fp.as_deref())
        && let Ok(Some(existing)) = state
            .bus
            .index()
            .find_active_operation_by_fingerprint(command_id, scope, fp)
    {
        return in_flight_env_join_response(
            &state,
            &existing,
            command_id,
            &project_id,
            bounded_wait_ms,
        )
        .await;
    }

    let now_ms = Utc::now().timestamp_millis();
    let persist_op = !state.bus.has_storage_init_error();
    let op_rec = OperationRecord {
        operation_id: operation_id.clone(),
        idempotency_key: clean_idem_key.clone(),
        owner_instance_id: state.owner_instance_id.clone(),
        caller_kind: caller_kind.to_string(),
        caller_id,
        command_id: command_id.to_string(),
        project_id: project_id.clone(),
        env_project_id: env_project_id.clone(),
        resource_scope: resource_scope.clone(),
        state: OperationState::Queued,
        result_json: None,
        error: None,
        created_at_ms: now_ms,
        updated_at_ms: now_ms,
        project_scope: project_scope_fp.clone(),
        request_fingerprint: request_fingerprint.clone(),
    };

    // N-04 / E-02: Atomically commit operation record + (project_scope, request_fingerprint) inside control.sqlite.
    if persist_op && let Err(err) = state.bus.index().insert_operation(&op_rec) {
        if let (Some(key), Some(binding)) = (clean_idem_key.as_ref(), idem_binding.as_ref())
            && let Ok(Some(existing)) = state.bus.index().get_operation_by_idempotency_key(key)
        {
            return idempotency_lookup_response(
                &state,
                &existing,
                binding,
                &project_id,
                bounded_wait_ms,
            )
            .await;
        }
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            project_id,
            CommandError {
                code: ErrorCode::InternalError,
                message: format!("持久化操作记录失败: {err}"),
                hint: "请检查 control.sqlite 写入权限后重试。".to_string(),
                retryable: true,
            },
            ResponseMeta::default(),
        );
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(OwnerDispatchResponse {
                operation_id,
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    let is_pure_read = payload.request.permission_level() == PermissionLevel::L0Read
        && payload.request.descriptor().idempotency_mode == IdempotencyMode::PureRead;
    let is_manage_op = matches!(payload.request, CommandRequest::ManageOperation { .. });
    let project_exclusive = matches!(command_id, "vcs.checkpoint.restore" | "project.delete");
    let project_drain_key = match &payload.request {
        CommandRequest::ProjectDelete { project_id, .. } => project_id.trim().to_string(),
        _ => project_id.clone().unwrap_or_else(|| canonical_project_scope(project_path.as_deref())),
    };

    // Restore and delete are exclusive across the main environment and its worktrees.
    let exclusive_project_guard = if project_exclusive {
        let proj_rw = state.bus.acquire_project_drain_lock(&project_drain_key).await;
        match proj_rw.try_write_owned() {
            Ok(guard) => Some(guard),
            Err(_) => {
                let busy_err = CommandError {
                    code: ErrorCode::ResourceBusy,
                    message: format!(
                        "项目 `{project_drain_key}` 当前存在运行中的其他操作，无法执行 {command_id}"
                    ),
                    hint: "请等待或取消该项目当前活跃操作后重试。".to_string(),
                    retryable: true,
                };
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    command_id,
                    project_id.clone(),
                    busy_err.clone(),
                    ResponseMeta::default(),
                );
                if persist_op {
                    let env_json = serde_json::to_value(&env).ok();
                    let _ = state.bus.index().update_operation_state(
                        &operation_id,
                        OperationState::Failed,
                        env_json.as_ref(),
                        Some(&busy_err),
                        Utc::now().timestamp_millis(),
                    );
                    if clean_idem_key.is_some() {
                        let _ = state.bus.index().release_idempotency_key(&operation_id);
                    }
                }
                let mut resp = (
                    StatusCode::CONFLICT,
                    Json(OwnerDispatchResponse {
                        operation_id: operation_id.clone(),
                        state: OperationState::Failed,
                        envelope: env,
                    }),
                )
                    .into_response();
                if let Ok(hv) = HeaderValue::from_str(&operation_id) {
                    resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
                }
                return resp;
            }
        }
    } else {
        None
    };

    let cancel_rx = state.bus.register_cancellation(&operation_id);
    let _op_notifier = state.bus.register_operation_notifier(&operation_id);

    let (done_tx, done_rx) =
        tokio::sync::oneshot::channel::<(OperationState, CommandEnvelope<serde_json::Value>)>();

    let bg_state = state.clone();
    let bg_operation_id = operation_id.clone();
    let bg_clean_idem_key = clean_idem_key.clone();
    let bg_project_id = project_id.clone();
    let bg_env_project_id = env_project_id.clone();
    let bg_resource_scope = resource_scope.clone();
    let bg_caller = payload.caller;
    let bg_request = payload.request;
    let bg_project_path = project_path;
    let bg_command_id = command_id;

    tokio::spawn(async move {
        let mut cancel_rx = cancel_rx;
        let _exclusive_guard = exclusive_project_guard;

        let (_proj_read_guard, _write_guard) = if is_pure_read || is_manage_op || project_exclusive
        {
            (None, None)
        } else {
            let proj_rw = bg_state
                .bus
                .acquire_project_drain_lock(&project_drain_key)
                .await;
            let read_acquired = tokio::select! {
                g = proj_rw.read_owned() => Some(g),
                _ = async {
                    while !*cancel_rx.borrow() {
                        if cancel_rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => None,
            };
            if read_acquired.is_none() {
                let res = finish_cancelled_before_start(
                    &bg_state,
                    &bg_operation_id,
                    bg_command_id,
                    &bg_project_id,
                    &bg_env_project_id,
                    persist_op,
                    "操作在等待项目排空锁期间被取消",
                );
                let _ = done_tx.send(res);
                return;
            }

            let lock_key = format!(
                "{}:{bg_resource_scope}",
                bg_env_project_id
                    .as_deref()
                    .or(bg_project_id.as_deref())
                    .unwrap_or("global")
            );
            let mutex = bg_state.bus.acquire_resource_lock(&lock_key).await;
            let acquired = tokio::select! {
                g = mutex.lock_owned() => Some(g),
                _ = async {
                    while !*cancel_rx.borrow() {
                        if cancel_rx.changed().await.is_err() {
                            std::future::pending::<()>().await;
                        }
                    }
                } => None,
            };
            if acquired.is_none() {
                let res = finish_cancelled_before_start(
                    &bg_state,
                    &bg_operation_id,
                    bg_command_id,
                    &bg_project_id,
                    &bg_env_project_id,
                    persist_op,
                    "操作在排队等待资源锁期间被取消",
                );
                let _ = done_tx.send(res);
                return;
            }
            (read_acquired, acquired)
        };

        let cancelled_before_run = {
            let mut cancelled_set = bg_state
                .cancelled_emitted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let db_cancelled = if persist_op {
                bg_state
                    .bus
                    .index()
                    .get_operation(&bg_operation_id)
                    .ok()
                    .flatten()
                    .is_some_and(|o| o.state == OperationState::Cancelled)
            } else {
                false
            };
            let is_cancelled =
                *cancel_rx.borrow() || db_cancelled || cancelled_set.contains(&bg_operation_id);
            if is_cancelled {
                Some(cancelled_set.insert(bg_operation_id.clone()) && !db_cancelled)
            } else {
                if persist_op {
                    let _ = bg_state.bus.index().update_operation_state(
                        &bg_operation_id,
                        OperationState::Running,
                        None,
                        None,
                        Utc::now().timestamp_millis(),
                    );
                }
                None
            }
        };
        if let Some(should_emit_cancel) = cancelled_before_run {
            bg_state.bus.unregister_cancellation(&bg_operation_id);
            let cancel_err = CommandError {
                code: ErrorCode::InternalError,
                message: "操作已被取消".to_string(),
                hint: "如需执行请重新发起指令。".to_string(),
                retryable: false,
            };
            let env = CommandEnvelope::<serde_json::Value>::failure(
                bg_command_id,
                bg_project_id.clone(),
                cancel_err.clone(),
                ResponseMeta::default(),
            );
            if persist_op {
                let env_json = serde_json::to_value(&env).ok();
                let _ = bg_state.bus.index().update_operation_state(
                    &bg_operation_id,
                    OperationState::Cancelled,
                    env_json.as_ref(),
                    Some(&cancel_err),
                    Utc::now().timestamp_millis(),
                );
            }
            if should_emit_cancel {
                let _ = bg_state.bus.emit_scoped(
                    "operation.cancelled",
                    bg_project_id.as_deref(),
                    bg_env_project_id.as_deref(),
                    Some(&bg_operation_id),
                    serde_json::json!({ "command_id": bg_command_id }),
                );
            }
            bg_state.bus.finish_operation_notifier(&bg_operation_id);
            let _ = done_tx.send((OperationState::Cancelled, env));
            return;
        }

        if !is_pure_read && !is_manage_op {
            let _ = bg_state.bus.emit_scoped(
                "operation.started",
                bg_project_id.as_deref(),
                bg_env_project_id.as_deref(),
                Some(&bg_operation_id),
                serde_json::json!({ "command_id": bg_command_id }),
            );
        }

        // K22: Release the watcher only after taking exclusive ownership of the project.
        if let CommandRequest::ProjectDelete { project_id, purge_files: true, .. } = &bg_request
            && let Ok(Some(project)) = bg_state.bus.index().get_project(project_id.trim())
        {
            stop_watcher_for_project_dir(&bg_state.watchers, Path::new(&project.root_path));
        }
        let mut env = bg_state
            .bus
            .dispatch_with_cancel(
                &bg_caller,
                bg_project_path.as_deref(),
                bg_request,
                Some(&bg_operation_id),
                Some(cancel_rx.clone()),
            )
            .await;

        bg_state.bus.unregister_cancellation(&bg_operation_id);
        let (final_state, should_emit_event) = {
            let mut cancelled_set = bg_state
                .cancelled_emitted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let db_cancelled = if persist_op {
                bg_state
                    .bus
                    .index()
                    .get_operation(&bg_operation_id)
                    .ok()
                    .flatten()
                    .is_some_and(|o| o.state == OperationState::Cancelled)
            } else {
                false
            };
            let was_cancelled =
                *cancel_rx.borrow() || db_cancelled || cancelled_set.contains(&bg_operation_id);
            if was_cancelled && env.ok {
                env = CommandEnvelope::failure(
                    bg_command_id,
                    env.project_id.clone(),
                    CommandError {
                        code: ErrorCode::InternalError,
                        message: "操作已被取消".to_string(),
                        hint: "操作已中止。".to_string(),
                        retryable: false,
                    },
                    env.meta,
                );
            }

            // T02: Engine/Owner unavailable mid-flight → Unknown (blocked, retryable), never claim success.
            let final_state = if was_cancelled {
                OperationState::Cancelled
            } else if env.ok {
                OperationState::Succeeded
            } else if env
                .error
                .as_ref()
                .is_some_and(is_engine_unknown_blocked_error)
            {
                OperationState::Unknown
            } else {
                OperationState::Failed
            };

            if persist_op {
                let env_json = serde_json::to_value(&env).ok();
                let _ = bg_state.bus.index().update_operation_state(
                    &bg_operation_id,
                    final_state,
                    env_json.as_ref(),
                    env.error.as_ref(),
                    Utc::now().timestamp_millis(),
                );
                // G03: Release idempotency_key ONLY on explicit zero-side-effect errors (NEVER on InternalError!).
                if final_state == OperationState::Failed
                    && bg_clean_idem_key.is_some()
                    && env
                        .error
                        .as_ref()
                        .is_some_and(|e| is_zero_side_effect_error_code(e.code))
                {
                    let _ = bg_state
                        .bus
                        .index()
                        .release_idempotency_key(&bg_operation_id);
                }
            }

            let should_emit = if final_state == OperationState::Cancelled {
                cancelled_set.insert(bg_operation_id.clone()) && !db_cancelled
            } else {
                true
            };
            (final_state, should_emit)
        };

        if should_emit_event
            && ((!is_pure_read && !is_manage_op) || final_state == OperationState::Cancelled)
        {
            let evt_name = match final_state {
                OperationState::Cancelled => "operation.cancelled",
                OperationState::Succeeded => "operation.completed",
                OperationState::Unknown => "operation.unknown",
                _ => "operation.failed",
            };
            let _ = bg_state.bus.emit_scoped(
                evt_name,
                env.project_id.as_deref().or(bg_project_id.as_deref()),
                bg_env_project_id.as_deref(),
                Some(&bg_operation_id),
                serde_json::json!({
                    "command_id": bg_command_id,
                    "ok": env.ok,
                    "state": final_state,
                }),
            );
        }

        bg_state.bus.finish_operation_notifier(&bg_operation_id);
        let _ = done_tx.send((final_state, env));
    });

    if let Some(wait_ms) = bounded_wait_ms {
        match tokio::time::timeout(Duration::from_millis(wait_ms as u64), done_rx).await {
            Ok(Ok((final_state, env))) => {
                let mut resp = Json(OwnerDispatchResponse {
                    operation_id: operation_id.clone(),
                    state: final_state,
                    envelope: env,
                })
                .into_response();
                if let Ok(hv) = HeaderValue::from_str(&operation_id) {
                    resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
                }
                resp
            }
            Ok(Err(_)) => {
                let op_now = state
                    .bus
                    .index()
                    .get_operation(&operation_id)
                    .ok()
                    .flatten();
                let (st, env) = match op_now {
                    Some(op) => (op.state, reconstruct_envelope_from_operation(&op)),
                    None => (
                        OperationState::Failed,
                        CommandEnvelope::failure(
                            command_id,
                            project_id,
                            CommandError {
                                code: ErrorCode::InternalError,
                                message: "后台执行任务异常中断".to_string(),
                                hint: "请重试该操作。".to_string(),
                                retryable: true,
                            },
                            ResponseMeta::default(),
                        ),
                    ),
                };
                let mut resp = Json(OwnerDispatchResponse {
                    operation_id: operation_id.clone(),
                    state: st,
                    envelope: env,
                })
                .into_response();
                if let Ok(hv) = HeaderValue::from_str(&operation_id) {
                    resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
                }
                resp
            }
            Err(_elapsed) => {
                let current_state = state
                    .bus
                    .index()
                    .get_operation(&operation_id)
                    .ok()
                    .flatten()
                    .map(|o| o.state)
                    .unwrap_or(OperationState::Running);
                let mut resp = (
                    StatusCode::ACCEPTED,
                    Json(OwnerPendingResponse {
                        pending: true,
                        operation_id: operation_id.clone(),
                        state: current_state,
                        idempotency_key: clean_idem_key,
                        command_id: command_id.to_string(),
                    }),
                )
                    .into_response();
                if let Ok(hv) = HeaderValue::from_str(&operation_id) {
                    resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
                }
                resp
            }
        }
    } else {
        match done_rx.await {
            Ok((final_state, env)) => {
                let mut resp = Json(OwnerDispatchResponse {
                    operation_id: operation_id.clone(),
                    state: final_state,
                    envelope: env,
                })
                .into_response();
                if let Ok(hv) = HeaderValue::from_str(&operation_id) {
                    resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
                }
                resp
            }
            Err(_) => {
                let env = CommandEnvelope::<serde_json::Value>::failure(
                    command_id,
                    project_id,
                    CommandError {
                        code: ErrorCode::InternalError,
                        message: "后台执行任务异常中断".to_string(),
                        hint: "请重试该操作。".to_string(),
                        retryable: true,
                    },
                    ResponseMeta::default(),
                );
                Json(OwnerDispatchResponse {
                    operation_id,
                    state: OperationState::Failed,
                    envelope: env,
                })
                .into_response()
            }
        }
    }
}

fn finish_cancelled_before_start(
    state: &OwnerState,
    operation_id: &str,
    command_id: &str,
    project_id: &Option<String>,
    env_project_id: &Option<String>,
    persist_op: bool,
    msg: &str,
) -> (OperationState, CommandEnvelope<serde_json::Value>) {
    state.bus.unregister_cancellation(operation_id);
    let cancel_err = CommandError {
        code: ErrorCode::InternalError,
        message: msg.to_string(),
        hint: "如需执行请重新发起指令。".to_string(),
        retryable: false,
    };
    let env = CommandEnvelope::<serde_json::Value>::failure(
        command_id,
        project_id.clone(),
        cancel_err.clone(),
        ResponseMeta::default(),
    );
    let should_emit_cancel = {
        let mut cancelled_set = state
            .cancelled_emitted
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let already_terminal = if persist_op {
            state
                .bus
                .index()
                .get_operation(operation_id)
                .ok()
                .flatten()
                .is_some_and(|o| o.state.is_terminal())
        } else {
            false
        };
        if persist_op && !already_terminal {
            let env_json = serde_json::to_value(&env).ok();
            let _ = state.bus.index().update_operation_state(
                operation_id,
                OperationState::Cancelled,
                env_json.as_ref(),
                Some(&cancel_err),
                Utc::now().timestamp_millis(),
            );
        }
        cancelled_set.insert(operation_id.to_string()) && !already_terminal
    };
    if should_emit_cancel {
        let _ = state.bus.emit_scoped(
            "operation.cancelled",
            project_id.as_deref(),
            env_project_id.as_deref(),
            Some(operation_id),
            serde_json::json!({ "command_id": command_id }),
        );
    }
    state.bus.finish_operation_notifier(operation_id);
    (OperationState::Cancelled, env)
}

async fn wait_for_operation_record(
    state: &OwnerState,
    operation_id: &str,
    wait_ms: u32,
) -> Option<OperationRecord> {
    let clamped = wait_ms.clamp(1, MAX_BOUNDED_WAIT_MS);
    let deadline = tokio::time::Instant::now() + Duration::from_millis(clamped as u64);
    loop {
        let op = state.bus.index().get_operation(operation_id).ok().flatten()?;
        if op.state.is_terminal() {
            return Some(op);
        }
        let now = tokio::time::Instant::now();
        if now >= deadline {
            return Some(op);
        }
        let remaining = deadline.saturating_duration_since(now);
        let step = remaining.min(Duration::from_millis(100));
        if let Some(notify) = state.bus.get_operation_notifier(operation_id) {
            let _ = tokio::time::timeout(step, notify.notified()).await;
        } else {
            tokio::time::sleep(step).await;
        }
    }
}

async fn join_existing_operation_response(
    state: &OwnerState,
    existing: &OperationRecord,
    bounded_wait_ms: Option<u32>,
) -> Response {
    let current = if !existing.state.is_terminal()
        && let Some(wait_ms) = bounded_wait_ms
    {
        wait_for_operation_record(state, &existing.operation_id, wait_ms)
            .await
            .unwrap_or_else(|| existing.clone())
    } else {
        existing.clone()
    };

    if !current.state.is_terminal() && bounded_wait_ms.is_some() {
        let mut resp = (
            StatusCode::ACCEPTED,
            Json(OwnerPendingResponse {
                pending: true,
                operation_id: current.operation_id.clone(),
                state: current.state,
                idempotency_key: current.idempotency_key.clone(),
                command_id: current.command_id.clone(),
            }),
        )
            .into_response();
        if let Ok(hv) = HeaderValue::from_str(&current.operation_id) {
            resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
        }
        return resp;
    }

    let envelope = reconstruct_envelope_from_operation(&current);
    let mut resp = Json(OwnerDispatchResponse {
        operation_id: current.operation_id.clone(),
        state: current.state,
        envelope,
    })
    .into_response();
    if let Ok(hv) = HeaderValue::from_str(&current.operation_id) {
        resp.headers_mut().insert("X-Wpmmcc-Operation-Id", hv);
    }
    resp
}

async fn in_flight_env_join_response(
    state: &OwnerState,
    existing: &OperationRecord,
    command_id: &str,
    project_id: &Option<String>,
    bounded_wait_ms: Option<u32>,
) -> Response {
    if existing.command_id != command_id {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            command_id,
            project_id.clone(),
            CommandError {
                code: ErrorCode::InternalError,
                message: format!(
                    "in-flight join 命中了非 `{command_id}` 操作 `{}`",
                    existing.command_id
                ),
                hint: "请通过 manage_operation 查询原操作状态后重试。".to_string(),
                retryable: true,
            },
            ResponseMeta::default(),
        );
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }
    join_existing_operation_response(state, existing, bounded_wait_ms).await
}

async fn idempotency_lookup_response(
    state: &OwnerState,
    existing: &OperationRecord,
    expected: &IdempotencyBinding,
    project_id: &Option<String>,
    bounded_wait_ms: Option<u32>,
) -> Response {
    // N-04 / E-02: Verify scope & fingerprint strictly against the atomic control.sqlite record.
    let scope_matches = existing.caller_kind == expected.caller_kind
        && existing.caller_id == expected.caller_id
        && existing.command_id == expected.command_id
        && existing.project_scope.as_deref() == Some(expected.project_scope.as_str())
        && existing.request_fingerprint.as_deref() == Some(expected.request_fingerprint.as_str());
    if !scope_matches {
        let env = CommandEnvelope::<serde_json::Value>::failure(
            &expected.command_id,
            project_id.clone(),
            CommandError {
                code: ErrorCode::ValidationFailed,
                message: format!(
                    "idempotency_key `{}` 已被其他调用方/会话/命令/项目作用域或不同请求参数使用 (existing: caller={}:{}, command={}, project={:?}; current: caller={}:{}, command={}, project={:?})",
                    existing.idempotency_key.as_deref().unwrap_or(""),
                    existing.caller_kind,
                    existing.caller_id,
                    existing.command_id,
                    existing.project_id,
                    expected.caller_kind,
                    expected.caller_id,
                    expected.command_id,
                    project_id,
                ),
                hint: "请为不同的 caller_kind、caller_id、command_id、project_scope 或请求参数生成新的 idempotency_key。"
                    .to_string(),
                retryable: false,
            },
            ResponseMeta::default(),
        );
        return (
            StatusCode::CONFLICT,
            Json(OwnerDispatchResponse {
                operation_id: String::new(),
                state: OperationState::Failed,
                envelope: env,
            }),
        )
            .into_response();
    }

    join_existing_operation_response(state, existing, bounded_wait_ms).await
}

/// Reconstruct a command envelope from a persisted operation (CLI/MCP A6 wait path).
pub fn reconstruct_envelope_from_operation(
    op: &OperationRecord,
) -> CommandEnvelope<serde_json::Value> {
    if !op.state.is_terminal() {
        return CommandEnvelope::failure(
            &op.command_id,
            op.project_id.clone(),
            CommandError {
                code: ErrorCode::ResourceBusy,
                message: format!(
                    "操作 `{}` 仍在执行中 (operation_id={}, state={})",
                    op.command_id,
                    op.operation_id,
                    op.state.as_str()
                ),
                hint: "可通过 /v1/operations/{id} 查询最终结果。".to_string(),
                retryable: true,
            },
            ResponseMeta::default(),
        );
    }

    if let Some(ref val) = op.result_json
        && let Ok(env) = serde_json::from_value::<CommandEnvelope<serde_json::Value>>(val.clone())
    {
        return env;
    }

    if op.state == OperationState::Succeeded {
        CommandEnvelope::success(
            &op.command_id,
            op.project_id.clone(),
            op.result_json.clone().unwrap_or(serde_json::Value::Null),
            vec![],
            ResponseMeta::default(),
        )
    } else {
        CommandEnvelope::failure(
            &op.command_id,
            op.project_id.clone(),
            op.error.clone().unwrap_or_else(|| CommandError {
                code: ErrorCode::InternalError,
                message: format!("操作 `{}` 终止于状态 {}", op.command_id, op.state.as_str()),
                hint: "请查询操作详情。".to_string(),
                retryable: false,
            }),
            ResponseMeta::default(),
        )
    }
}

async fn handle_list_operations(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Query(query): Query<OperationsQuery>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let list = if query.active_only.unwrap_or(false) {
        let mut ops = state
            .bus
            .index()
            .list_active_operations()
            .unwrap_or_default();
        if let Some(pid) = query.project_id.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            ops.retain(|o| o.project_id.as_deref() == Some(pid));
        }
        ops
    } else {
        state
            .bus
            .index()
            .list_operations(query.project_id.as_deref(), 200)
            .unwrap_or_default()
    };
    Json(list).into_response()
}

async fn handle_get_operation(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    match state.bus.index().get_operation(&id) {
        Ok(Some(op)) => Json(op).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(CommandError {
                code: ErrorCode::ProjectNotFound,
                message: format!("操作 `{id}` 不存在"),
                hint: "请确认 operation_id 是否正确。".to_string(),
                retryable: false,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CommandError {
                code: ErrorCode::InternalError,
                message: format!("查询操作失败: {e}"),
                hint: "请重试。".to_string(),
                retryable: true,
            }),
        )
            .into_response(),
    }
}

/// F-06: Direct lookup of an operation by its `idempotency_key` (bypassing the 200-row list cap).
async fn handle_get_operation_by_idempotency_key(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    AxumPath(key): AxumPath<String>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let clean = key.trim();
    if clean.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommandError {
                code: ErrorCode::InvalidParams,
                message: "idempotency_key 不能为空".to_string(),
                hint: "请传入非空 idempotency_key。".to_string(),
                retryable: false,
            }),
        )
            .into_response();
    }
    match state.bus.index().get_operation_by_idempotency_key(clean) {
        Ok(Some(op)) => Json(op).into_response(),
        Ok(None) => (
            StatusCode::NOT_FOUND,
            Json(CommandError {
                code: ErrorCode::ProjectNotFound,
                message: format!("未找到幂等键 `{clean}` 对应的操作记录"),
                hint: "请确认 idempotency_key 是否已派发或已被零副作用失败释放。".to_string(),
                retryable: false,
            }),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(CommandError {
                code: ErrorCode::InternalError,
                message: format!("按幂等键查询操作失败: {e}"),
                hint: "请重试。".to_string(),
                retryable: true,
            }),
        )
            .into_response(),
    }
}

/// A6: Long-poll until an operation reaches a terminal state or `wait_ms` (<= 45s) elapses.
async fn handle_wait_operation(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
    Query(query): Query<WaitOperationQuery>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let wait_ms = query.wait_ms.unwrap_or(30_000).clamp(1, MAX_BOUNDED_WAIT_MS);
    match wait_for_operation_record(&state, &id, wait_ms).await {
        Some(op) => {
            let completed = op.state.is_terminal();
            Json(OwnerWaitResponse {
                operation: op,
                completed,
            })
            .into_response()
        }
        None => (
            StatusCode::NOT_FOUND,
            Json(CommandError {
                code: ErrorCode::ProjectNotFound,
                message: format!("操作 `{id}` 不存在"),
                hint: "请确认 operation_id 是否正确。".to_string(),
                retryable: false,
            }),
        )
            .into_response(),
    }
}

async fn handle_cancel_operation(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    AxumPath(id): AxumPath<String>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let op = match state.bus.index().get_operation(&id) {
        Ok(Some(op)) => op,
        Ok(None) => {
            return (
                StatusCode::NOT_FOUND,
                Json(CommandError {
                    code: ErrorCode::ProjectNotFound,
                    message: format!("操作 `{id}` 不存在"),
                    hint: "请确认 operation_id 是否正确。".to_string(),
                    retryable: false,
                }),
            )
                .into_response();
        }
        Err(e) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(CommandError {
                    code: ErrorCode::InternalError,
                    message: format!("查询操作失败: {e}"),
                    hint: "请重试。".to_string(),
                    retryable: true,
                }),
            )
                .into_response();
        }
    };

    if !op.state.is_terminal() {
        let _ = state.bus.trigger_cancellation(&id);
        let now_ms = Utc::now().timestamp_millis();
        let execs = state
            .bus
            .index()
            .list_executions_for_operation(&id)
            .unwrap_or_default();
        for exec in execs {
            if !exec.state.is_terminal() {
                if let Some(pid) = exec.pid {
                    let _ =
                        wpmmcc_env_providers::process_mgr::kill_process_group_force(pid).await;
                }
                if let Some(w) = record_execution_index_result(state.bus.index().update_execution(
                    &exec.execution_id,
                    OperationState::Cancelled,
                    None,
                    None,
                    None,
                    Some(now_ms),
                )) {
                    tracing::warn!(
                        code = %w.code,
                        message = %w.message,
                        "execution history index update failed on owner cancel"
                    );
                }
            }
        }
        let should_emit_cancel = {
            let mut cancelled_set = state
                .cancelled_emitted
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            let latest = state
                .bus
                .index()
                .get_operation(&id)
                .ok()
                .flatten()
                .unwrap_or_else(|| op.clone());
            if latest.state.is_terminal() {
                false
            } else {
                let cancel_err = CommandError {
                    code: ErrorCode::InternalError,
                    message: "操作已被取消".to_string(),
                    hint: "操作已收到取消请求并终止关联进程组。".to_string(),
                    retryable: false,
                };
                if let Err(e) = state.bus.index().update_operation_state(
                    &id,
                    OperationState::Cancelled,
                    latest.result_json.as_ref(),
                    Some(&cancel_err),
                    now_ms,
                ) {
                    tracing::warn!(
                        error = %e,
                        operation_id = %id,
                        "operation index update failed on owner cancel"
                    );
                }
                cancelled_set.insert(id.clone())
            }
        };
        if should_emit_cancel {
            let _ = state.bus.emit_scoped(
                "operation.cancelled",
                op.project_id.as_deref(),
                op.env_project_id.as_deref(),
                Some(&id),
                serde_json::json!({ "command_id": op.command_id }),
            );
        }
        state.bus.finish_operation_notifier(&id);
    }

    let updated = state
        .bus
        .index()
        .get_operation(&id)
        .ok()
        .flatten()
        .unwrap_or(op);
    Json(updated).into_response()
}

async fn handle_poll_events(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Query(query): Query<EventsQuery>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    Json(
        state
            .bus
            .poll_events(query.since_seq, query.epoch.as_deref()),
    )
    .into_response()
}

async fn handle_l3_pending(State(state): State<OwnerState>, headers: HeaderMap) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    match state.bus.list_pending_l3_requests() {
        Ok(list) => Json(list).into_response(),
        Err(err) => (StatusCode::INTERNAL_SERVER_ERROR, Json(err)).into_response(),
    }
}

async fn handle_l3_approve(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<L3ApproveRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    if let Err(err) = check_ui_secret(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(err)).into_response();
    }
    match state
        .bus
        .approve_pending_l3_request(&CallerContext::HumanUi, &req.request_id, req.ttl_secs.unwrap_or(120))
    {
        Ok(ticket) => Json(serde_json::json!({ "ticket": ticket })).into_response(),
        Err(err) => {
            let status = if err.message.contains("不存在") {
                StatusCode::NOT_FOUND
            } else if err.code == ErrorCode::AuthHumanApprovalRequired {
                StatusCode::FORBIDDEN
            } else {
                StatusCode::BAD_REQUEST
            };
            (status, Json(err)).into_response()
        }
    }
}

async fn handle_l3_issue_ticket(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<L3IssueTicketRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    if let Err(err) = check_ui_secret(&state, &headers) {
        return (StatusCode::FORBIDDEN, Json(err)).into_response();
    }
    let project_path = req
        .project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    match state.bus.issue_l3_ui_ticket_for_caller(
        &CallerContext::HumanUi,
        project_path.as_deref(),
        &req.request,
        req.ttl_secs.unwrap_or(120),
    ) {
        Ok(ticket) => Json(serde_json::json!({ "ticket": ticket })).into_response(),
        Err(err) => (StatusCode::BAD_REQUEST, Json(err)).into_response(),
    }
}

async fn handle_list_run_targets(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<ProjectDirRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    Json(state.bus.list_run_targets_for_project(&req.project_dir)).into_response()
}

async fn handle_list_workspace_services(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<ProjectDirRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    Json(
        state
            .bus
            .list_workspace_services_for_project(&req.project_dir),
    )
    .into_response()
}

async fn handle_preview_start(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<PreviewStartRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let info = state
        .bus
        .start_service_preview_proxy(&req.service_id, req.upstream_url, req.project_dir.as_deref())
        .await;
    Json(info).into_response()
}

async fn handle_preview_stop(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<PreviewStopRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let info = state
        .bus
        .stop_service_preview_proxy(&req.service_id, req.project_dir.as_deref())
        .await;
    Json(info).into_response()
}

async fn handle_preview_telemetry(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Query(query): Query<PreviewTelemetryQuery>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let events = state
        .bus
        .get_service_preview_telemetry(&query.service_id, query.project_dir.as_deref())
        .await;
    Json(events).into_response()
}

/// B6: Renew the scoped lease of an active `preview-proxy` instance.
async fn handle_preview_lease(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<PreviewLeaseRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let renewed = state
        .bus
        .touch_service_preview_lease(&req.service_id, req.project_dir.as_deref())
        .await;
    Json(serde_json::json!({
        "ok": true,
        "renewed": renewed,
        "service_id": req.service_id,
    }))
    .into_response()
}

/// K22: Register a project directory with the in-owner echo-suppressed file watcher.
async fn handle_watcher_watch(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<ProjectDirRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let dir = req.project_dir.trim();
    if dir.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            Json(CommandError {
                code: ErrorCode::InvalidParams,
                message: "project_dir 不能为空".to_string(),
                hint: "请提供需要监听的项目根目录路径。".to_string(),
                retryable: false,
            }),
        )
            .into_response();
    }
    match start_watcher_for_project_dir(&state.bus, &state.watchers, Path::new(dir), None) {
        Ok(canon) => Json(serde_json::json!({
            "ok": true,
            "watching": true,
            "project_dir": canon.to_string_lossy(),
        }))
        .into_response(),
        Err(err) => {
            let status = if err.code == ErrorCode::ProjectNotFound {
                StatusCode::NOT_FOUND
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (status, Json(err)).into_response()
        }
    }
}

/// K22: Stop watching a project directory in the owner daemon.
async fn handle_watcher_unwatch(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(req): Json<ProjectDirRequest>,
) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    let removed = stop_watcher_for_project_dir(&state.watchers, Path::new(req.project_dir.trim()));
    Json(serde_json::json!({
        "ok": true,
        "removed": removed,
    }))
    .into_response()
}

async fn handle_owner_shutdown(State(state): State<OwnerState>, headers: HeaderMap) -> Response {
    if let Err(err) = check_bearer_auth(&state, &headers) {
        return err.into_response();
    }
    if state.bus.orchestrator.has_live_native_services().await {
        return (
            StatusCode::CONFLICT,
            Json(CommandError {
                code: ErrorCode::ResourceBusy,
                message: "当前仍有运行中的原生服务，拒绝关闭 runtime owner".into(),
                hint: "请先显式停服，再关闭或更换 Owner。".into(),
                retryable: true,
            }),
        )
            .into_response();
    }
    let active = match state.bus.index().list_active_operations() {
        Ok(active) => active,
        Err(_) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(owner_unavailable("无法确认 runtime owner 是否空闲")),
            )
                .into_response();
        }
    };
    if !active.is_empty() {
        return (
            StatusCode::CONFLICT,
            Json(CommandError {
                code: ErrorCode::ResourceBusy,
                message: format!(
                    "当前仍有 {} 个运行中的操作，拒绝关闭 runtime owner",
                    active.len()
                ),
                hint: "请等待操作完成或先取消操作后再执行关闭。".to_string(),
                retryable: true,
            }),
        )
            .into_response();
    }

    let already_shutting_down = state.shutting_down.swap(true, Ordering::AcqRel);
    let daemon_file = state.bus.profile.daemon_file.clone();
    let pid = state.daemon_info.pid;
    let instance_id = state.daemon_info.instance_id.clone();

    cleanup_daemon_file_matching(&daemon_file, pid, Some(&instance_id));

    if !already_shutting_down {
        let bus = state.bus.clone();
        let shutdown_tx = state.shutdown_tx.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(25)).await;
            bus.shutdown_managed_services().await;
            cleanup_daemon_file_matching(&daemon_file, pid, Some(&instance_id));
            let _ = shutdown_tx.send(true);
        });
    }

    let mut resp = Json(serde_json::json!({ "ok": true, "shutting_down": true })).into_response();
    resp.headers_mut().insert(
        axum::http::header::CONNECTION,
        HeaderValue::from_static("close"),
    );
    resp
}

async fn handle_owner_notify(
    State(state): State<OwnerState>,
    headers: HeaderMap,
    Json(evt): Json<BusEvent>,
) -> StatusCode {
    let token_opt = headers
        .get("X-Wpmmcc-Token")
        .and_then(|v| v.to_str().ok())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .or_else(|| extract_bearer_token(&headers));
    let Some(tok) = token_opt else {
        return StatusCode::UNAUTHORIZED;
    };
    if !constant_time_eq(tok, &state.daemon_info.token) {
        return StatusCode::UNAUTHORIZED;
    }
    let _ = state.bus.push_external_event(evt);
    StatusCode::OK
}

/// Client for connecting to (or deterministically spawning) the single per-profile runtime owner.
/// NEVER falls back to an uncoordinated in-process `CommandBus` when `owner.lock` is held.
#[derive(Clone)]
pub struct OwnerClient {
    profile: ProfileConfig,
    info: DaemonInfo,
    http: reqwest::Client,
    ui_secret: Option<String>,
    spawned_by_this_client: bool,
}

impl OwnerClient {
    /// Connect to an already-running healthy owner without spawning.
    /// Fails closed with `ErrorCode::OwnerUnavailable` if absent or unreachable.
    pub async fn connect_existing(
        profile: &ProfileConfig,
        ui_secret: Option<&str>,
    ) -> Result<Self, CommandError> {
        let http = build_owner_http_client(Duration::from_secs(30))?;
        let probe_http = build_owner_http_client(Duration::from_millis(500))?;
        let info = read_daemon_info(&profile.daemon_file).ok_or_else(|| {
            owner_unavailable(&format!(
                "profile `{}` 的 runtime owner 未运行（缺少 daemon.json）",
                profile.profile_name
            ))
        })?;
        probe_owner_health(&probe_http, &info, profile).await?;
        Ok(Self {
            profile: profile.clone(),
            info,
            http,
            ui_secret: ui_secret
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(ToString::to_string),
            spawned_by_this_client: false,
        })
    }

    /// Attach to the running profile owner, or spawn detached `wpmmcc-dev __owner --profile <p>`
    /// iff `owner.lock` is unheld. If `owner.lock` is held and `/health` fails/times out,
    /// fails closed with `ErrorCode::OwnerUnavailable` (never dual-owner fallback!).
    pub async fn connect_or_spawn(
        profile: &ProfileConfig,
        ui_secret: Option<&str>,
        cli_bin_override: Option<&Path>,
    ) -> Result<Self, CommandError> {
        Self::connect_or_spawn_with_options(profile, ui_secret, cli_bin_override, false).await
    }

    /// Variant of `connect_or_spawn` allowing `--safe-mode` when spawning a recovery owner (`A5`).
    pub async fn connect_or_spawn_with_options(
        profile: &ProfileConfig,
        ui_secret: Option<&str>,
        cli_bin_override: Option<&Path>,
        safe_mode: bool,
    ) -> Result<Self, CommandError> {
        // env.control (compose pull/up) routinely exceeds 60s; keep socket open and rely on
        // A6 wait_operation polling if the first response still times out.
        let http = build_owner_http_client(Duration::from_secs(600))?;
        let probe_http = build_owner_http_client(Duration::from_millis(500))?;
        let cleaned_secret = ui_secret
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string);

        // 1. Fast path: daemon.json exists and /health responds validly for this profile & protocol.
        if let Some(info) = read_daemon_info(&profile.daemon_file)
            && probe_owner_health(&probe_http, &info, profile).await.is_ok()
        {
            return Ok(Self {
                profile: profile.clone(),
                info,
                http,
                ui_secret: cleaned_secret,
                spawned_by_this_client: false,
            });
        }

        // 2. Check owner.lock: if held by another process, wait briefly in case owner is booting
        //    or shutting down; if lock is released, fall through to Step 3 (spawn); otherwise FAIL
        //    CLOSED with OwnerUnavailable (NEVER dual-owner fallback!).
        if is_owner_lock_held(&profile.owner_lock_file) {
            let mut lock_released = false;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(100)).await;
                if !is_owner_lock_held(&profile.owner_lock_file) {
                    lock_released = true;
                    break;
                }
                if let Some(info) = read_daemon_info(&profile.daemon_file)
                    && probe_owner_health(&probe_http, &info, profile).await.is_ok()
                {
                    return Ok(Self {
                        profile: profile.clone(),
                        info,
                        http,
                        ui_secret: cleaned_secret,
                        spawned_by_this_client: false,
                    });
                }
            }
            if !lock_released && is_owner_lock_held(&profile.owner_lock_file) {
                return Err(owner_unavailable(&format!(
                    "profile `{}` 的 owner.lock 已被占用，但 /health 不可达或超时，已安全拒绝双主降级",
                    profile.profile_name
                )));
            }
        }

        // 3. Unheld: spawn detached `wpmmcc-dev __owner --profile <p>`.
        let cli_bin = resolve_cli_binary(profile, cli_bin_override);
        let mut child =
            spawn_detached_owner(profile, &cli_bin, cleaned_secret.as_deref(), safe_mode)?;

        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while tokio::time::Instant::now() < deadline {
            if let Some(info) = read_daemon_info(&profile.daemon_file)
                && probe_owner_health(&probe_http, &info, profile).await.is_ok()
            {
                return Ok(Self {
                    profile: profile.clone(),
                    info,
                    http,
                    ui_secret: cleaned_secret,
                    spawned_by_this_client: true,
                });
            }
            if let Ok(Some(status)) = child.try_wait() {
                // Another spawner might have won the lock race; probe once more before failing.
                if let Some(info) = read_daemon_info(&profile.daemon_file)
                    && probe_owner_health(&probe_http, &info, profile).await.is_ok()
                {
                    return Ok(Self {
                        profile: profile.clone(),
                        info,
                        http,
                        ui_secret: cleaned_secret,
                        spawned_by_this_client: false,
                    });
                }
                return Err(owner_unavailable(&format!(
                    "启动 runtime owner `{}` 失败并提前退出 ({status})",
                    cli_bin.display()
                )));
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }

        let _ = child.kill();
        let _ = child.wait();
        Err(owner_unavailable(&format!(
            "等待 profile `{}` runtime owner 就绪超时 (20s)",
            profile.profile_name
        )))
    }

    pub fn daemon_info(&self) -> &DaemonInfo {
        &self.info
    }

    pub fn spawned_by_this_client(&self) -> bool {
        self.spawned_by_this_client
    }

    pub fn profile(&self) -> &ProfileConfig {
        &self.profile
    }

    pub async fn handshake(&self) -> Result<ProtocolHandshake, CommandError> {
        self.handshake_with_version(PROTOCOL_VERSION).await
    }

    pub async fn handshake_with_version(
        &self,
        client_version: &str,
    ) -> Result<ProtocolHandshake, CommandError> {
        let url = format!("http://{}/v1/handshake", self.info.listen_addr);
        let resp = self
            .http
            .get(&url)
            .header("X-Wpmmcc-Protocol-Version", client_version)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("Owner handshake 请求失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn dispatch(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        request: CommandRequest,
    ) -> Result<CommandEnvelope<serde_json::Value>, CommandError> {
        let res = self
            .dispatch_with_idempotency(caller, project_dir, request, None)
            .await?;
        Ok(res.envelope)
    }

    pub async fn dispatch_with_idempotency(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        request: CommandRequest,
        idempotency_key: Option<&str>,
    ) -> Result<OwnerDispatchResponse, CommandError> {
        self.dispatch_with_idempotency_and_timeout(
            caller,
            project_dir,
            request,
            idempotency_key,
            None,
        )
        .await
    }

    /// Internal/testable variant allowing an explicit HTTP read timeout while preserving
    /// `A6` timeout-vs-dead-owner reconciliation via `/health` + `get_operation_by_idempotency_key`.
    pub async fn dispatch_with_idempotency_and_timeout(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        request: CommandRequest,
        idempotency_key: Option<&str>,
        http_timeout_override: Option<Duration>,
    ) -> Result<OwnerDispatchResponse, CommandError> {
        let url = format!("http://{}/v1/dispatch", self.info.listen_addr);
        let body = OwnerDispatchRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            caller: caller.clone(),
            project_dir: project_dir.map(|p| p.to_string_lossy().to_string()),
            request,
            idempotency_key: idempotency_key.map(ToString::to_string),
            wait_ms: None,
        };
        let mut req = self.http.post(&url).bearer_auth(&self.info.token).json(&body);
        if let Some(t) = http_timeout_override {
            req = req.timeout(t);
        }
        if matches!(caller, CallerContext::HumanUi)
            && let Some(ref secret) = self.ui_secret
        {
            req = req.header("X-Wpmmcc-Ui-Secret", secret);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => {
                // A6: Distinguish HTTP read timeout from a dead owner before surfacing OwnerUnavailable.
                // For long env.control (image pull / compose up), keep polling the same idempotency
                // key until the operation reaches a terminal state instead of returning RESOURCE_BUSY.
                let probe_http = build_owner_http_client(Duration::from_secs(2))?;
                if probe_owner_health(&probe_http, &self.info, &self.profile)
                    .await
                    .is_ok()
                {
                    if let Some(key) = idempotency_key.map(str::trim).filter(|s| !s.is_empty())
                        && let Ok(Some(op)) = self.get_operation_by_idempotency_key(key).await
                    {
                        // Continue A6 wait/poll until terminal (env.control image pulls often > HTTP timeout).
                        let mut current = op;
                        let deadline =
                            tokio::time::Instant::now() + Duration::from_secs(15 * 60);
                        while !current.state.is_terminal()
                            && tokio::time::Instant::now() < deadline
                        {
                            let waited = self
                                .wait_operation(&current.operation_id, MAX_BOUNDED_WAIT_MS)
                                .await?;
                            current = waited.operation;
                        }
                        let envelope = reconstruct_envelope_from_operation(&current);
                        return Ok(OwnerDispatchResponse {
                            operation_id: current.operation_id,
                            state: current.state,
                            envelope,
                        });
                    }
                    return Err(CommandError {
                        code: ErrorCode::ResourceBusy,
                        message: format!(
                            "Owner dispatch 等待响应超时，但 runtime owner 仍在健康运行: {e}"
                        ),
                        hint: "操作可能仍在后台执行，请通过 operation_id 或 idempotency_key 对账查询结果。"
                            .to_string(),
                        retryable: true,
                    });
                }
                return Err(owner_unavailable(&format!("Owner dispatch 请求超时且健康探测失败: {e}")));
            }
            Err(e) => return Err(owner_unavailable(&format!("Owner dispatch 请求失败: {e}"))),
        };
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Err(owner_unavailable("Owner Bearer 认证被拒绝"));
        }
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            if let Ok(parsed) = resp.json::<OwnerDispatchResponse>().await
                && let Some(err) = parsed.envelope.error
            {
                return Err(err);
            }
            return Err(owner_unavailable("Owner 正在关闭，请重新连接新 owner"));
        }
        resp.json::<OwnerDispatchResponse>()
            .await
            .map_err(|e| owner_unavailable(&format!("解析 Owner dispatch 响应失败: {e}")))
    }

    /// A6: Bounded-wait dispatch (`POST /v1/dispatch?wait_ms=<ms>`).
    /// Returns `Completed` if finished within `wait_ms` (<= 45s) or `Pending` (HTTP `202 Accepted`)
    /// while execution continues in the owner daemon.
    pub async fn dispatch_with_wait(
        &self,
        caller: &CallerContext,
        project_dir: Option<&Path>,
        request: CommandRequest,
        idempotency_key: Option<&str>,
        wait_ms: u32,
    ) -> Result<OwnerDispatchOutcome, CommandError> {
        let clamped_wait = wait_ms.clamp(1, MAX_BOUNDED_WAIT_MS);
        let url = format!(
            "http://{}/v1/dispatch?wait_ms={clamped_wait}",
            self.info.listen_addr
        );
        let body = OwnerDispatchRequest {
            protocol_version: PROTOCOL_VERSION.to_string(),
            caller: caller.clone(),
            project_dir: project_dir.map(|p| p.to_string_lossy().to_string()),
            request,
            idempotency_key: idempotency_key.map(ToString::to_string),
            wait_ms: Some(clamped_wait),
        };
        let mut req = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .timeout(Duration::from_millis((clamped_wait as u64) + 15_000))
            .json(&body);
        if matches!(caller, CallerContext::HumanUi)
            && let Some(ref secret) = self.ui_secret
        {
            req = req.header("X-Wpmmcc-Ui-Secret", secret);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) if e.is_timeout() => {
                let probe_http = build_owner_http_client(Duration::from_secs(2))?;
                if probe_owner_health(&probe_http, &self.info, &self.profile)
                    .await
                    .is_ok()
                {
                    if let Some(key) = idempotency_key.map(str::trim).filter(|s| !s.is_empty())
                        && let Ok(Some(op)) = self.get_operation_by_idempotency_key(key).await
                    {
                        if op.state.is_terminal() {
                            let envelope = reconstruct_envelope_from_operation(&op);
                            return Ok(OwnerDispatchOutcome::Completed(OwnerDispatchResponse {
                                operation_id: op.operation_id,
                                state: op.state,
                                envelope,
                            }));
                        }
                        return Ok(OwnerDispatchOutcome::Pending(OwnerPendingResponse {
                            pending: true,
                            operation_id: op.operation_id,
                            state: op.state,
                            idempotency_key: op.idempotency_key,
                            command_id: op.command_id,
                        }));
                    }
                    return Err(CommandError {
                        code: ErrorCode::ResourceBusy,
                        message: format!(
                            "Owner 有界派发等待超时，但 runtime owner 仍在健康运行: {e}"
                        ),
                        hint: "可通过 manage_operation 或 idempotency_key 继续查询状态。".to_string(),
                        retryable: true,
                    });
                }
                return Err(owner_unavailable(&format!(
                    "Owner dispatch_with_wait 超时且健康探测失败: {e}"
                )));
            }
            Err(e) => return Err(owner_unavailable(&format!("Owner dispatch_with_wait 请求失败: {e}"))),
        };
        if resp.status() == StatusCode::UNAUTHORIZED {
            return Err(owner_unavailable("Owner Bearer 认证被拒绝"));
        }
        if resp.status() == StatusCode::SERVICE_UNAVAILABLE {
            if let Ok(parsed) = resp.json::<OwnerDispatchResponse>().await
                && let Some(err) = parsed.envelope.error
            {
                return Err(err);
            }
            return Err(owner_unavailable("Owner 正在关闭，请重新连接新 owner"));
        }
        if resp.status() == StatusCode::ACCEPTED {
            let pending = resp
                .json::<OwnerPendingResponse>()
                .await
                .map_err(|e| owner_unavailable(&format!("解析 202 Pending 响应失败: {e}")))?;
            return Ok(OwnerDispatchOutcome::Pending(pending));
        }
        let completed = resp
            .json::<OwnerDispatchResponse>()
            .await
            .map_err(|e| owner_unavailable(&format!("解析 Owner dispatch 响应失败: {e}")))?;
        Ok(OwnerDispatchOutcome::Completed(completed))
    }

    /// F-06: Direct lookup of an operation by its `idempotency_key` (bypasses 200-row cap).
    pub async fn get_operation_by_idempotency_key(
        &self,
        key: &str,
    ) -> Result<Option<OperationRecord>, CommandError> {
        let encoded = encode_url_path_segment(key);
        let url = format!(
            "http://{}/v1/operations/by-idempotency-key/{encoded}",
            self.info.listen_addr
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("按幂等键查询 operation 失败: {e}")))?;
        if resp.status() == StatusCode::NOT_FOUND {
            return Ok(None);
        }
        let op: OperationRecord = decode_json_or_cmd_err(resp).await?;
        Ok(Some(op))
    }

    /// A6: Long-poll until an operation completes or `wait_ms` (<= 45s) elapses.
    pub async fn wait_operation(
        &self,
        operation_id: &str,
        wait_ms: u32,
    ) -> Result<OwnerWaitResponse, CommandError> {
        let clamped = wait_ms.clamp(1, MAX_BOUNDED_WAIT_MS);
        let url = format!(
            "http://{}/v1/operations/{}/wait?wait_ms={clamped}",
            self.info.listen_addr,
            encode_url_path_segment(operation_id)
        );
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .timeout(Duration::from_millis((clamped as u64) + 15_000))
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("等待 operation 完成失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn list_operations(
        &self,
        project_id: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<OperationRecord>, CommandError> {
        let url = format!("http://{}/v1/operations", self.info.listen_addr);
        let mut params = vec![("active_only", if active_only { "true" } else { "false" })];
        if let Some(pid) = project_id.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("project_id", pid));
        }
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .query(&params)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("查询 operations 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn get_operation(&self, operation_id: &str) -> Result<OperationRecord, CommandError> {
        let url = format!("http://{}/v1/operations/{operation_id}", self.info.listen_addr);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("查询 operation 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn cancel_operation(
        &self,
        operation_id: &str,
    ) -> Result<OperationRecord, CommandError> {
        let url = format!(
            "http://{}/v1/operations/{operation_id}/cancel",
            self.info.listen_addr
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("取消 operation 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn poll_events(
        &self,
        since_seq: Option<u64>,
        epoch: Option<&str>,
    ) -> Result<EventsPollResponse, CommandError> {
        let url = format!("http://{}/v1/events", self.info.listen_addr);
        let mut req = self.http.get(&url).bearer_auth(&self.info.token);
        let mut params: Vec<(&str, String)> = Vec::new();
        if let Some(seq) = since_seq {
            params.push(("since_seq", seq.to_string()));
        }
        if let Some(ep) = epoch.map(str::trim).filter(|s| !s.is_empty()) {
            params.push(("epoch", ep.to_string()));
        }
        if !params.is_empty() {
            req = req.query(&params);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("轮询 events 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn l3_pending(&self) -> Result<Vec<L3PendingRequest>, CommandError> {
        let url = format!("http://{}/v1/l3/pending", self.info.listen_addr);
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("查询 L3 待审批列表失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn l3_approve(
        &self,
        request_id: &str,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        let url = format!("http://{}/v1/l3/approve", self.info.listen_addr);
        let mut req = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&L3ApproveRequest {
                request_id: request_id.to_string(),
                ttl_secs: Some(ttl_secs),
            });
        if let Some(ref secret) = self.ui_secret {
            req = req.header("X-Wpmmcc-Ui-Secret", secret);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("审批 L3 请求失败: {e}")))?;
        let val: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        val.get("ticket")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| owner_unavailable("Owner 未返回 L3 ticket"))
    }

    pub async fn l3_issue_ticket(
        &self,
        project_dir: Option<&Path>,
        request: &CommandRequest,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        let url = format!("http://{}/v1/l3/issue-ticket", self.info.listen_addr);
        let mut req = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&L3IssueTicketRequest {
                project_dir: project_dir.map(|p| p.to_string_lossy().to_string()),
                request: request.clone(),
                ttl_secs: Some(ttl_secs),
            });
        if let Some(ref secret) = self.ui_secret {
            req = req.header("X-Wpmmcc-Ui-Secret", secret);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("签发 L3 票据失败: {e}")))?;
        let val: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        val.get("ticket")
            .and_then(|v| v.as_str())
            .map(ToString::to_string)
            .ok_or_else(|| owner_unavailable("Owner 未返回 L3 ticket"))
    }

    pub async fn list_run_targets(
        &self,
        project_dir: &str,
    ) -> Result<Vec<RunTargetDef>, CommandError> {
        let url = format!("http://{}/v1/projects/run-targets", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&ProjectDirRequest {
                project_dir: project_dir.to_string(),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("查询 run_targets 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn list_workspace_services(
        &self,
        project_dir: &str,
    ) -> Result<Vec<WorkspaceServiceSummary>, CommandError> {
        let url = format!(
            "http://{}/v1/projects/workspace-services",
            self.info.listen_addr
        );
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&ProjectDirRequest {
                project_dir: project_dir.to_string(),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("查询 workspace_services 失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn preview_start(
        &self,
        service_id: &str,
        upstream_url: &str,
        project_dir: Option<&str>,
    ) -> Result<PreviewProxyInfo, CommandError> {
        let url = format!("http://{}/v1/preview/start", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&PreviewStartRequest {
                service_id: service_id.to_string(),
                upstream_url: upstream_url.to_string(),
                project_dir: project_dir.map(ToString::to_string),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("启动预览代理失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn preview_stop(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<PreviewProxyInfo, CommandError> {
        let url = format!("http://{}/v1/preview/stop", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&PreviewStopRequest {
                service_id: service_id.to_string(),
                project_dir: project_dir.map(ToString::to_string),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("停止预览代理失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    pub async fn preview_telemetry(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<Vec<PreviewTelemetryEvent>, CommandError> {
        let url = format!("http://{}/v1/preview/telemetry", self.info.listen_addr);
        let mut params = vec![("service_id", service_id.to_string())];
        if let Some(pd) = project_dir {
            params.push(("project_dir", pd.to_string()));
        }
        let resp = self
            .http
            .get(&url)
            .bearer_auth(&self.info.token)
            .query(&params)
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("获取预览遥测失败: {e}")))?;
        decode_json_or_cmd_err(resp).await
    }

    /// B6: Touch/renew the lease for an active `preview-proxy` instance.
    pub async fn preview_touch_lease(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<bool, CommandError> {
        let url = format!("http://{}/v1/preview/lease", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&PreviewLeaseRequest {
                service_id: service_id.to_string(),
                project_dir: project_dir.map(ToString::to_string),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("续租预览代理失败: {e}")))?;
        let val: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        Ok(val
            .get("renewed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    /// K22: Register a project directory for in-owner echo-suppressed file watching.
    pub async fn watch_project(&self, project_dir: &str) -> Result<(), CommandError> {
        let url = format!("http://{}/v1/watcher/watch", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&ProjectDirRequest {
                project_dir: project_dir.to_string(),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("注册项目监听失败: {e}")))?;
        let _: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        Ok(())
    }

    /// K22: Unregister a project directory from the in-owner file watcher.
    pub async fn unwatch_project(&self, project_dir: &str) -> Result<bool, CommandError> {
        let url = format!("http://{}/v1/watcher/unwatch", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .json(&ProjectDirRequest {
                project_dir: project_dir.to_string(),
            })
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("取消项目监听失败: {e}")))?;
        let val: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        Ok(val
            .get("removed")
            .and_then(|v| v.as_bool())
            .unwrap_or(false))
    }

    pub async fn shutdown_if_idle(&self) -> Result<(), CommandError> {
        let url = format!("http://{}/v1/owner/shutdown", self.info.listen_addr);
        let resp = self
            .http
            .post(&url)
            .bearer_auth(&self.info.token)
            .header(reqwest::header::CONNECTION, "close")
            .send()
            .await
            .map_err(|e| owner_unavailable(&format!("关闭 idle owner 失败: {e}")))?;
        let _: serde_json::Value = decode_json_or_cmd_err(resp).await?;
        Ok(())
    }
}

fn build_owner_http_client(timeout: Duration) -> Result<reqwest::Client, CommandError> {
    reqwest::Client::builder()
        .no_proxy()
        .timeout(timeout)
        .build()
        .map_err(|e| owner_unavailable(&format!("初始化 Owner HTTP 客户端失败: {e}")))
}

async fn probe_owner_health(
    http: &reqwest::Client,
    info: &DaemonInfo,
    profile: &ProfileConfig,
) -> Result<ProtocolHandshake, CommandError> {
    if info.profile != profile.profile_name {
        return Err(owner_unavailable(&format!(
            "daemon.json profile `{}` 与目标 `{}` 不匹配",
            info.profile, profile.profile_name
        )));
    }
    let url = format!("http://{}/health", info.listen_addr);
    let resp = http
        .get(&url)
        .send()
        .await
        .map_err(|e| owner_unavailable(&format!("Owner /health 探测失败: {e}")))?;
    if !resp.status().is_success() {
        return Err(owner_unavailable(&format!(
            "Owner /health 返回异常状态 HTTP {}",
            resp.status().as_u16()
        )));
    }
    let hs = resp
        .json::<ProtocolHandshake>()
        .await
        .map_err(|e| owner_unavailable(&format!("Owner /health 响应格式无效: {e}")))?;
    if hs.profile != profile.profile_name {
        return Err(owner_unavailable(&format!(
            "Owner /health profile `{}` 与目标 `{}` 不匹配",
            hs.profile, profile.profile_name
        )));
    }
    validate_protocol_version(&hs.protocol_version)?;
    Ok(hs)
}

async fn decode_json_or_cmd_err<T: for<'de> Deserialize<'de>>(
    resp: reqwest::Response,
) -> Result<T, CommandError> {
    let status = resp.status();
    let text = resp
        .text()
        .await
        .map_err(|e| owner_unavailable(&format!("读取 Owner 响应失败: {e}")))?;
    if status.is_success() {
        serde_json::from_str::<T>(&text)
            .map_err(|e| owner_unavailable(&format!("解析 Owner 响应 JSON 失败: {e}")))
    } else if let Ok(cmd_err) = serde_json::from_str::<CommandError>(&text) {
        Err(cmd_err)
    } else {
        Err(owner_unavailable(&format!(
            "Owner 返回错误 HTTP {}: {}",
            status.as_u16(),
            text.trim()
        )))
    }
}

fn resolve_cli_binary(profile: &ProfileConfig, cli_bin_override: Option<&Path>) -> PathBuf {
    if let Some(override_path) = cli_bin_override
        && override_path.is_file()
    {
        return override_path.to_path_buf();
    }
    let staged = profile.cli_binary_path();
    if staged.is_file() {
        return staged;
    }
    let bin_name = format!("wpmmcc-dev{}", std::env::consts::EXE_SUFFIX);
    if let Ok(exe) = std::env::current_exe()
        && let Some(parent) = exe.parent()
    {
        let sibling = parent.join(&bin_name);
        if sibling.is_file() {
            return sibling;
        }
        if parent.file_name().and_then(|s| s.to_str()) == Some("deps")
            && let Some(grandparent) = parent.parent()
        {
            let target_bin = grandparent.join(&bin_name);
            if target_bin.is_file() {
                return target_bin;
            }
        }
    }
    PathBuf::from(bin_name)
}

fn encode_url_path_segment(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    for b in raw.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn spawn_detached_owner(
    profile: &ProfileConfig,
    cli_bin: &Path,
    ui_secret: Option<&str>,
    safe_mode: bool,
) -> Result<std::process::Child, CommandError> {
    let mut cmd = std::process::Command::new(cli_bin);
    cmd.arg("__owner")
        .arg("--profile")
        .arg(&profile.profile_name);
    if safe_mode {
        cmd.arg("--safe-mode");
    }

    if let Some(home_dir) = profile.data_dir.parent()
        && dirs::home_dir().as_deref() != Some(home_dir)
    {
        cmd.env("HOME", home_dir);
        #[cfg(windows)]
        cmd.env("USERPROFILE", home_dir);
    }

    if ui_secret.is_some() {
        cmd.arg("--ui-secret-stdin");
        cmd.stdin(Stdio::piped());
    } else {
        cmd.stdin(Stdio::null());
    }
    cmd.stdout(Stdio::null()).stderr(Stdio::null());

    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        cmd.creation_flags(CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | DETACHED_PROCESS);
    }

    let mut child = cmd.spawn().map_err(|e| {
        owner_unavailable(&format!(
            "无法启动 runtime owner `{}`: {e}",
            cli_bin.display()
        ))
    })?;

    if let Some(secret) = ui_secret
        && let Some(mut stdin) = child.stdin.take()
    {
        let _ = writeln!(stdin, "{secret}");
        let _ = stdin.flush();
        drop(stdin);
    }

    Ok(child)
}

fn owner_unavailable(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::OwnerUnavailable,
        message: msg.to_string(),
        hint: "请检查 runtime owner 进程与 owner.lock 状态；若旧进程僵死无响应请清理后再重试。"
            .to_string(),
        retryable: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use wpmmcc_protocol::AssetType;

    fn temp_home(label: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!(
            "wpmmcc-owner-{label}-{}",
            Uuid::new_v4().simple()
        ));
        fs::create_dir_all(&p).unwrap();
        p
    }

    #[tokio::test]
    async fn a01_owner_lock_held_and_dead_health_fails_closed_without_fallback() {
        let home = temp_home("lock-dead-health");
        let profile = ProfileConfig::resolve_with_home(&home, Some("locked"));
        profile.ensure_dirs().unwrap();

        // Acquire owner.lock via a live guard, write a dead daemon.json listener address.
        let guard = OwnerLockGuard::try_acquire(&profile.owner_lock_file).unwrap();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);

        let stale_info = DaemonInfo {
            pid: 999_999,
            profile: profile.profile_name.clone(),
            instance_id: "own_dead".into(),
            protocol_version: PROTOCOL_VERSION.into(),
            min_supported_version: MIN_SUPPORTED_PROTOCOL_VERSION.into(),
            listen_addr: dead_addr.to_string(),
            token: "tok-dead".into(),
            epoch: "ep-dead".into(),
            started_at: Utc::now().to_rfc3339(),
        };
        write_daemon_info_atomic(&profile.daemon_file, &stale_info).unwrap();

        // Second OwnerServer::start MUST immediately fail with OwnerUnavailable.
        let second_start = OwnerServer::start(profile.clone(), None);
        assert!(second_start.is_err());
        assert_eq!(
            second_start.err().unwrap().code,
            ErrorCode::OwnerUnavailable
        );

        // OwnerClient::connect_or_spawn MUST fail closed with OwnerUnavailable (NO dual-owner fallback!).
        let client_err = OwnerClient::connect_or_spawn(&profile, None, None)
            .await
            .err()
            .expect("connect_or_spawn must fail closed when owner.lock held & /health dead");
        assert_eq!(client_err.code, ErrorCode::OwnerUnavailable);

        drop(guard);
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_a02_owner_server_ui_secret_handshake_idempotency_events_and_reconcile() {
        let home = temp_home("owner-full");
        let profile = ProfileConfig::resolve_with_home(&home, Some("full"));
        let proj = home.join("proj-a");
        let proj_b = home.join("proj-b");
        fs::create_dir_all(&proj).unwrap();
        fs::create_dir_all(&proj_b).unwrap();

        // Seed an orphaned Running operation from a prior crashed owner_instance_id.
        {
            let idx = wpmmcc_pm_engine::index::LocalIndex::open_split(
                &profile.index_db_file,
                &profile.control_db_file,
            )
            .unwrap();
            idx.insert_operation(&OperationRecord {
                operation_id: "op_crashed_prior".into(),
                idempotency_key: None,
                owner_instance_id: "own_crashed_old".into(),
                caller_kind: "human_ui".into(),
                caller_id: "desktop-ui".into(),
                command_id: "env.control".into(),
                project_id: None,
                env_project_id: None,
                resource_scope: "env".into(),
                state: OperationState::Running,
                result_json: None,
                error: None,
                created_at_ms: 1000,
                updated_at_ms: 1000,
                project_scope: None,
                request_fingerprint: None,
            })
            .unwrap();
        }

        let ui_secret = "super-secret-in-memory-ui-only-9876";
        let mut owner = OwnerServer::start(profile.clone(), Some(ui_secret.to_string())).unwrap();

        // 1. daemon.json MUST exist, have 0600 perms (Unix), and NEVER contain ui_secret.
        let raw_daemon = fs::read_to_string(&profile.daemon_file).unwrap();
        assert!(!raw_daemon.contains(ui_secret), "daemon.json must NEVER leak ui_secret");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&profile.daemon_file).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }

        // 2. Startup crash reconciliation transitioned prior Running op -> Unknown.
        let unauth_client = OwnerClient::connect_existing(&profile, None).await.unwrap();
        let reconciled = unauth_client.get_operation("op_crashed_prior").await.unwrap();
        assert_eq!(reconciled.state, OperationState::Unknown);

        // 3. Handshake validates major protocol version (v2 ok, v3 rejected with UnsupportedProtocolVersion).
        let hs = unauth_client.handshake().await.unwrap();
        assert_eq!(hs.protocol_version, "2.0");
        assert_eq!(hs.min_supported_version, "1.0");
        let bad_hs = unauth_client.handshake_with_version("3.0").await.unwrap_err();
        assert_eq!(bad_hs.code, ErrorCode::UnsupportedProtocolVersion);

        // 4. HumanUi privilege separation: unauth_client (no ui_secret) MUST be rejected with AuthHumanApprovalRequired!
        let spoof_ui = unauth_client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Spoof".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(!spoof_ui.ok);
        assert_eq!(spoof_ui.error.unwrap().code, ErrorCode::AuthHumanApprovalRequired);

        // 5. Authorized UI client with ui_secret succeeds!
        let ui_client = OwnerClient::connect_existing(&profile, Some(ui_secret)).await.unwrap();
        let init_a = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Owner Proj A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-init-a-1"),
            )
            .await
            .unwrap();
        assert!(init_a.envelope.ok, "err={:?}", init_a.envelope.error);
        let pid_a = init_a.envelope.project_id.clone().unwrap();

        // 6. Idempotency key deduplication returns the SAME operation_id and result without re-running ProjectInit
        //    (if ProjectInit re-ran on non-empty dir with overwrite=false, it would fail!).
        let replay = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Owner Proj A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-init-a-1"),
            )
            .await
            .unwrap();
        assert_eq!(replay.operation_id, init_a.operation_id);
        assert_eq!(replay.state, OperationState::Succeeded);
        assert!(replay.envelope.ok);

        // 7. AgentMcp with session_project_id: None rejected with AuthScopeViolation.
        let mcp_unbound = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "sess-unbound".into(),
        };
        let unbound_res = unauth_client
            .dispatch(
                &mcp_unbound,
                Some(&proj),
                CommandRequest::BoardList,
            )
            .await
            .unwrap();
        assert!(!unbound_res.ok);
        assert_eq!(
            unbound_res.error.unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        // 8. asset.upsert(RunManifest) invalid run.json rejected with ValidationFailed without writing disk!
        let mcp_a = CallerContext::AgentMcp {
            session_project_id: Some(pid_a.clone()),
            session_id: "sess-a".into(),
        };
        let orig_run_json = fs::read_to_string(proj.join("run.json")).unwrap();
        let bad_manifest = unauth_client
            .dispatch(
                &mcp_a,
                Some(&proj),
                CommandRequest::AssetUpsert {
                    asset_type: AssetType::RunManifest,
                    id: "run.json".into(),
                    title: "Bad".into(),
                    content: r#"{"schema_version":"1.0","targets":[{"id":"t","label":"T","command":"echo 1","service_idd":"api"}]}"#.into(),
                    expected_sha256: None,
                },
            )
            .await
            .unwrap();
        assert!(!bad_manifest.ok);
        assert_eq!(
            bad_manifest.error.unwrap().code,
            ErrorCode::ValidationFailed
        );
        assert_eq!(fs::read_to_string(proj.join("run.json")).unwrap(), orig_run_json);

        // 9. Events cursor & epoch resync_required check.
        let all_evts = ui_client.poll_events(None, None).await.unwrap();
        assert!(!all_evts.resync_required);
        assert!(!all_evts.events.is_empty());
        let epoch = all_evts.epoch.clone();
        let cur_seq = all_evts.current_seq;
        let tail_evts = ui_client
            .poll_events(Some(cur_seq), Some(&epoch))
            .await
            .unwrap();
        assert!(!tail_evts.resync_required);
        assert!(tail_evts.events.is_empty());

        let wrong_epoch = ui_client
            .poll_events(Some(0), Some("wrong-epoch-id"))
            .await
            .unwrap();
        assert!(wrong_epoch.resync_required);
        assert!(wrong_epoch.events.is_empty());

        // 10. Cancel active slow TestRun via POST /v1/operations/{id}/cancel.
        #[cfg(unix)]
        {
            let slow_pid_file = proj.join("slow_op.pid");
            let valid_slow_manifest = serde_json::to_string_pretty(&serde_json::json!({
                "schema_version": "1.0",
                "targets": [{
                    "id": "slow_op",
                    "label": "Slow Op",
                    "command": format!("sleep 30 & echo $! > '{}' ; wait", slow_pid_file.display()),
                    "inputs": []
                }]
            }))
            .unwrap();
            let run_baseline = crate::sha256_hex_bytes(orig_run_json.as_bytes());
            let upsert_ok = ui_client
                .dispatch(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::AssetUpsert {
                        asset_type: AssetType::RunManifest,
                        id: "run.json".into(),
                        title: "Slow".into(),
                        content: valid_slow_manifest,
                        expected_sha256: Some(run_baseline),
                    },
                )
                .await
                .unwrap();
            assert!(upsert_ok.ok, "err={:?}", upsert_ok.error);

            let run_client = ui_client.clone();
            let proj_clone = proj.clone();
            let run_task = tokio::spawn(async move {
                run_client
                    .dispatch_with_idempotency(
                        &CallerContext::HumanUi,
                        Some(&proj_clone),
                        CommandRequest::TestRun {
                            target_id: "slow_op".into(),
                            inputs: Default::default(),
                        },
                        None,
                    )
                    .await
            });

            let mut active_op_id = None;
            for _ in 0..80 {
                let ops = ui_client.list_operations(Some(&pid_a), true).await.unwrap();
                if let Some(op) = ops.into_iter().find(|o| o.command_id == "test.run") {
                    active_op_id = Some(op.operation_id);
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let op_id = active_op_id.expect("active test.run operation should appear");

            // While operation is active, /v1/owner/shutdown MUST fail with ResourceBusy!
            let busy_err = ui_client.shutdown_if_idle().await.unwrap_err();
            assert_eq!(busy_err.code, ErrorCode::ResourceBusy);

            // Wait briefly for child PID file if needed then cancel
            for _ in 0..40 {
                if slow_pid_file.is_file() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            let cancelled = ui_client.cancel_operation(&op_id).await.unwrap();
            assert_eq!(cancelled.state, OperationState::Cancelled);

            let run_resp = run_task.await.unwrap().unwrap();
            assert_eq!(run_resp.state, OperationState::Cancelled);
            assert!(!run_resp.envelope.ok);

            let cancel_poll = ui_client.poll_events(Some(cur_seq), Some(&epoch)).await.unwrap();
            let cancel_events_count = cancel_poll
                .events
                .iter()
                .filter(|e| e.event == "operation.cancelled" && e.execution_id.as_deref() == Some(op_id.as_str()))
                .count();
            assert_eq!(
                cancel_events_count, 1,
                "operation.cancelled MUST be emitted strictly once per cancelled operation, got {}: {:?}",
                cancel_events_count, cancel_poll.events
            );

            tokio::time::sleep(Duration::from_millis(80)).await;
            if let Ok(pid_str) = fs::read_to_string(&slow_pid_file)
                && let Ok(gpid) = pid_str.trim().parse::<u32>()
            {
                assert!(
                    !wpmmcc_env_providers::is_pid_alive(gpid),
                    "cancelled test.run grandchild {gpid} must be terminated"
                );
            }
        }

        // 11. Ring buffer overflow gap triggers resync_required: true.
        for i in 0..2060u32 {
            let _ = owner.bus().emit_scoped(
                "ring.fill",
                None,
                None,
                None,
                serde_json::json!({ "i": i }),
            );
        }
        let gapped = ui_client.poll_events(Some(1), Some(&epoch)).await.unwrap();
        assert!(gapped.resync_required);
        assert!(gapped.events.is_empty());

        // 12. Concurrent distinct-project writes vs serialized same-resource writes.
        let init_b = ui_client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_b.to_string_lossy().to_string(),
                    name: "Owner Proj B".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init_b.ok);

        let c_a = ui_client.clone();
        let c_b = ui_client.clone();
        let pa = proj.clone();
        let pb = proj_b.clone();
        let (ra, rb) = tokio::join!(
            c_a.dispatch(
                &CallerContext::HumanUi,
                Some(&pa),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-CONC-A".into()),
                    title: "A".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            ),
            c_b.dispatch(
                &CallerContext::HumanUi,
                Some(&pb),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-CONC-B".into()),
                    title: "B".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
        );
        assert!(ra.unwrap().ok);
        assert!(rb.unwrap().ok);

        owner.shutdown().await;
        assert!(!profile.daemon_file.exists());
        assert!(!is_owner_lock_held(&profile.owner_lock_file));
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_idempotency_key_rejects_cross_scope_reuse_with_validation_failed_and_keeps_project_init_replay() {
        let home = temp_home("idem-scope");
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();

        let profile = ProfileConfig::resolve_with_home(&home, Some("idemscope"));
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-sec".into())).unwrap();
        let ui_client = OwnerClient::connect_existing(&profile, Some("ui-sec")).await.unwrap();
        let cli_client = OwnerClient::connect_existing(&profile, None).await.unwrap();

        // 1. project.init with idempotency_key succeeds; replay works even when project_dir now has wpmmcc.json
        let init_a = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::ProjectInit {
                    dir: proj_a.to_string_lossy().to_string(),
                    name: "Scope A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-scope-init"),
            )
            .await
            .unwrap();
        assert!(init_a.envelope.ok, "err={:?}", init_a.envelope.error);
        let init_a_replay = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::ProjectInit {
                    dir: proj_a.to_string_lossy().to_string(),
                    name: "Scope A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-scope-init"),
            )
            .await
            .unwrap();
        assert_eq!(init_a_replay.operation_id, init_a.operation_id);
        assert!(init_a_replay.envelope.ok);

        // Initialize proj_b under a distinct key
        let init_b = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_b.to_string_lossy().to_string(),
                    name: "Scope B".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-scope-init-b"),
            )
            .await
            .unwrap();
        assert!(init_b.envelope.ok);

        // 2. Establish a BoardUpsert operation on proj_a by HumanUi
        let board_a = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-IDEM-1".into()),
                    title: "Task 1".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("idem-board-a"),
            )
            .await
            .unwrap();
        assert!(board_a.envelope.ok);

        // 2a. Mismatch caller_kind (LocalCli reusing HumanUi's key) -> ValidationFailed
        let wrong_caller = cli_client
            .dispatch_with_idempotency(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                Some(&proj_a),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-IDEM-1".into()),
                    title: "Task 1".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("idem-board-a"),
            )
            .await
            .unwrap();
        assert!(!wrong_caller.envelope.ok);
        assert_eq!(
            wrong_caller.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // 2b. Mismatch command_id (BoardList reusing BoardUpsert's key) -> ValidationFailed
        let wrong_cmd = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::BoardList,
                Some("idem-board-a"),
            )
            .await
            .unwrap();
        assert!(!wrong_cmd.envelope.ok);
        assert_eq!(
            wrong_cmd.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // 2c. Mismatch project_id (proj_b reusing proj_a's key) -> ValidationFailed
        let wrong_proj = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_b),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-IDEM-1".into()),
                    title: "Task 1".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("idem-board-a"),
            )
            .await
            .unwrap();
        assert!(!wrong_proj.envelope.ok);
        assert_eq!(
            wrong_proj.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // 2d. Exact matching scope replay still returns original operation_id and success
        let ok_replay = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj_a),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-IDEM-1".into()),
                    title: "Task 1".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("idem-board-a"),
            )
            .await
            .unwrap();
        assert_eq!(ok_replay.operation_id, board_a.operation_id);
        assert!(ok_replay.envelope.ok);

        owner.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_immediate_post_shutdown_fails_health_cleans_daemon_and_releases_lock_for_respawn() {
        let home = temp_home("shutdown-race");
        let profile = ProfileConfig::resolve_with_home(&home, Some("shutdownrace"));
        profile.ensure_dirs().unwrap();

        let mut owner = OwnerServer::start(profile.clone(), None).unwrap();
        let stale_info = owner.info().clone();
        let wait_task = tokio::spawn(async move {
            owner.wait_for_shutdown().await;
        });

        let client = OwnerClient::connect_existing(&profile, None).await.unwrap();
        client.shutdown_if_idle().await.unwrap();

        // Immediately after /v1/owner/shutdown returns 200 OK:
        // 1. daemon.json must already be removed.
        assert!(
            !profile.daemon_file.exists(),
            "daemon.json must be removed BEFORE /v1/owner/shutdown returns 200 OK"
        );

        // 2. /health, /v1/handshake, and /v1/dispatch must fail closed immediately (503 OwnerUnavailable).
        let probe_http = build_owner_http_client(Duration::from_millis(500)).unwrap();
        let health_err = probe_owner_health(&probe_http, &stale_info, &profile)
            .await
            .expect_err("probe_owner_health must reject dying owner immediately after shutdown");
        assert_eq!(health_err.code, ErrorCode::OwnerUnavailable);

        let hs_err = client
            .handshake()
            .await
            .expect_err("handshake must reject dying owner immediately after shutdown");
        assert_eq!(hs_err.code, ErrorCode::OwnerUnavailable);

        match client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                None,
                CommandRequest::ProjectList,
            )
            .await
        {
            Err(err) => assert_eq!(err.code, ErrorCode::OwnerUnavailable),
            Ok(env) => {
                assert!(!env.ok, "dispatch on dying owner must never succeed");
                assert_eq!(
                    env.error.as_ref().map(|e| e.code),
                    Some(ErrorCode::OwnerUnavailable)
                );
            }
        }

        let _ = tokio::time::timeout(Duration::from_secs(2), wait_task)
            .await
            .expect("owner wait_for_shutdown must finish cleanly");
        assert!(!is_owner_lock_held(&profile.owner_lock_file));

        // 3. Step 2 in connect_or_spawn must detect lock release and fall through to Step 3 (spawn).
        let lock_guard = OwnerLockGuard::try_acquire(&profile.owner_lock_file).unwrap();
        let releaser = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(150)).await;
            drop(lock_guard);
        });
        let sentinel_cli = home.join("nonexistent-wpmmcc-cli-sentinel");
        fs::write(&sentinel_cli, b"").unwrap();
        let spawn_err = OwnerClient::connect_or_spawn(&profile, None, Some(&sentinel_cli))
            .await
            .err()
            .expect("non-executable sentinel cli path cannot spawn");
        let _ = releaser.await;
        assert!(
            !spawn_err.message.contains("owner.lock 已被占用"),
            "connect_or_spawn Step 2 failed to fall through to Step 3 after owner.lock release: {}",
            spawn_err.message
        );

        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_pure_read_dispatch_does_not_emit_operation_bus_events() {
        let home = temp_home("pure-read-events");
        let profile = ProfileConfig::resolve_with_home(&home, Some("pureread"));
        let proj = home.join("proj-pure");
        fs::create_dir_all(&proj).unwrap();

        let mut owner = OwnerServer::start(profile.clone(), None).unwrap();
        let client = OwnerClient::connect_existing(&profile, None).await.unwrap();

        let before = client.poll_events(None, None).await.unwrap();

        let list_res = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                None,
                CommandRequest::ProjectList,
            )
            .await
            .unwrap();
        assert!(list_res.ok, "err={:?}", list_res.error);

        let doc_res = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                None,
                CommandRequest::HwDoctor,
            )
            .await
            .unwrap();
        assert!(doc_res.ok, "err={:?}", doc_res.error);

        let after_reads = client
            .poll_events(Some(before.current_seq), Some(&before.epoch))
            .await
            .unwrap();
        let op_events_for_reads: Vec<_> = after_reads
            .events
            .iter()
            .filter(|e| {
                matches!(
                    e.event.as_str(),
                    "operation.started" | "operation.completed" | "operation.failed"
                )
            })
            .collect();
        assert!(
            op_events_for_reads.is_empty(),
            "PureRead commands must not emit operation.* bus events, got: {:?}",
            op_events_for_reads
        );

        // Mutating command MUST still emit operation.started and operation.completed.
        let init_res = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: None,
                },
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "Pure Read Verify".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init_res.ok, "err={:?}", init_res.error);

        let after_mut = client
            .poll_events(Some(after_reads.current_seq), Some(&after_reads.epoch))
            .await
            .unwrap();
        assert!(
            after_mut.events.iter().any(|e| e.event == "operation.started"),
            "mutating command must still emit operation.started"
        );
        assert!(
            after_mut
                .events
                .iter()
                .any(|e| e.event == "operation.completed"),
            "mutating command must still emit operation.completed"
        );

        owner.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn a01_idempotency_binding_rejects_cross_session_altered_params_and_unauthorized_replay_across_restart() {
        let home = temp_home("idem-bind-a01");
        let proj_a = home.join("proj-a");
        let proj_b = home.join("proj-b");
        fs::create_dir_all(&proj_a).unwrap();
        fs::create_dir_all(&proj_b).unwrap();

        let profile = ProfileConfig::resolve_with_home(&home, Some("idembind"));
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-sec".into())).unwrap();
        let ui_client = OwnerClient::connect_existing(&profile, Some("ui-sec"))
            .await
            .unwrap();
        let mcp_client = OwnerClient::connect_existing(&profile, None).await.unwrap();

        let init_a = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_a.to_string_lossy().to_string(),
                    name: "Proj A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-init-a"),
            )
            .await
            .unwrap();
        assert!(init_a.envelope.ok);
        let pid_a = init_a.envelope.project_id.clone().unwrap();

        // Reusing ProjectInit idempotency key for a DIFFERENT directory MUST fail with ValidationFailed!
        let init_wrong_dir = ui_client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj_b.to_string_lossy().to_string(),
                    name: "Proj A".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
                Some("idem-init-a"),
            )
            .await
            .unwrap();
        assert!(!init_wrong_dir.envelope.ok);
        assert_eq!(
            init_wrong_dir.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // MCP Session 1 creates a board card with idempotency_key
        let mcp_s1 = CallerContext::AgentMcp {
            session_project_id: Some(pid_a.clone()),
            session_id: "sess-1".into(),
        };
        let req_orig = CommandRequest::BoardUpsert {
            card_id: Some("TASK-BIND-1".into()),
            title: "Original Title".into(),
            column: wpmmcc_protocol::BoardColumn::Doing,
            note: None,
            expected_revision: None,
            claimed_by: Some("sess-1".into()),
        };
        let op1 = mcp_client
            .dispatch_with_idempotency(&mcp_s1, Some(&proj_a), req_orig.clone(), Some("idem-mcp-1"))
            .await
            .unwrap();
        assert!(op1.envelope.ok, "err={:?}", op1.envelope.error);

        // 1. Cross-session replay (different MCP session_id) MUST be rejected with ValidationFailed!
        let mcp_s2 = CallerContext::AgentMcp {
            session_project_id: Some(pid_a.clone()),
            session_id: "sess-2".into(),
        };
        let cross_sess = mcp_client
            .dispatch_with_idempotency(&mcp_s2, Some(&proj_a), req_orig.clone(), Some("idem-mcp-1"))
            .await
            .unwrap();
        assert!(!cross_sess.envelope.ok);
        assert_eq!(
            cross_sess.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // 2. Altered params (same session, same command, same project, different title) MUST be rejected!
        let req_altered = CommandRequest::BoardUpsert {
            card_id: Some("TASK-BIND-1".into()),
            title: "Tampered Title".into(),
            column: wpmmcc_protocol::BoardColumn::Doing,
            note: None,
            expected_revision: None,
            claimed_by: Some("sess-1".into()),
        };
        let altered = mcp_client
            .dispatch_with_idempotency(&mcp_s1, Some(&proj_a), req_altered, Some("idem-mcp-1"))
            .await
            .unwrap();
        assert!(!altered.envelope.ok);
        assert_eq!(
            altered.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        // 3. Unauthorized MCP session (unbound session_project_id: None) attempting replay MUST fail with AuthScopeViolation BEFORE cache lookup!
        let mcp_unbound = CallerContext::AgentMcp {
            session_project_id: None,
            session_id: "sess-1".into(),
        };
        let unauth = mcp_client
            .dispatch_with_idempotency(
                &mcp_unbound,
                Some(&proj_a),
                req_orig.clone(),
                Some("idem-mcp-1"),
            )
            .await
            .unwrap();
        assert!(!unauth.envelope.ok);
        assert_eq!(
            unauth.envelope.error.as_ref().unwrap().code,
            ErrorCode::AuthScopeViolation
        );

        // 4. Restart owner -> persisted idempotency bindings MUST still allow exact replay and reject altered params!
        owner.shutdown().await;
        let mut owner2 = OwnerServer::start(profile.clone(), Some("ui-sec".into())).unwrap();
        let mcp_client2 = OwnerClient::connect_existing(&profile, None).await.unwrap();

        let exact_replay = mcp_client2
            .dispatch_with_idempotency(&mcp_s1, Some(&proj_a), req_orig.clone(), Some("idem-mcp-1"))
            .await
            .unwrap();
        assert!(exact_replay.envelope.ok);
        assert_eq!(exact_replay.operation_id, op1.operation_id);

        let altered_after_restart = mcp_client2
            .dispatch_with_idempotency(
                &mcp_s1,
                Some(&proj_a),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-BIND-1".into()),
                    title: "Altered After Restart".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: Some("sess-1".into()),
                },
                Some("idem-mcp-1"),
            )
            .await
            .unwrap();
        assert!(!altered_after_restart.envelope.ok);
        assert_eq!(
            altered_after_restart.envelope.error.as_ref().unwrap().code,
            ErrorCode::ValidationFailed
        );

        owner2.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[test]
    fn wave2_a1_owner_lock_rejects_symlink_and_hardlink() {
        use std::os::unix::fs::symlink;

        let home = temp_home("wave2-a1-lock");
        let lock_path = home.join("owner.lock");
        let outside = home.join("outside.txt");
        fs::write(&outside, "target").unwrap();

        // 1. Symlink at owner.lock MUST be rejected
        symlink(&outside, &lock_path).unwrap();
        let sym_err = OwnerLockGuard::try_acquire(&lock_path)
            .err()
            .expect("symlink owner.lock must be rejected");
        assert_eq!(sym_err.code, ErrorCode::OwnerUnavailable);
        fs::remove_file(&lock_path).unwrap();

        // 2. Hardlinked owner.lock (nlink == 2) MUST be rejected
        fs::hard_link(&outside, &lock_path).unwrap();
        let hl_err = OwnerLockGuard::try_acquire(&lock_path)
            .err()
            .expect("hardlinked owner.lock must be rejected");
        assert_eq!(hl_err.code, ErrorCode::OwnerUnavailable);
        fs::remove_file(&lock_path).unwrap();

        // 3. Normal regular file succeeds
        let guard = OwnerLockGuard::try_acquire(&lock_path).expect("normal owner.lock must succeed");
        drop(guard);
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_n04_g03_f06_atomic_sqlite_idempotency_no_sidecar_and_zero_side_effect_release() {
        assert!(is_zero_side_effect_error_code(ErrorCode::InvalidParams));
        assert!(is_zero_side_effect_error_code(ErrorCode::ResourceBusy));
        assert!(is_zero_side_effect_error_code(ErrorCode::UntrustedProject));
        assert!(is_zero_side_effect_error_code(ErrorCode::KeyringUnavailable));
        assert!(!is_zero_side_effect_error_code(ErrorCode::InternalError));
        assert!(!is_zero_side_effect_error_code(ErrorCode::EnvUnavailable));

        let home = temp_home("wave2-n04-g03-f06");
        let proj = home.join("proj");
        let profile = ProfileConfig::resolve_with_home(&home, Some("w2idem"));
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-idem".into())).unwrap();
        let client = OwnerClient::connect_existing(&profile, Some("ui-idem"))
            .await
            .unwrap();

        let init = client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "IdemProj".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok);

        // N-04: Sidecar JSON `owner-idempotency-bindings.json` MUST NOT exist!
        assert!(
            !profile.data_dir.join("owner-idempotency-bindings.json").exists(),
            "legacy sidecar JSON must never be created"
        );

        // G03: Zero-side-effect InvalidParams failure releases idempotency key so caller can retry cleanly
        let failed = client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::DecisionCreate {
                    question_plain: "Pick an option".into(),
                    context_plain: String::new(),
                    options: vec![],
                },
                Some("idem-g03-release"),
            )
            .await
            .unwrap();
        assert!(!failed.envelope.ok);
        assert_eq!(
            failed.envelope.error.as_ref().unwrap().code,
            ErrorCode::InvalidParams
        );

        // Reusing `idem-g03-release` with valid params MUST succeed because key was released!
        let retried = client
            .dispatch_with_idempotency(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-G03".into()),
                    title: "Valid Card".into(),
                    column: wpmmcc_protocol::BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("idem-g03-release"),
            )
            .await
            .unwrap();
        assert!(retried.envelope.ok, "retry after release failed: {:?}", retried.envelope.error);

        // F-06: Direct lookup endpoint finds the operation by idempotency key
        let looked_up = client
            .get_operation_by_idempotency_key("idem-g03-release")
            .await
            .unwrap()
            .expect("F-06 direct lookup must return OperationRecord");
        assert_eq!(looked_up.operation_id, retried.operation_id);
        assert!(looked_up.project_scope.is_some());
        assert!(looked_up.request_fingerprint.is_some());
        assert!(
            client
                .get_operation_by_idempotency_key("idem-nonexistent")
                .await
                .unwrap()
                .is_none()
        );
        assert!(!profile.data_dir.join("owner-idempotency-bindings.json").exists());

        owner.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }

    #[tokio::test]
    async fn wave2_a5_a6_a7_b6_k22_safe_mode_bounded_wait_restore_drain_watcher_and_lease() {
        let home = temp_home("wave2-owner-suite");
        let proj = home.join("proj");

        // 1. A5: safe_mode flag reflected in handshake & skips auto-watchers
        let safe_profile = ProfileConfig::resolve_with_home(&home, Some("w2safe"));
        let mut safe_owner =
            OwnerServer::start_with_options(safe_profile.clone(), Some("ui-safe".into()), true)
                .unwrap();
        let safe_client = OwnerClient::connect_existing(&safe_profile, Some("ui-safe"))
            .await
            .unwrap();
        assert!(safe_client.handshake().await.unwrap().safe_mode);
        safe_owner.shutdown().await;

        // 2. Normal OwnerServer for A6 / A7 / B6 / K22
        let profile = ProfileConfig::resolve_with_home(&home, Some("w2norm"));
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-norm".into())).unwrap();
        let client = OwnerClient::connect_existing(&profile, Some("ui-norm"))
            .await
            .unwrap();
        assert!(!client.handshake().await.unwrap().safe_mode);

        let init = client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "DrainProj".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok);

        // Create a checkpoint for A7 restore drain test
        let project_id = init.project_id.expect("new project ID");
        let cp = client
            .dispatch(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::VcsCheckpointCreate {
                    note: "before-drain".into(),
                },
            )
            .await
            .unwrap();
        assert!(cp.ok, "checkpoint create failed: {:?}", cp.error);
        let cp_id = cp.data.unwrap()["checkpoint_id"]
            .as_str()
            .unwrap()
            .to_string();

        // K22: Register in-owner watcher cleanly
        client.watch_project(&proj.to_string_lossy()).await.unwrap();
        // B6: Preview lease touch endpoint responds cleanly
        let touched = client
            .preview_touch_lease("web", Some(&proj.to_string_lossy()))
            .await
            .unwrap();
        assert!(!touched); // no running preview proxy yet, returns false cleanly

        // A6 + A7: Launch a ~650ms slow EnvControl(Exec) via bounded wait (100ms) -> 202 Pending!
        let outcome = client
            .dispatch_with_wait(
                &CallerContext::HumanUi,
                Some(&proj),
                CommandRequest::EnvControl {
                    target_service: None,
                    action: wpmmcc_protocol::EnvAction::Exec,
                    command: Some(
                        "python3 -c 'import time; time.sleep(0.65); print(\"slow\")'".into(),
                    ),
                },
                Some("idem-slow-exec"),
                100,
            )
            .await
            .unwrap();

        if let OwnerDispatchOutcome::Pending(pending) = outcome {
            assert!(pending.pending);
            assert_eq!(pending.state, OperationState::Running);

            let conflict_delete = client
                .dispatch(
                    &CallerContext::HumanUi,
                    None,
                    CommandRequest::ProjectDelete {
                        project_id: project_id.clone(),
                        purge_files: false,
                        delete_volumes: false,
                    },
                )
                .await
                .unwrap();
            assert_eq!(conflict_delete.error.unwrap().code, ErrorCode::ResourceBusy);
            assert!(proj.join("wpmmcc.json").is_file());

            // A7: Attempting VcsCheckpointRestore while Exec is running on the same project MUST return ResourceBusy!
            let conflict_restore = client
                .dispatch_with_idempotency(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::VcsCheckpointRestore {
                        checkpoint_id: cp_id.clone(),
                    },
                    Some("idem-restore-drain"),
                )
                .await
                .unwrap();
            assert!(!conflict_restore.envelope.ok);
            assert_eq!(
                conflict_restore.envelope.error.as_ref().unwrap().code,
                ErrorCode::ResourceBusy
            );

            // A6: Wait for the slow operation via `/v1/operations/{id}/wait`
            let waited = client
                .wait_operation(&pending.operation_id, 10_000)
                .await
                .unwrap();
            assert!(waited.completed);
            assert_eq!(waited.operation.state, OperationState::Succeeded);

            // A7 + G03: Because the busy rejection released `idem-restore-drain`, retrying restore now SUCCEEDS!
            let ok_restore = client
                .dispatch_with_idempotency(
                    &CallerContext::HumanUi,
                    Some(&proj),
                    CommandRequest::VcsCheckpointRestore {
                        checkpoint_id: cp_id,
                    },
                    Some("idem-restore-drain"),
                )
                .await
                .unwrap();
            assert!(
                ok_restore.envelope.ok,
                "restore after drain should succeed: {:?}",
                ok_restore.envelope.error
            );
        }

        client.unwatch_project(&proj.to_string_lossy()).await.unwrap();
        owner.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn t02_duplicate_env_up_while_in_flight_joins_same_operation() {
        use std::os::unix::fs::PermissionsExt;

        let home = temp_home("t02-env-up-join");
        let proj = home.join("proj");
        let up_log = home.join("compose-up.log");
        let profile = ProfileConfig::resolve_with_home(&home, Some("t02join"));
        let mut owner = OwnerServer::start(profile.clone(), Some("ui-t02".into())).unwrap();
        let client = OwnerClient::connect_existing(&profile, Some("ui-t02"))
            .await
            .unwrap();

        let init = client
            .dispatch(
                &CallerContext::HumanUi,
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "T02 Join".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok, "init failed: {:?}", init.error);

        // Slow compose Up mock in profile.bin_dir (PATH winner for Owner workers).
        fs::create_dir_all(&profile.bin_dir).unwrap();
        let docker_bin = profile.bin_dir.join("docker");
        fs::write(
            &docker_bin,
            format!(
                r#"#!/bin/sh
echo "ARGS=$*" >> "{log}"
if [ "$1" = "info" ]; then echo "29.0.0"; exit 0; fi
if [ "$1" = "image" ] && [ "$2" = "inspect" ]; then exit 1; fi
slug=""
prev=""
is_cfg=0
is_up=0
for a in "$@"; do
  if [ "$prev" = "-p" ]; then slug="$a"; fi
  if [ "$a" = "config" ]; then is_cfg=1; fi
  if [ "$a" = "up" ]; then is_up=1; fi
  if [ "$a" = "version" ]; then echo "Docker Compose version v2.29.0"; exit 0; fi
  prev="$a"
done
if [ "$is_cfg" = "1" ]; then
  printf '{{"name":"%s","services":{{"web":{{"image":"nginx:alpine"}}}}}}\n' "$slug"
  exit 0
fi
if [ "$is_up" = "1" ]; then
  echo "up-start" >> "{log}"
  sleep 1.4
  echo "up-done" >> "{log}"
  exit 0
fi
echo "ok"
exit 0
"#,
                log = up_log.display()
            ),
        )
        .unwrap();
        fs::set_permissions(&docker_bin, fs::Permissions::from_mode(0o755)).unwrap();

        fs::write(
            proj.join("docker-compose.yml"),
            "services:\n  web:\n    image: nginx:alpine\n",
        )
        .unwrap();
        fs::write(
            proj.join("workspace.toml"),
            r#"schema_version = "1.0"
profile = "script"

[[services]]
id = "web"
label = "Web"
provider = "podman-compose"
workdir = "."
compose_file = "docker-compose.yml"
"#,
        )
        .unwrap();

        let up_req = CommandRequest::EnvControl {
            target_service: Some("web".into()),
            action: EnvAction::Up,
            command: None,
        };

        let first = client
            .dispatch_with_wait(
                &CallerContext::HumanUi,
                Some(&proj),
                up_req.clone(),
                None,
                100,
            )
            .await
            .unwrap();
        let first_op_id = match first {
            OwnerDispatchOutcome::Pending(p) => {
                assert!(p.pending);
                assert_eq!(p.command_id, "env.control");
                p.operation_id
            }
            OwnerDispatchOutcome::Completed(done) => {
                panic!(
                    "expected pending Up (~1.4s), got completed ok={} err={:?}",
                    done.envelope.ok, done.envelope.error
                );
            }
        };

        // Duplicate Up (no idempotency_key) must join the in-flight fingerprint.
        let second = client
            .dispatch_with_wait(
                &CallerContext::HumanUi,
                Some(&proj),
                up_req,
                None,
                100,
            )
            .await
            .unwrap();
        let second_op_id = match second {
            OwnerDispatchOutcome::Pending(p) => p.operation_id,
            OwnerDispatchOutcome::Completed(done) => done.operation_id,
        };
        assert_eq!(
            second_op_id, first_op_id,
            "duplicate in-flight Up must reuse operation_id"
        );

        let waited = client
            .wait_operation(&first_op_id, 15_000)
            .await
            .unwrap();
        assert!(waited.completed);
        assert!(
            matches!(
                waited.operation.state,
                OperationState::Succeeded | OperationState::Unknown | OperationState::Failed
            ),
            "unexpected state {:?}",
            waited.operation.state
        );

        let log = fs::read_to_string(&up_log).unwrap_or_default();
        let up_starts = log.matches("up-start").count();
        assert_eq!(
            up_starts, 1,
            "duplicate join must not launch a second compose up; log={log}"
        );

        owner.shutdown().await;
        let _ = fs::remove_dir_all(home);
    }
}
