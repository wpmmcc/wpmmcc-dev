//! Thin Tauri 2 adapter delegating runtime execution, preview proxies, L3 tickets,
//! and typed events to the single per-profile runtime execution owner (`OwnerClient`).

pub mod shell_log;

use std::io::Write;
use std::path::{Component, Path, PathBuf};
use std::sync::{
    Arc, Mutex as StdMutex, RwLock as StdRwLock,
    atomic::{AtomicBool, Ordering},
};
use std::time::{Duration, Instant};

use axum::{
    Json, Router,
    body::Bytes,
    extract::{Path as AxumPath, Query, Request, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    middleware::{self, Next},
    response::{Html, IntoResponse, Response},
    routing::{get, post},
};
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD as B64, URL_SAFE_NO_PAD},
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use shell_log::DesktopShellLogger;
use specta_typescript::{Number, Typescript, Unknown};
use tauri::{Emitter, Manager, RunEvent};
use tauri_plugin_dialog::DialogExt;
use tauri_plugin_updater::UpdaterExt;
use tauri_specta::{Builder, collect_commands};
use tokio::net::TcpListener;
use uuid::Uuid;
use wpmmcc_core_bus::{
    CallerContext, L3PendingRequest, ProfileConfig, WorkspaceServiceSummary,
    owner::{OwnerClient, is_owner_lock_held},
};
use wpmmcc_protocol::{
    AdvisoryWarning, AgentRunRecord, AgentRunStatus, ArchetypePresetDto, BusEvent, CapabilityAtom,
    CapabilityCatalogReport, CloudTemplatePublishReport, CommandDescriptorDto, CommandEnvelope,
    CommandError, CommandRequest, CommandSurface, ContainerRuleAdvisory, ContainerSynthesisPlan,
    DockerAssistReport, DockerImageInfo, DockerImagesListReport, DockerImagesPruneReport,
    ErrorCode, EventsPollResponse, ExecutionRecord, HardwareReport, IdempotencyMode,
    MirrorCompatIssueDto, MirrorCompatReport, MirrorEndpointHealthDto, MirrorPresetState,
    MirrorProbe, MirrorProviderSummaryDto, MirrorRaceResult, MirrorResolveCandidateDto,
    MirrorResolveReport, MirrorRouteStatusReport, OperationRecord, OperationState,
    P2pEnvCheckReport, PermissionLevel,
    PreviewProxyInfo, PreviewTelemetryEvent, ProfileRuntimeInfo, ProtocolHandshake,
    RegistryOfficialSyncReport, RegistryRefreshReport, RemoteClusterSpecDto,
    RemoteDeployBriefSummary, RemoteDeployReportDto, RemoteDeployStepDto, RemoteLogsReportDto,
    RemoteNodeProbeDto, RemotePlanProfileDto, RemotePlanProposalSummaryDto, RemotePlanReportDto,
    RemoteProbeReportDto, RemoteServiceBindingDto, RemoteStagingLeaseDto,
    RemoteTargetPanelSummary, RemoteTargetSshSummary, RemoteTargetSummaryDto, ResponseMeta,
    RunTargetDef, SetupCheckItem, SetupCheckReport, TemplateLockSummary, WpmmccProject,
};

pub const OFFICIAL_CLOUD_API_BASE_URL: &str = "https://api.wpmmcc.dev";
pub const OFFICIAL_WEB_PORTAL_URL: &str = "https://wpmmcc.dev";
pub const OWNER_MAX_AUTO_RESTARTS_PER_WINDOW: usize = 2;
pub const OWNER_RESTART_WINDOW: Duration = Duration::from_secs(60);
pub const CLOUD_AUTH_CALLBACK_TTL_SECS: u32 = 300;

/// Constant-time string comparison folding length and byte differences without early exit (zero `unsafe`).
pub fn constant_time_str_eq(a: &str, b: &str) -> bool {
    let a_bytes = a.as_bytes();
    let b_bytes = b.as_bytes();
    let max_len = a_bytes.len().max(b_bytes.len());
    let mut diff: usize = a_bytes.len() ^ b_bytes.len();
    for i in 0..max_len {
        let x = a_bytes.get(i).copied().unwrap_or(0);
        let y = b_bytes.get(i).copied().unwrap_or(0);
        diff |= usize::from(x ^ y);
    }
    std::hint::black_box(diff) == 0
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
#[serde(rename_all = "snake_case")]
pub enum OwnerSupervisorPhase {
    Starting,
    Recovering,
    Ready,
    Error,
    Stopped,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct OwnerStatusDto {
    pub state: OwnerSupervisorPhase,
    pub safe_mode: bool,
    pub recent_restarts: u32,
    pub max_restarts_per_window: u32,
    pub last_error: Option<String>,
    pub instance_id: Option<String>,
    pub epoch: Option<String>,
}

/// Explicit supervisor state machine for per-profile Owner lifecycle (`A5`).
#[derive(Debug, Clone)]
pub struct OwnerSupervisorState {
    pub phase: OwnerSupervisorPhase,
    pub safe_mode: bool,
    pub recent_restart_timestamps: Vec<Instant>,
    pub last_error: Option<String>,
}

impl Default for OwnerSupervisorState {
    fn default() -> Self {
        Self::new()
    }
}

impl OwnerSupervisorState {
    pub fn new() -> Self {
        Self {
            phase: OwnerSupervisorPhase::Starting,
            safe_mode: false,
            recent_restart_timestamps: Vec::new(),
            last_error: None,
        }
    }

    pub fn prune_window(&mut self, now: Instant) {
        self.recent_restart_timestamps
            .retain(|ts| now.saturating_duration_since(*ts) < OWNER_RESTART_WINDOW);
    }

    pub fn mark_ready(&mut self) {
        self.phase = OwnerSupervisorPhase::Ready;
        self.last_error = None;
    }

    pub fn mark_error(&mut self, err_msg: String) {
        self.phase = OwnerSupervisorPhase::Error;
        self.last_error = Some(err_msg);
    }

    pub fn mark_stopped(&mut self) {
        self.phase = OwnerSupervisorPhase::Stopped;
    }

    /// Record an owner failure and either return the backoff duration for the next automatic
    /// restart (up to 2 restarts per 60s window: 500ms -> 2000ms) or transition to `Error` and
    /// return `None` once the budget is exhausted.
    pub fn record_failure_and_plan_restart(
        &mut self,
        now: Instant,
        err_msg: String,
    ) -> Option<Duration> {
        self.prune_window(now);
        self.last_error = Some(err_msg);
        if self.recent_restart_timestamps.len() >= OWNER_MAX_AUTO_RESTARTS_PER_WINDOW {
            self.phase = OwnerSupervisorPhase::Error;
            return None;
        }
        self.recent_restart_timestamps.push(now);
        self.phase = OwnerSupervisorPhase::Recovering;
        let attempt = self.recent_restart_timestamps.len();
        let backoff = match attempt {
            1 => Duration::from_millis(500),
            _ => Duration::from_millis(2000),
        };
        Some(backoff)
    }

    /// Reset automatic restart budget for an explicit human-initiated restart (`restart_owner`).
    pub fn reset_for_manual_restart(&mut self, safe_mode: bool) {
        self.recent_restart_timestamps.clear();
        self.safe_mode = safe_mode;
        self.phase = OwnerSupervisorPhase::Starting;
        self.last_error = None;
    }

    pub fn snapshot(
        &mut self,
        now: Instant,
        instance_id: Option<String>,
        epoch: Option<String>,
    ) -> OwnerStatusDto {
        self.prune_window(now);
        OwnerStatusDto {
            state: self.phase,
            safe_mode: self.safe_mode,
            recent_restarts: self.recent_restart_timestamps.len() as u32,
            max_restarts_per_window: OWNER_MAX_AUTO_RESTARTS_PER_WINDOW as u32,
            last_error: self.last_error.clone(),
            instance_id: instance_id.filter(|s| !s.is_empty()),
            epoch: epoch.filter(|s| !s.is_empty()),
        }
    }
}

fn reconstruct_envelope_from_operation(op: &OperationRecord) -> CommandEnvelope<serde_json::Value> {
    if !op.state.is_terminal() {
        return CommandEnvelope::failure(
            &op.command_id,
            op.project_id.clone(),
            CommandError {
                code: ErrorCode::ResourceBusy,
                message: format!(
                    "操作 `{}` 仍在后台执行中 (operation_id={}, state={})",
                    op.command_id,
                    op.operation_id,
                    op.state.as_str()
                ),
                hint: "桌面端已重连并确认该操作仍在执行，请稍候或在操作状态中查看结果，切勿重复发起写操作。"
                    .to_string(),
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
        return CommandEnvelope::success(
            &op.command_id,
            op.project_id.clone(),
            op.result_json
                .clone()
                .unwrap_or_else(|| serde_json::json!({})),
            vec![],
            ResponseMeta::default(),
        );
    }

    let err = op.error.clone().unwrap_or_else(|| CommandError {
        code: ErrorCode::InternalError,
        message: format!(
            "操作 `{}` 已终止 (operation_id={}, state={})",
            op.command_id,
            op.operation_id,
            op.state.as_str()
        ),
        hint: "请检查操作记录详情后再决定是否重试。".to_string(),
        retryable: false,
    });
    CommandEnvelope::failure(&op.command_id, op.project_id.clone(), err, ResponseMeta::default())
}

fn generate_ui_secret() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

fn owner_unavailable_err(msg: &str) -> CommandError {
    CommandError {
        code: ErrorCode::OwnerUnavailable,
        message: msg.to_string(),
        hint: "请检查 runtime owner 进程与 owner.lock 状态后重试。".to_string(),
        retryable: true,
    }
}

fn is_owner_unavailable_or_transport_err(err: &CommandError) -> bool {
    err.code == ErrorCode::OwnerUnavailable
}

fn is_l0_pure_read_request(request: &CommandRequest) -> bool {
    request.permission_level() == PermissionLevel::L0Read
        && request.descriptor().idempotency_mode == IdempotencyMode::PureRead
}

/// Shared connection & lifecycle manager for the per-profile `OwnerServer` (`A-01` / `R-12` / `A5`).
#[derive(Clone)]
pub struct OwnerManager {
    pub profile_cfg: ProfileConfig,
    pub ui_secret: String,
    pub client: Arc<tokio::sync::RwLock<Option<OwnerClient>>>,
    pub startup_error: Arc<StdMutex<Option<CommandError>>>,
    pub current_epoch: Arc<StdMutex<Option<String>>>,
    pub current_instance_id: Arc<StdMutex<Option<String>>>,
    pub resync_events: tokio::sync::broadcast::Sender<BusEvent>,
    pub supervisor: Arc<StdMutex<OwnerSupervisorState>>,
    pub status_events: tokio::sync::broadcast::Sender<OwnerStatusDto>,
    pub watched_project_dir: Arc<StdMutex<Option<String>>>,
    pub cli_bin_override: Option<PathBuf>,
}

impl OwnerManager {
    pub fn new(profile_cfg: ProfileConfig, ui_secret: String) -> Self {
        let (resync_events, _) = tokio::sync::broadcast::channel(64);
        let (status_events, _) = tokio::sync::broadcast::channel(32);
        Self {
            profile_cfg,
            ui_secret,
            client: Arc::new(tokio::sync::RwLock::new(None)),
            startup_error: Arc::new(StdMutex::new(None)),
            current_epoch: Arc::new(StdMutex::new(None)),
            current_instance_id: Arc::new(StdMutex::new(None)),
            resync_events,
            supervisor: Arc::new(StdMutex::new(OwnerSupervisorState::new())),
            status_events,
            watched_project_dir: Arc::new(StdMutex::new(None)),
            cli_bin_override: None,
        }
    }

    #[cfg(test)]
    pub fn from_existing_client(
        profile_cfg: ProfileConfig,
        ui_secret: String,
        client: OwnerClient,
    ) -> Self {
        let epoch = client.daemon_info().epoch.clone();
        let instance_id = client.daemon_info().instance_id.clone();
        let (resync_events, _) = tokio::sync::broadcast::channel(64);
        let (status_events, _) = tokio::sync::broadcast::channel(32);
        let mut sup = OwnerSupervisorState::new();
        sup.mark_ready();
        Self {
            profile_cfg,
            ui_secret,
            client: Arc::new(tokio::sync::RwLock::new(Some(client))),
            startup_error: Arc::new(StdMutex::new(None)),
            current_epoch: Arc::new(StdMutex::new(Some(epoch))),
            current_instance_id: Arc::new(StdMutex::new(Some(instance_id))),
            resync_events,
            supervisor: Arc::new(StdMutex::new(sup)),
            status_events,
            watched_project_dir: Arc::new(StdMutex::new(None)),
            cli_bin_override: None,
        }
    }

    pub fn subscribe_resync_events(&self) -> tokio::sync::broadcast::Receiver<BusEvent> {
        self.resync_events.subscribe()
    }

    pub fn subscribe_status_events(&self) -> tokio::sync::broadcast::Receiver<OwnerStatusDto> {
        self.status_events.subscribe()
    }

    pub fn get_status(&self) -> OwnerStatusDto {
        let inst = self.current_instance_id();
        let ep = self.current_epoch();
        if let Ok(mut sup) = self.supervisor.lock() {
            sup.snapshot(Instant::now(), Some(inst), Some(ep))
        } else {
            OwnerStatusDto {
                state: OwnerSupervisorPhase::Error,
                safe_mode: false,
                recent_restarts: 0,
                max_restarts_per_window: OWNER_MAX_AUTO_RESTARTS_PER_WINDOW as u32,
                last_error: Some("supervisor lock poisoned".to_string()),
                instance_id: None,
                epoch: None,
            }
        }
    }

    fn publish_status(&self) -> OwnerStatusDto {
        let dto = self.get_status();
        let _ = self.status_events.send(dto.clone());
        dto
    }

    fn is_circuit_open(&self) -> Option<String> {
        self.supervisor.lock().ok().and_then(|sup| {
            if matches!(sup.phase, OwnerSupervisorPhase::Error | OwnerSupervisorPhase::Stopped) {
                Some(
                    sup.last_error
                        .clone()
                        .unwrap_or_else(|| "runtime owner 处于停止或熔断错误状态".to_string()),
                )
            } else {
                None
            }
        })
    }

    fn current_safe_mode(&self) -> bool {
        self.supervisor.lock().map(|s| s.safe_mode).unwrap_or(false)
    }

    fn record_owner_identity(&self, instance_id: Option<&str>, epoch: &str) -> bool {
        let prev_epoch = self
            .current_epoch
            .lock()
            .ok()
            .and_then(|mut g| g.replace(epoch.to_string()));
        let prev_instance = if let Some(inst) = instance_id {
            self.current_instance_id
                .lock()
                .ok()
                .and_then(|mut g| g.replace(inst.to_string()))
        } else {
            self.current_instance_id
                .lock()
                .ok()
                .and_then(|g| g.clone())
        };

        let epoch_changed = prev_epoch.as_deref().is_some_and(|p| p != epoch);
        let instance_changed = match (prev_instance.as_deref(), instance_id) {
            (Some(prev), Some(curr)) => prev != curr,
            _ => false,
        };
        let changed = epoch_changed || instance_changed;
        if changed {
            let evt = BusEvent {
                event_id: format!("ev_{}", Uuid::new_v4().simple()),
                epoch: epoch.to_string(),
                seq: 0,
                event: "bus.resync_required".to_string(),
                project_id: None,
                env_id: None,
                execution_id: None,
                detail: serde_json::json!({
                    "reason": "owner_instance_or_epoch_changed",
                    "previous_instance_id": prev_instance,
                    "instance_id": instance_id,
                    "previous_epoch": prev_epoch,
                    "epoch": epoch,
                }),
                resync_required: true,
            };
            let _ = self.resync_events.send(evt);
        }
        changed
    }

    fn set_epoch(&self, epoch: &str) {
        let _ = self.record_owner_identity(None, epoch);
    }

    pub fn current_epoch(&self) -> String {
        self.current_epoch
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default()
    }

    pub fn current_instance_id(&self) -> String {
        self.current_instance_id
            .lock()
            .ok()
            .and_then(|g| g.clone())
            .unwrap_or_default()
    }

    /// Invalidate the cached `OwnerClient` if it still matches `stale` (CAS-safe against concurrent reconnects).
    pub async fn invalidate_cached_client(&self, stale: &OwnerClient) {
        let mut guard = self.client.write().await;
        if guard.as_ref().is_some_and(|c| {
            c.daemon_info().instance_id == stale.daemon_info().instance_id
                && c.daemon_info().listen_addr == stale.daemon_info().listen_addr
        }) {
            *guard = None;
        }
    }

    async fn reattach_watched_project(&self, client: &OwnerClient) {
        let watched = self
            .watched_project_dir
            .lock()
            .ok()
            .and_then(|g| g.clone());
        if let Some(root) = watched {
            let _ = client.watch_project(&root).await;
        }
    }

    pub async fn connect_with_options(&self, safe_mode: bool) -> Result<OwnerClient, CommandError> {
        match connect_or_spawn_desktop_owner_with_options(
            &self.profile_cfg,
            &self.ui_secret,
            self.cli_bin_override.as_deref(),
            safe_mode,
        )
        .await
        {
            Ok(c) => {
                let info = c.daemon_info().clone();
                let _ = self.record_owner_identity(Some(&info.instance_id), &info.epoch);
                if let Ok(mut err_guard) = self.startup_error.lock() {
                    *err_guard = None;
                }
                {
                    let mut guard = self.client.write().await;
                    *guard = Some(c.clone());
                }
                if let Ok(mut sup) = self.supervisor.lock() {
                    sup.safe_mode = safe_mode;
                    sup.mark_ready();
                }
                self.publish_status();
                self.reattach_watched_project(&c).await;
                Ok(c)
            }
            Err(err) => {
                if let Ok(mut err_guard) = self.startup_error.lock() {
                    *err_guard = Some(err.clone());
                }
                if let Ok(mut sup) = self.supervisor.lock() {
                    sup.last_error = Some(err.message.clone());
                }
                self.publish_status();
                Err(err)
            }
        }
    }

    pub async fn connect_initial(&self) -> Result<OwnerClient, CommandError> {
        let safe_mode = self.current_safe_mode();
        self.connect_with_options(safe_mode).await
    }

    /// Explicit user-triggered restart resetting automatic restart budget and optionally enabling `--safe-mode` (`A5`).
    pub async fn restart(&self, safe_mode: bool) -> Result<OwnerStatusDto, CommandError> {
        let prev_client = self.client.read().await.clone();
        if let Some(prev) = &prev_client {
            let shutdown = tokio::time::timeout(Duration::from_secs(2), async {
                prev.shutdown_if_idle().await?;
                for _ in 0..40 {
                    if !is_owner_lock_held(&self.profile_cfg.owner_lock_file) {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                }
                Ok::<(), CommandError>(())
            })
            .await;
            if let Ok(Err(err)) = shutdown
                && err.code == ErrorCode::ResourceBusy
            {
                return Err(err);
            }
            self.invalidate_cached_client(prev).await;
        }

        if let Ok(mut sup) = self.supervisor.lock() {
            sup.reset_for_manual_restart(safe_mode);
        }
        self.publish_status();

        match self.connect_with_options(safe_mode).await {
            Ok(_) => Ok(self.get_status()),
            Err(err) => {
                if let Ok(mut sup) = self.supervisor.lock() {
                    sup.mark_error(err.message.clone());
                }
                self.publish_status();
                Err(err)
            }
        }
    }

    pub async fn get_client(&self) -> Result<OwnerClient, CommandError> {
        {
            let guard = self.client.read().await;
            if let Some(ref c) = *guard {
                return Ok(c.clone());
            }
        }
        if let Some(reason) = self.is_circuit_open() {
            return Err(owner_unavailable_err(&format!(
                "runtime owner 已进入保护/熔断状态，请点击「重启服务」或「安全模式重启」恢复：{reason}"
            )));
        }
        self.connect_initial().await
    }

    /// Invalidate `stale` and reconnect via `OwnerClient::connect_or_spawn_with_options` (`R-12`).
    async fn reconnect_after_failure(&self, stale: &OwnerClient) -> Result<OwnerClient, CommandError> {
        self.invalidate_cached_client(stale).await;
        self.get_client().await
    }

    async fn try_idle_handoff_if_unauthorized(&self, prev: &OwnerClient) -> Option<OwnerClient> {
        if prev.spawned_by_this_client() {
            return None;
        }
        // Only perform idle handoff if the owner actually rejects our `ui_secret`
        // (probe `l3_issue_ticket` with `BoardList`, which hits `check_ui_secret` before `InvalidParams`).
        match prev
            .l3_issue_ticket(None, &CommandRequest::BoardList, 5)
            .await
        {
            Err(err) if err.code == ErrorCode::AuthHumanApprovalRequired => {}
            _ => return None,
        }
        let Ok(active) = prev.list_operations(None, true).await else {
            return None;
        };
        if !active.is_empty() {
            return None;
        }
        if prev.shutdown_if_idle().await.is_err() {
            return None;
        }
        for _ in 0..40 {
            if !is_owner_lock_held(&self.profile_cfg.owner_lock_file) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        let safe_mode = self.current_safe_mode();
        match OwnerClient::connect_or_spawn_with_options(
            &self.profile_cfg,
            Some(&self.ui_secret),
            self.cli_bin_override.as_deref(),
            safe_mode,
        )
        .await
        {
            Ok(fresh) => {
                let info = fresh.daemon_info().clone();
                let _ = self.record_owner_identity(Some(&info.instance_id), &info.epoch);
                let mut guard = self.client.write().await;
                *guard = Some(fresh.clone());
                Some(fresh)
            }
            Err(_) => None,
        }
    }

    pub async fn handshake(&self) -> Result<ProtocolHandshake, CommandError> {
        let client = self.get_client().await?;
        match client.handshake().await {
            Ok(hs) => {
                let _ = self.record_owner_identity(Some(&hs.owner_instance_id), &hs.epoch);
                Ok(hs)
            }
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                let hs = fresh.handshake().await?;
                let _ = self.record_owner_identity(Some(&hs.owner_instance_id), &hs.epoch);
                Ok(hs)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn poll_events(
        &self,
        since_seq: Option<u64>,
        epoch: Option<&str>,
    ) -> Result<EventsPollResponse, CommandError> {
        let client = self.get_client().await?;
        match client.poll_events(since_seq, epoch).await {
            Ok(poll) => {
                self.set_epoch(&poll.epoch);
                Ok(poll)
            }
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                let poll = fresh.poll_events(since_seq, epoch).await?;
                self.set_epoch(&poll.epoch);
                Ok(poll)
            }
            Err(err) => Err(err),
        }
    }

    /// Single-attempt poll used by the A5 supervisor loop so crashes flow through the
    /// sliding-window restart budget instead of silently respawning in a tight loop.
    async fn poll_events_once_supervised(
        &self,
        since_seq: Option<u64>,
        epoch: Option<&str>,
    ) -> Result<EventsPollResponse, CommandError> {
        let client_opt = {
            let guard = self.client.read().await;
            guard.clone()
        };
        let Some(client) = client_opt else {
            return Err(owner_unavailable_err("runtime owner 尚未就绪"));
        };
        match client.poll_events(since_seq, epoch).await {
            Ok(poll) => {
                self.set_epoch(&poll.epoch);
                Ok(poll)
            }
            Err(err) => {
                if is_owner_unavailable_or_transport_err(&err) {
                    self.invalidate_cached_client(&client).await;
                }
                Err(err)
            }
        }
    }

    pub async fn dispatch_human_ui(
        &self,
        project_dir: Option<&Path>,
        request: CommandRequest,
    ) -> Result<CommandEnvelope<serde_json::Value>, CommandError> {
        self.dispatch_human_ui_with_idempotency(project_dir, request, None)
            .await
    }

    /// Dispatch a HumanUi command with `R-12` + `F-06` owner crash/replacement recovery:
    /// - On `OwnerUnavailable` / transport error: invalidate cached `OwnerClient` and reconnect.
    /// - `L0Read` + `PureRead` commands automatically retry ONCE on the freshly reconnected owner.
    /// - Mutating `L1`/`L2`/`L3` commands NEVER blindly replay: if `idempotency_key` is supplied,
    ///   reconciles directly via `GET /v1/operations/by-idempotency-key/{key}` (bypassing the 200-row
    ///   list cap) and handles `Succeeded`, `Failed`/`Cancelled`, and `Running`/`Queued` (`wait_operation`)!
    pub async fn dispatch_human_ui_with_idempotency(
        &self,
        project_dir: Option<&Path>,
        request: CommandRequest,
        idempotency_key: Option<&str>,
    ) -> Result<CommandEnvelope<serde_json::Value>, CommandError> {
        let clean_idem = idempotency_key
            .map(str::trim)
            .filter(|s| !s.is_empty());
        let client = self.get_client().await?;
        let first_attempt = client
            .dispatch_with_idempotency(&CallerContext::HumanUi, project_dir, request.clone(), clean_idem)
            .await;

        let transport_err: Option<CommandError> = match first_attempt {
            Ok(resp) => {
                if !resp.envelope.ok
                    && resp
                        .envelope
                        .error
                        .as_ref()
                        .is_some_and(is_owner_unavailable_or_transport_err)
                {
                    resp.envelope.error
                } else {
                    if !resp.envelope.ok
                        && resp
                            .envelope
                            .error
                            .as_ref()
                            .is_some_and(|e| e.code == ErrorCode::AuthHumanApprovalRequired)
                        && let Some(fresh) = self.try_idle_handoff_if_unauthorized(&client).await
                    {
                        let handoff_resp = fresh
                            .dispatch_with_idempotency(
                                &CallerContext::HumanUi,
                                project_dir,
                                request,
                                clean_idem,
                            )
                            .await?;
                        return Ok(handoff_resp.envelope);
                    }
                    return Ok(resp.envelope);
                }
            }
            Err(err) if is_owner_unavailable_or_transport_err(&err) => Some(err),
            Err(err) => return Err(err),
        };

        let orig_err = transport_err.unwrap_or_else(|| owner_unavailable_err("runtime owner 不可用"));
        let fresh = self.reconnect_after_failure(&client).await?;

        if is_l0_pure_read_request(&request) {
            let retry_resp = fresh
                .dispatch_with_idempotency(
                    &CallerContext::HumanUi,
                    project_dir,
                    request.clone(),
                    clean_idem,
                )
                .await?;
            if !retry_resp.envelope.ok
                && retry_resp
                    .envelope
                    .error
                    .as_ref()
                    .is_some_and(|e| e.code == ErrorCode::AuthHumanApprovalRequired)
                && let Some(handed_off) = self.try_idle_handoff_if_unauthorized(&fresh).await
            {
                let h_resp = handed_off
                    .dispatch_with_idempotency(
                        &CallerContext::HumanUi,
                        project_dir,
                        request,
                        clean_idem,
                    )
                    .await?;
                return Ok(h_resp.envelope);
            }
            return Ok(retry_resp.envelope);
        }

        // F-06: Mutating L1/L2/L3 command — NEVER blindly replay!
        // Query `GET /v1/operations/by-idempotency-key/{key}` directly (no 200-row limit)
        // and reconcile Succeeded, Failed/Cancelled, and Running/Queued (wait up to 45s).
        if let Some(key) = clean_idem
            && request.descriptor().idempotency_mode == IdempotencyMode::IdempotentWithKey
            && let Ok(Some(existing)) = fresh.get_operation_by_idempotency_key(key).await
            && existing.command_id == request.command_id()
        {
            return match existing.state {
                OperationState::Succeeded
                | OperationState::Failed
                | OperationState::Cancelled
                | OperationState::Unknown => Ok(reconstruct_envelope_from_operation(&existing)),
                OperationState::Running | OperationState::Queued => {
                    match fresh.wait_operation(&existing.operation_id, 45_000).await {
                        Ok(waited) => Ok(reconstruct_envelope_from_operation(&waited.operation)),
                        Err(_) => Ok(reconstruct_envelope_from_operation(&existing)),
                    }
                }
            };
        }

        Err(CommandError {
            code: ErrorCode::OwnerUnavailable,
            message: format!(
                "runtime owner 连接中断并已重新连接到新实例 ({})；为避免重复副作用，写操作 `{}` 未自动重放（原错误：{}）",
                fresh.daemon_info().instance_id,
                request.command_id(),
                orig_err.message
            ),
            hint: "桌面端已自动完成重连并触发状态重同步，请确认当前项目状态后再决定是否重新发起该写操作。"
                .to_string(),
            retryable: true,
        })
    }

    pub async fn l3_pending(&self) -> Result<Vec<L3PendingRequest>, CommandError> {
        let client = self.get_client().await?;
        match client.l3_pending().await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.l3_pending().await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn l3_approve(&self, request_id: &str, ttl_secs: u64) -> Result<String, CommandError> {
        let client = self.get_client().await?;
        match client.l3_approve(request_id, ttl_secs).await {
            Ok(t) => Ok(t),
            Err(err) if err.code == ErrorCode::AuthHumanApprovalRequired => {
                if let Some(fresh) = self.try_idle_handoff_if_unauthorized(&client).await {
                    fresh.l3_approve(request_id, ttl_secs).await
                } else {
                    Err(err)
                }
            }
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let _ = self.reconnect_after_failure(&client).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn l3_issue_ticket(
        &self,
        project_dir: Option<&Path>,
        request: &CommandRequest,
        ttl_secs: u64,
    ) -> Result<String, CommandError> {
        let client = self.get_client().await?;
        match client.l3_issue_ticket(project_dir, request, ttl_secs).await {
            Ok(t) => Ok(t),
            Err(err) if err.code == ErrorCode::AuthHumanApprovalRequired => {
                if let Some(fresh) = self.try_idle_handoff_if_unauthorized(&client).await {
                    fresh.l3_issue_ticket(project_dir, request, ttl_secs).await
                } else {
                    Err(err)
                }
            }
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let _ = self.reconnect_after_failure(&client).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn list_operations(
        &self,
        project_dir: Option<&str>,
        active_only: bool,
    ) -> Result<Vec<OperationRecord>, CommandError> {
        let client = self.get_client().await?;
        let pid = resolve_project_id_for_operations(project_dir);
        match client.list_operations(pid.as_deref(), active_only).await {
            Ok(ops) => Ok(ops),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.list_operations(pid.as_deref(), active_only).await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn cancel_operation(&self, operation_id: &str) -> Result<OperationRecord, CommandError> {
        let client = self.get_client().await?;
        match client.cancel_operation(operation_id).await {
            Ok(op) => Ok(op),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let _ = self.reconnect_after_failure(&client).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn list_run_targets(&self, project_dir: &str) -> Result<Vec<RunTargetDef>, CommandError> {
        let client = self.get_client().await?;
        match client.list_run_targets(project_dir).await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.list_run_targets(project_dir).await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn list_workspace_services(
        &self,
        project_dir: &str,
    ) -> Result<Vec<WorkspaceServiceSummary>, CommandError> {
        let client = self.get_client().await?;
        match client.list_workspace_services(project_dir).await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.list_workspace_services(project_dir).await
            }
            Err(err) => Err(err),
        }
    }

    pub async fn preview_start(
        &self,
        service_id: &str,
        upstream_url: &str,
        project_dir: Option<&str>,
    ) -> Result<PreviewProxyInfo, CommandError> {
        let client = self.get_client().await?;
        match client.preview_start(service_id, upstream_url, project_dir).await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let _ = self.reconnect_after_failure(&client).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn preview_stop(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<PreviewProxyInfo, CommandError> {
        let client = self.get_client().await?;
        match client.preview_stop(service_id, project_dir).await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let _ = self.reconnect_after_failure(&client).await;
                Err(err)
            }
            Err(err) => Err(err),
        }
    }

    pub async fn preview_telemetry(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<Vec<PreviewTelemetryEvent>, CommandError> {
        let client = self.get_client().await?;
        match client.preview_telemetry(service_id, project_dir).await {
            Ok(v) => Ok(v),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.preview_telemetry(service_id, project_dir).await
            }
            Err(err) => Err(err),
        }
    }

    /// B6: Renew lease for an active `preview-proxy` instance (non-fatal if none active).
    pub async fn preview_touch_lease(
        &self,
        service_id: &str,
        project_dir: Option<&str>,
    ) -> Result<bool, CommandError> {
        let client = self.get_client().await?;
        client.preview_touch_lease(service_id, project_dir).await
    }

    /// K22: Register a project directory with the single in-owner `ProjectWatcher`.
    pub async fn watch_project(&self, project_dir: &str) -> Result<(), CommandError> {
        let client = self.get_client().await?;
        match client.watch_project(project_dir).await {
            Ok(()) => Ok(()),
            Err(err) if is_owner_unavailable_or_transport_err(&err) => {
                let fresh = self.reconnect_after_failure(&client).await?;
                fresh.watch_project(project_dir).await
            }
            Err(err) => Err(err),
        }
    }

    /// K22: Unregister a project directory from the single in-owner `ProjectWatcher`.
    pub async fn unwatch_project(&self, project_dir: &str) -> Result<bool, CommandError> {
        let client_opt = {
            let guard = self.client.read().await;
            guard.clone()
        };
        let Some(client) = client_opt else {
            return Ok(false);
        };
        client.unwatch_project(project_dir).await
    }

    pub async fn shutdown_if_spawned_and_idle(&self) {
        if let Ok(mut sup) = self.supervisor.lock() {
            sup.mark_stopped();
        }
        let watched = self
            .watched_project_dir
            .lock()
            .ok()
            .and_then(|mut g| g.take());
        let client_opt = {
            let guard = self.client.read().await;
            guard.clone()
        };
        if let Some(client) = client_opt {
            if let Some(root) = watched {
                let _ = client.unwatch_project(&root).await;
            }
            shutdown_desktop_owner_if_idle(&client).await;
        }
    }
}

/// Attach to an existing per-profile owner or spawn `wpmmcc-dev __owner`.
/// If attached to an idle owner lacking `ui_secret`, shuts it down cleanly and respawns with `ui_secret`.
/// If active operations exist on the pre-existing owner, stays attached without killing them.
/// Fails closed with `ErrorCode::OwnerUnavailable` if `owner.lock` is held and `/health` fails/times out.
pub async fn connect_or_spawn_desktop_owner(
    profile_cfg: &ProfileConfig,
    ui_secret: &str,
    cli_bin_override: Option<&Path>,
) -> Result<OwnerClient, CommandError> {
    connect_or_spawn_desktop_owner_with_options(profile_cfg, ui_secret, cli_bin_override, false)
        .await
}

pub async fn connect_or_spawn_desktop_owner_with_options(
    profile_cfg: &ProfileConfig,
    ui_secret: &str,
    cli_bin_override: Option<&Path>,
    safe_mode: bool,
) -> Result<OwnerClient, CommandError> {
    let client = OwnerClient::connect_or_spawn_with_options(
        profile_cfg,
        Some(ui_secret),
        cli_bin_override,
        safe_mode,
    )
    .await?;
    if client.spawned_by_this_client() {
        return Ok(client);
    }

    // Check whether the pre-existing owner accepts our in-memory `ui_secret`.
    // Probing `l3_issue_ticket` with `BoardList` hits `check_ui_secret` before touching SQLite.
    let probe = client
        .l3_issue_ticket(None, &CommandRequest::BoardList, 5)
        .await;
    if let Err(err) = probe
        && err.code == ErrorCode::AuthHumanApprovalRequired
        && let Ok(active_ops) = client.list_operations(None, true).await
        && active_ops.is_empty()
        && client.shutdown_if_idle().await.is_ok()
    {
        for _ in 0..40 {
            if !is_owner_lock_held(&profile_cfg.owner_lock_file) {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        return OwnerClient::connect_or_spawn_with_options(
            profile_cfg,
            Some(ui_secret),
            cli_bin_override,
            safe_mode,
        )
        .await;
    }

    Ok(client)
}

async fn shutdown_desktop_owner_if_idle(client: &OwnerClient) {
    if !client.spawned_by_this_client() {
        return;
    }
    let _ = tokio::time::timeout(Duration::from_secs(2), async {
        if let Ok(active_ops) = client.list_operations(None, true).await
            && active_ops.is_empty()
            && client.shutdown_if_idle().await.is_ok()
        {
            for _ in 0..40 {
                if !is_owner_lock_held(&client.profile().owner_lock_file) {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }
    })
    .await;
}

fn resolve_project_id_for_operations(project_dir: Option<&str>) -> Option<String> {
    let raw = project_dir.map(str::trim).filter(|s| !s.is_empty())?;
    let manifest_path = Path::new(raw).join("wpmmcc.json");
    if manifest_path.is_file()
        && let Ok(text) = std::fs::read_to_string(&manifest_path)
        && let Ok(proj) = serde_json::from_str::<WpmmccProject>(&text)
    {
        return Some(proj.project_id);
    }
    Some(raw.to_string())
}

/// K26: Refresh live `ProfileRuntimeInfo` from `ProfileConfig` + `storage-override.json`.
pub fn refresh_profile_info(
    profile_cfg: &ProfileConfig,
    store: &StdRwLock<ProfileRuntimeInfo>,
    migrated_runtimes_dir: Option<&str>,
) -> ProfileRuntimeInfo {
    if let Some(dir) = migrated_runtimes_dir.map(str::trim).filter(|s| !s.is_empty()) {
        profile_cfg.set_effective_runtimes_dir(PathBuf::from(dir));
    } else if let Ok(raw) = std::fs::read_to_string(profile_cfg.data_dir.join("storage-override.json"))
        && let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw)
        && let Some(dir) = parsed
            .get("runtimes_dir")
            .and_then(|v| v.as_str())
            .map(str::trim)
            .filter(|s| !s.is_empty())
    {
        profile_cfg.set_effective_runtimes_dir(PathBuf::from(dir));
    }
    let fresh = profile_cfg.to_runtime_info();
    if let Ok(mut guard) = store.write() {
        *guard = fresh.clone();
    }
    fresh
}

pub struct AppState {
    pub owner: OwnerManager,
    pub profile_info: Arc<StdRwLock<ProfileRuntimeInfo>>,
    pub shell_logger: DesktopShellLogger,
    pub event_pump_task: StdMutex<Option<tauri::async_runtime::JoinHandle<()>>>,
    pub auth_callback_cancel: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    pub ui_e2e_report_path: Option<PathBuf>,
    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    pub native_window_meta: StdMutex<Option<serde_json::Value>>,
}

#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct DeeplinkAuthPayload {
    pub api_url: String,
    pub email: String,
    pub token: String,
    #[serde(default)]
    pub code: Option<String>,
}

/// K30 / B5: Event emitted to React when the loopback HTTP PKCE callback completes.
/// Never triggers silent login; React MUST display ConfirmL3Modal first.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct CloudAuthCallbackPayload {
    pub code: String,
    pub code_verifier: String,
    pub api_url: String,
    pub source: String,
    pub allow_custom_api_url: bool,
}

/// K30 / B5: Returned by `start_desktop_cloud_auth` so UI opens web-portal with PKCE params.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct DesktopCloudAuthStartDto {
    pub callback_url: String,
    pub code_challenge: String,
    pub state: String,
    pub api_base_url: String,
    pub authorize_url: String,
    pub expires_in_secs: u32,
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct WorkspaceServiceBrief {
    pub id: String,
    pub label: String,
    pub provider: String,
    pub port: Option<u32>,
    pub health_url: Option<String>,
}

impl From<WorkspaceServiceSummary> for WorkspaceServiceBrief {
    fn from(s: WorkspaceServiceSummary) -> Self {
        Self {
            id: s.id,
            label: s.label,
            provider: s.provider,
            port: s.port,
            health_url: s.health_url,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, specta::Type)]
pub struct UpdateCheckDto {
    pub current_version: String,
    pub update_available: bool,
    pub latest_version: Option<String>,
    pub endpoint_configured: bool,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct UpdateInstallDto {
    pub installed: bool,
    pub version: Option<String>,
    pub detail: String,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct L3PendingRequestDto {
    pub request_id: String,
    pub command_id: String,
    pub project_dir: Option<String>,
    pub project_scope: String,
    pub params_sha256: String,
    pub request_json: String,
    #[specta(type = Number)]
    pub created_at_ms: i64,
    #[specta(type = Number)]
    pub expires_at_ms: i64,
    pub status: String,
}

impl From<L3PendingRequest> for L3PendingRequestDto {
    fn from(req: L3PendingRequest) -> Self {
        Self {
            request_id: req.request_id,
            command_id: req.command_id,
            project_dir: req.project_dir,
            project_scope: req.project_scope,
            params_sha256: req.params_sha256,
            request_json: req.request_json,
            created_at_ms: req.created_at_ms,
            expires_at_ms: req.expires_at_ms,
            status: req.status,
        }
    }
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, specta::Type)]
pub struct L3ApprovalTicketDto {
    pub ok: bool,
    pub request_id: Option<String>,
    pub ticket: String,
    #[specta(type = Number)]
    pub ttl_secs: u64,
}

#[derive(serde::Serialize, serde::Deserialize, specta::Type)]
#[serde(transparent)]
pub struct JsonPayload(#[specta(type = Unknown)] pub serde_json::Value);

/// Concrete non-generic envelope for `run_hardware_doctor` so `tauri-specta` emits exact TS types.
#[derive(serde::Serialize, specta::Type)]
pub struct HardwareDoctorResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<HardwareReport>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

/// Concrete non-generic envelope for `dispatch_command` so `tauri-specta` emits exact TS types.
#[derive(serde::Serialize, specta::Type)]
pub struct DynamicCommandResponse {
    pub protocol_version: String,
    pub ok: bool,
    pub command_id: String,
    pub project_id: Option<String>,
    pub advisory_warnings: Vec<AdvisoryWarning>,
    pub data: Option<JsonPayload>,
    pub error: Option<CommandError>,
    pub meta: ResponseMeta,
}

#[tauri::command]
#[specta::specta]
fn get_profile_info(state: tauri::State<'_, AppState>) -> ProfileRuntimeInfo {
    refresh_profile_info(&state.owner.profile_cfg, &state.profile_info, None)
}

#[tauri::command]
#[specta::specta]
fn get_owner_status(state: tauri::State<'_, AppState>) -> OwnerStatusDto {
    state.owner.get_status()
}

#[tauri::command]
#[specta::specta]
async fn restart_owner(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    safe_mode: bool,
) -> Result<OwnerStatusDto, String> {
    state.shell_logger.log_line(
        "INFO",
        "supervisor",
        &format!("manual restart_owner requested (safe_mode={safe_mode})"),
    );
    match state.owner.restart(safe_mode).await {
        Ok(status) => {
            let _ = app.emit("wpmmcc://owner-status", status.clone());
            Ok(status)
        }
        Err(err) => {
            let status = state.owner.get_status();
            let _ = app.emit("wpmmcc://owner-status", status);
            state.shell_logger.log_line(
                "ERROR",
                "supervisor",
                &format!("manual restart_owner failed: {}", err.message),
            );
            Err(err.message)
        }
    }
}

fn read_redacted_log_tail(path: &Path, max_lines: usize, max_bytes: usize) -> Vec<String> {
    let Ok(raw) = std::fs::read(path) else {
        return vec![];
    };
    let slice = if raw.len() > max_bytes {
        &raw[raw.len() - max_bytes..]
    } else {
        &raw[..]
    };
    let text = String::from_utf8_lossy(slice);
    let redacted = wpmmcc_env_providers::redact_secrets(&text);
    let mut lines: Vec<String> = redacted.lines().map(ToString::to_string).collect();
    if lines.len() > max_lines {
        let start = lines.len() - max_lines;
        lines = lines.split_off(start);
    }
    lines
}

/// A10: Owner-down fallback diagnostics bundle writer usable even when Owner is dead or in `error` state.
pub fn export_fallback_diagnostics_inner(
    profile_cfg: &ProfileConfig,
    profile_info: &ProfileRuntimeInfo,
    owner_status: &OwnerStatusDto,
    shell_logger: &DesktopShellLogger,
) -> Result<String, String> {
    std::fs::create_dir_all(&profile_cfg.logs_dir)
        .map_err(|e| format!("无法创建日志目录 {}: {e}", profile_cfg.logs_dir.display()))?;

    let ts = chrono::Utc::now().format("%Y%m%dT%H%M%SZ");
    let unique = &Uuid::new_v4().simple().to_string()[..8];
    let out_path = profile_cfg
        .logs_dir
        .join(format!("fallback-diagnostics-{ts}-{unique}.json"));

    let shell_log_tail = read_redacted_log_tail(&shell_logger.active_log_path(), 200, 64 * 1024);
    let owner_log_tail = read_redacted_log_tail(&profile_cfg.logs_dir.join("owner.log"), 150, 32 * 1024);
    let redacted_last_error = owner_status
        .last_error
        .as_deref()
        .map(wpmmcc_env_providers::redact_secrets);

    let payload = serde_json::json!({
        "mode": "fallback_shell_diagnostics",
        "generated_at": chrono::Utc::now().to_rfc3339(),
        "os": std::env::consts::OS,
        "arch": std::env::consts::ARCH,
        "profile_info": profile_info,
        "owner_status": {
            "state": owner_status.state,
            "safe_mode": owner_status.safe_mode,
            "recent_restarts": owner_status.recent_restarts,
            "max_restarts_per_window": owner_status.max_restarts_per_window,
            "last_error": redacted_last_error,
            "instance_id": owner_status.instance_id,
            "epoch": owner_status.epoch,
        },
        "daemon_file_exists": profile_cfg.daemon_file.is_file(),
        "owner_lock_held": is_owner_lock_held(&profile_cfg.owner_lock_file),
        "desktop_shell_log_tail": shell_log_tail,
        "owner_log_tail": owner_log_tail,
    });

    let serialized = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("序列化降级诊断包失败: {e}"))?;
    let mut opts = std::fs::OpenOptions::new();
    opts.create(true).write(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts
        .open(&out_path)
        .map_err(|e| format!("创建降级诊断包失败 ({}): {e}", out_path.display()))?;
    file.write_all(serialized.as_bytes())
        .and_then(|_| file.flush())
        .map_err(|e| format!("写入降级诊断包失败 ({}): {e}", out_path.display()))?;

    let out_str = out_path.to_string_lossy().to_string();
    shell_logger.log_line(
        "INFO",
        "diagnostics",
        &format!("exported fallback diagnostics bundle to {out_str}"),
    );
    Ok(out_str)
}

#[tauri::command]
#[specta::specta]
async fn export_fallback_diagnostics(state: tauri::State<'_, AppState>) -> Result<String, String> {
    let profile_info = refresh_profile_info(&state.owner.profile_cfg, &state.profile_info, None);
    let owner_status = state.owner.get_status();
    let profile_cfg = state.owner.profile_cfg.clone();
    let shell_logger = state.shell_logger.clone();
    tokio::task::spawn_blocking(move || {
        export_fallback_diagnostics_inner(&profile_cfg, &profile_info, &owner_status, &shell_logger)
    })
    .await
    .map_err(|e| format!("导出降级诊断包任务异常: {e}"))?
}

async fn run_hardware_doctor_inner(owner: &OwnerManager) -> HardwareDoctorResponse {
    let raw: CommandEnvelope<serde_json::Value> = match owner
        .dispatch_human_ui(None, CommandRequest::HwDoctor)
        .await
    {
        Ok(env) => env,
        Err(err) => CommandEnvelope::failure("hw.doctor", None, err, ResponseMeta::default()),
    };
    let data = raw
        .data
        .and_then(|v| serde_json::from_value::<HardwareReport>(v).ok());
    HardwareDoctorResponse {
        protocol_version: raw.protocol_version,
        ok: raw.ok && data.is_some(),
        command_id: raw.command_id,
        project_id: raw.project_id,
        advisory_warnings: raw.advisory_warnings,
        data,
        error: raw.error,
        meta: raw.meta,
    }
}

async fn dispatch_command_inner(
    owner: &OwnerManager,
    profile_info_store: Option<&StdRwLock<ProfileRuntimeInfo>>,
    shell_logger: Option<&DesktopShellLogger>,
    project_dir: Option<String>,
    request: CommandRequest,
    idempotency_key: Option<String>,
) -> DynamicCommandResponse {
    let path_opt = project_dir
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .map(PathBuf::from);
    let is_hw_migrate = matches!(request, CommandRequest::HwMigrateStorage { .. });
    let command_id = request.command_id().to_string();

    // F-06: Preserve caller-supplied user-intent idempotency key; generate a per-call key
    // for idempotent mutating commands when omitted so reconnect reconciliation always works.
    let effective_idem = idempotency_key
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            if !is_l0_pure_read_request(&request)
                && request.descriptor().idempotency_mode == IdempotencyMode::IdempotentWithKey
            {
                Some(format!("ui_{}", Uuid::new_v4().simple()))
            } else {
                None
            }
        });

    let raw = match owner
        .dispatch_human_ui_with_idempotency(
            path_opt.as_deref(),
            request,
            effective_idem.as_deref(),
        )
        .await
    {
        Ok(env) => {
            if !env.ok
                && let Some(ref err) = env.error
                && matches!(err.code, ErrorCode::OwnerUnavailable | ErrorCode::InternalError)
                && let Some(logger) = shell_logger
            {
                logger.log_line(
                    "ERROR",
                    "ipc",
                    &format!("command `{command_id}` failed [{:?}]: {}", err.code, err.message),
                );
            }
            if is_hw_migrate
                && env.ok
                && let Some(store) = profile_info_store
            {
                let migrated_dir = env
                    .data
                    .as_ref()
                    .and_then(|d| d.get("new_runtimes_dir"))
                    .and_then(|v| v.as_str());
                let _ = refresh_profile_info(&owner.profile_cfg, store, migrated_dir);
            }
            env
        }
        Err(err) => {
            if let Some(logger) = shell_logger {
                logger.log_line(
                    "ERROR",
                    "ipc",
                    &format!("dispatch `{command_id}` IPC error [{:?}]: {}", err.code, err.message),
                );
            }
            CommandEnvelope::failure(command_id, None, err, ResponseMeta::default())
        }
    };
    DynamicCommandResponse {
        protocol_version: raw.protocol_version,
        ok: raw.ok,
        command_id: raw.command_id,
        project_id: raw.project_id,
        advisory_warnings: raw.advisory_warnings,
        data: raw.data.map(JsonPayload),
        error: raw.error,
        meta: raw.meta,
    }
}

fn validate_registered_or_valid_project_dir(project_dir: &str) -> Option<PathBuf> {
    let trimmed = project_dir.trim();
    if trimmed.is_empty() {
        return None;
    }
    let canon = std::fs::canonicalize(Path::new(trimmed)).ok()?;
    if !canon.is_dir() {
        return None;
    }
    let manifest = canon.join("wpmmcc.json");
    if !manifest.is_file() {
        return None;
    }
    let canon_manifest = std::fs::canonicalize(&manifest).ok()?;
    if !canon_manifest.starts_with(&canon) || !canon_manifest.is_file() {
        return None;
    }
    Some(canon)
}

async fn list_run_targets_inner(owner: &OwnerManager, project_dir: &str) -> Vec<RunTargetDef> {
    if project_dir.trim().is_empty() {
        return vec![];
    }
    owner.list_run_targets(project_dir).await.unwrap_or_default()
}

async fn list_workspace_services_inner(
    owner: &OwnerManager,
    project_dir: &str,
) -> Vec<WorkspaceServiceBrief> {
    if project_dir.trim().is_empty() {
        return vec![];
    }
    owner
        .list_workspace_services(project_dir)
        .await
        .unwrap_or_default()
        .into_iter()
        .map(WorkspaceServiceBrief::from)
        .collect()
}

#[tauri::command]
#[specta::specta]
async fn get_owner_handshake(
    state: tauri::State<'_, AppState>,
) -> Result<ProtocolHandshake, CommandError> {
    state.owner.handshake().await
}

#[tauri::command]
#[specta::specta]
async fn list_operations(
    state: tauri::State<'_, AppState>,
    project_dir: Option<String>,
    active_only: bool,
) -> Result<Vec<OperationRecord>, CommandError> {
    state
        .owner
        .list_operations(project_dir.as_deref(), active_only)
        .await
}

#[tauri::command]
#[specta::specta]
async fn cancel_operation(
    state: tauri::State<'_, AppState>,
    operation_id: String,
) -> Result<OperationRecord, CommandError> {
    state.owner.cancel_operation(&operation_id).await
}

#[tauri::command]
#[specta::specta]
async fn run_hardware_doctor(state: tauri::State<'_, AppState>) -> Result<HardwareDoctorResponse, String> {
    Ok(run_hardware_doctor_inner(&state.owner).await)
}

#[tauri::command]
#[specta::specta]
async fn dispatch_command(
    state: tauri::State<'_, AppState>,
    project_dir: Option<String>,
    request: CommandRequest,
    idempotency_key: Option<String>,
) -> Result<DynamicCommandResponse, String> {
    Ok(dispatch_command_inner(
        &state.owner,
        Some(&state.profile_info),
        Some(&state.shell_logger),
        project_dir,
        request,
        idempotency_key,
    )
    .await)
}

#[tauri::command]
#[specta::specta]
async fn list_run_targets(
    state: tauri::State<'_, AppState>,
    project_dir: String,
) -> Result<Vec<RunTargetDef>, String> {
    Ok(list_run_targets_inner(&state.owner, &project_dir).await)
}

#[tauri::command]
#[specta::specta]
async fn list_workspace_services(
    state: tauri::State<'_, AppState>,
    project_dir: String,
) -> Result<Vec<WorkspaceServiceBrief>, String> {
    Ok(list_workspace_services_inner(&state.owner, &project_dir).await)
}

#[tauri::command]
#[specta::specta]
async fn pick_directory(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .blocking_pick_folder()
            .and_then(|fp| fp.into_path().ok())
            .map(|p| p.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("打开文件夹选择框失败: {e}"))?;
    Ok(picked)
}

#[tauri::command]
#[specta::specta]
async fn pick_file(app: tauri::AppHandle) -> Result<Option<String>, String> {
    let picked = tokio::task::spawn_blocking(move || {
        app.dialog()
            .file()
            .blocking_pick_file()
            .and_then(|fp| fp.into_path().ok())
            .map(|p| p.to_string_lossy().to_string())
    })
    .await
    .map_err(|e| format!("打开文件选择框失败: {e}"))?;
    Ok(picked)
}

#[tauri::command]
#[specta::specta]
fn parse_deeplink_auth(url: String) -> Option<DeeplinkAuthPayload> {
    parse_deeplink_auth_url(&url)
}

/// Pure-Rust parser supporting both `wpmmcc://auth/callback` and `wpmmcc-dev://auth/callback`.
/// K30: Defaults missing `api_url` to official `https://api.wpmmcc.dev` (NEVER plaintext `http://127.0.0.1:8787`),
/// and supports both 60s single-use `code` and legacy `token` parameters for confirmation-modal review.
pub fn parse_deeplink_auth_url(raw: &str) -> Option<DeeplinkAuthPayload> {
    let trimmed = raw.trim();
    let rest = trimmed
        .strip_prefix("wpmmcc://auth/callback")
        .or_else(|| trimmed.strip_prefix("wpmmcc-dev://auth/callback"))?;
    let query = rest.strip_prefix('?').or_else(|| rest.strip_prefix("/?"))?;
    let mut api_url = None;
    let mut email = None;
    let mut token = None;
    let mut code = None;

    for pair in query.split('&') {
        if pair.is_empty() {
            continue;
        }
        let (k, v) = pair.split_once('=')?;
        let key = percent_decode(k.trim());
        let val = percent_decode(v.trim());
        if val.is_empty() {
            continue;
        }
        match key.as_str() {
            "api_url" => api_url = Some(val),
            "email" => email = Some(val),
            "token" => token = Some(val),
            "code" => code = Some(val),
            _ => {}
        }
    }

    let resolved_api_url = api_url.unwrap_or_else(|| OFFICIAL_CLOUD_API_BASE_URL.to_string());
    if let Some(exchange_code) = code {
        return Some(DeeplinkAuthPayload {
            api_url: resolved_api_url,
            email: email.unwrap_or_default(),
            token: String::new(),
            code: Some(exchange_code),
        });
    }

    Some(DeeplinkAuthPayload {
        api_url: resolved_api_url,
        email: email?,
        token: token?,
        code: None,
    })
}

fn percent_decode(input: &str) -> String {
    let mut bytes = Vec::with_capacity(input.len());
    let raw = input.as_bytes();
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'%'
            && i + 2 < raw.len()
            && let (Some(h), Some(l)) = (hex_val(raw[i + 1]), hex_val(raw[i + 2]))
        {
            bytes.push((h << 4) | l);
            i += 3;
            continue;
        }
        if raw[i] == b'+' {
            bytes.push(b' ');
        } else {
            bytes.push(raw[i]);
        }
        i += 1;
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn url_encode_query_component(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn is_loopback_http_url(parsed: &tauri::Url) -> bool {
    parsed.scheme() == "http"
        && matches!(
            parsed.host_str(),
            Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
        )
}

/// K30 / B5: Validate cloud API URL against official HTTPS allowlist, optional custom HTTPS,
/// or loopback in dev/test mode.
pub fn validate_desktop_cloud_api_url(
    raw: &str,
    allow_custom_api_url: bool,
    allow_loopback_dev: bool,
) -> Result<String, String> {
    let trimmed = raw.trim().trim_end_matches('/');
    if trimmed.is_empty() {
        return Err("云端 API 地址不能为空".to_string());
    }
    let parsed = tauri::Url::parse(trimmed)
        .map_err(|e| format!("无效的云端 API 地址 `{trimmed}`: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("云端 API 地址禁止内嵌用户名或密码凭据".to_string());
    }
    if trimmed.eq_ignore_ascii_case(OFFICIAL_CLOUD_API_BASE_URL) {
        return Ok(OFFICIAL_CLOUD_API_BASE_URL.to_string());
    }
    if is_loopback_http_url(&parsed) {
        if allow_loopback_dev || allow_custom_api_url {
            return Ok(trimmed.to_string());
        }
        return Err(format!(
            "当前模式禁止连接本地回环云端 API `{trimmed}`，请使用官方地址 `{OFFICIAL_CLOUD_API_BASE_URL}` 或启用自定义服务器开关"
        ));
    }
    if !allow_custom_api_url {
        return Err(format!(
            "默认仅放行官方 HTTPS 云端 API（{OFFICIAL_CLOUD_API_BASE_URL}），已拒绝非官方地址 `{trimmed}`"
        ));
    }
    if parsed.scheme() != "https" {
        return Err(format!(
            "自定义云端 API 地址必须使用 HTTPS 协议，已拒绝 `{trimmed}`"
        ));
    }
    Ok(trimmed.to_string())
}

fn validate_web_portal_url(
    raw: Option<&str>,
    allow_custom_api_url: bool,
    allow_loopback_dev: bool,
) -> Result<String, String> {
    let Some(trimmed) = raw.map(|s| s.trim().trim_end_matches('/')).filter(|s| !s.is_empty()) else {
        return Ok(OFFICIAL_WEB_PORTAL_URL.to_string());
    };
    let parsed = tauri::Url::parse(trimmed)
        .map_err(|e| format!("无效的官网登录门户地址 `{trimmed}`: {e}"))?;
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("官网门户地址禁止内嵌凭据".to_string());
    }
    if trimmed.eq_ignore_ascii_case(OFFICIAL_WEB_PORTAL_URL) {
        return Ok(OFFICIAL_WEB_PORTAL_URL.to_string());
    }
    if is_loopback_http_url(&parsed) && (allow_loopback_dev || allow_custom_api_url) {
        return Ok(trimmed.to_string());
    }
    if parsed.scheme() == "https" && allow_custom_api_url {
        return Ok(trimmed.to_string());
    }
    Err(format!(
        "仅允许打开官方 HTTPS 登录门户（{OFFICIAL_WEB_PORTAL_URL}）或经显式允许的自定义 HTTPS/本地开发地址，已拒绝 `{trimmed}`"
    ))
}

fn generate_pkce_verifier() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 48];
    rng.fill(&mut buf)
        .map_err(|_| "生成 PKCE 随机数失败".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn compute_pkce_s256_challenge(verifier: &str) -> String {
    let digest = Sha256::digest(verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(digest)
}

fn generate_random_state() -> Result<String, String> {
    let rng = SystemRandom::new();
    let mut buf = [0u8; 32];
    rng.fill(&mut buf)
        .map_err(|_| "生成登录 state 随机数失败".to_string())?;
    Ok(URL_SAFE_NO_PAD.encode(buf))
}

fn generate_random_alphanumeric(len: usize) -> Result<String, String> {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let max_valid = (256usize / ALPHABET.len()) * ALPHABET.len();
    let rng = SystemRandom::new();
    let mut out = String::with_capacity(len);
    let mut buf = [0u8; 64];
    while out.len() < len {
        rng.fill(&mut buf)
            .map_err(|_| "生成回调 nonce 随机数失败".to_string())?;
        for &b in &buf {
            if (b as usize) < max_valid {
                out.push(ALPHABET[(b as usize) % ALPHABET.len()] as char);
                if out.len() == len {
                    break;
                }
            }
        }
    }
    Ok(out)
}

#[derive(Debug, Default, serde::Deserialize)]
struct LoopbackAuthCallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    api_url: Option<String>,
}

struct LoopbackAuthCallbackState {
    expected_nonce: String,
    expected_state: String,
    code_verifier: String,
    expected_api_base_url: String,
    allow_custom_api_url: bool,
    allow_loopback_dev: bool,
    consumed: AtomicBool,
    on_callback: Arc<dyn Fn(CloudAuthCallbackPayload) + Send + Sync>,
    shutdown_tx: StdMutex<Option<tokio::sync::oneshot::Sender<()>>>,
}

fn auth_callback_html_response(status: StatusCode, title: &str, body_msg: &str) -> Response {
    let html = format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"utf-8\" /><title>{title}</title>\
        <style>body{{font-family:-apple-system,BlinkMacSystemFont,sans-serif;background:#f8fafc;color:#0f172a;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0;}}\
        .card{{max-width:440px;background:#fff;border:1px solid #e2e8f0;border-radius:16px;padding:28px;box-shadow:0 8px 30px rgba(15,23,42,.06);}}\
        h1{{font-size:18px;margin:0 0 10px 0;}}p{{font-size:14px;line-height:1.6;color:#475569;margin:0;}}</style></head>\
        <body><div class=\"card\"><h1>{title}</h1><p>{body_msg}</p></div></body></html>"
    );
    let mut resp = (status, Html(html)).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn handle_loopback_auth_callback(
    State(state): State<Arc<LoopbackAuthCallbackState>>,
    AxumPath(nonce): AxumPath<String>,
    Query(query): Query<LoopbackAuthCallbackQuery>,
) -> Response {
    if !constant_time_str_eq(nonce.trim(), &state.expected_nonce) {
        return auth_callback_html_response(
            StatusCode::NOT_FOUND,
            "无效的授权回调路径",
            "未匹配到当前有效的登录会话，请回到 wpmmcc-dev 桌面端重新发起授权登录。",
        );
    }
    let received_state = query.state.as_deref().map(str::trim).unwrap_or("");
    if received_state.is_empty() || !constant_time_str_eq(received_state, &state.expected_state) {
        return auth_callback_html_response(
            StatusCode::BAD_REQUEST,
            "登录状态校验失败 (state mismatch)",
            "安全校验未通过，请求已被拦截。请回到 wpmmcc-dev 桌面端重新发起授权登录。",
        );
    }
    let code = query.code.as_deref().map(str::trim).unwrap_or("");
    if code.is_empty() {
        return auth_callback_html_response(
            StatusCode::BAD_REQUEST,
            "缺少一次性登录换取码",
            "回调参数缺少 code，请回到 wpmmcc-dev 桌面端重新发起授权登录。",
        );
    }
    let resolved_api_url = match query.api_url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw_api) => match validate_desktop_cloud_api_url(
            raw_api,
            state.allow_custom_api_url,
            state.allow_loopback_dev,
        ) {
            Ok(valid) => valid,
            Err(_) => {
                return auth_callback_html_response(
                    StatusCode::BAD_REQUEST,
                    "拒绝非允许的云端 API 地址",
                    "回调中的云端 API 地址不符合当前安全策略，请求已被拦截。",
                );
            }
        },
        None => state.expected_api_base_url.clone(),
    };

    if state.consumed.swap(true, Ordering::SeqCst) {
        return auth_callback_html_response(
            StatusCode::GONE,
            "授权回调已失效",
            "该一次性回调链接已被使用，请勿重复提交。",
        );
    }

    (state.on_callback)(CloudAuthCallbackPayload {
        code: code.to_string(),
        code_verifier: state.code_verifier.clone(),
        api_url: resolved_api_url,
        source: "loopback".to_string(),
        allow_custom_api_url: state.allow_custom_api_url,
    });

    if let Ok(mut guard) = state.shutdown_tx.lock()
        && let Some(tx) = guard.take()
    {
        let _ = tx.send(());
    }

    auth_callback_html_response(
        StatusCode::OK,
        "请返回 wpmmcc-dev 桌面端确认登录",
        "桌面端已收到一次性 PKCE 授权码，正在等待你在应用内确认目标服务器与账号后完成绑定。你可以安全关闭此浏览器标签页。",
    )
}

async fn spawn_loopback_pkce_callback_server<F>(
    api_base_url: String,
    allow_custom_api_url: bool,
    web_portal_url: Option<String>,
    allow_loopback_dev: bool,
    ttl: Duration,
    on_callback: F,
) -> Result<(DesktopCloudAuthStartDto, tokio::sync::oneshot::Sender<()>), String>
where
    F: Fn(CloudAuthCallbackPayload) + Send + Sync + 'static,
{
    let validated_api =
        validate_desktop_cloud_api_url(&api_base_url, allow_custom_api_url, allow_loopback_dev)?;
    let validated_portal =
        validate_web_portal_url(web_portal_url.as_deref(), allow_custom_api_url, allow_loopback_dev)?;
    let code_verifier = generate_pkce_verifier()?;
    let code_challenge = compute_pkce_s256_challenge(&code_verifier);
    let state_token = generate_random_state()?;
    let nonce = generate_random_alphanumeric(24)?;

    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .map_err(|e| format!("无法绑定本机回环登录回调端口: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("获取本机回环回调端口失败: {e}"))?;
    let callback_url = format!("http://127.0.0.1:{}/auth/callback/{nonce}", addr.port());

    let device_name = format!("wpmmcc-desktop-{}", std::env::consts::OS);
    let authorize_url = format!(
        "{validated_portal}/?desktop_callback={}&state={}&code_challenge={}&code_challenge_method=S256&device_name={}",
        url_encode_query_component(&callback_url),
        url_encode_query_component(&state_token),
        url_encode_query_component(&code_challenge),
        url_encode_query_component(&device_name),
    );

    let (done_tx, done_rx) = tokio::sync::oneshot::channel::<()>();
    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel::<()>();

    let cb_state = Arc::new(LoopbackAuthCallbackState {
        expected_nonce: nonce,
        expected_state: state_token.clone(),
        code_verifier,
        expected_api_base_url: validated_api.clone(),
        allow_custom_api_url,
        allow_loopback_dev,
        consumed: AtomicBool::new(false),
        on_callback: Arc::new(on_callback),
        shutdown_tx: StdMutex::new(Some(done_tx)),
    });

    let router = Router::new()
        .route("/auth/callback/{nonce}", get(handle_loopback_auth_callback))
        .with_state(cb_state);

    tokio::spawn(async move {
        let shutdown = async move {
            tokio::select! {
                _ = done_rx => {
                    // Brief grace window so HTTP 200 HTML flushes cleanly to browser before socket closes.
                    tokio::time::sleep(Duration::from_millis(250)).await;
                }
                _ = cancel_rx => {}
                _ = tokio::time::sleep(ttl) => {}
            }
        };
        let _ = axum::serve(listener, router)
            .with_graceful_shutdown(shutdown)
            .await;
    });

    Ok((
        DesktopCloudAuthStartDto {
            callback_url,
            code_challenge,
            state: state_token,
            api_base_url: validated_api,
            authorize_url,
            expires_in_secs: ttl.as_secs().min(u64::from(u32::MAX)) as u32,
        },
        cancel_tx,
    ))
}

#[tauri::command]
#[specta::specta]
async fn start_desktop_cloud_auth(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    api_base_url: String,
    allow_custom_api_url: bool,
    web_portal_url: Option<String>,
) -> Result<DesktopCloudAuthStartDto, String> {
    let allow_loopback_dev = cfg!(test)
        || cfg!(debug_assertions)
        || read_nonempty_env("WPMMCC_ALLOW_LOCAL_API_URL").as_deref() == Some("1");

    // Cancel any previous pending loopback callback listener.
    if let Ok(mut guard) = state.auth_callback_cancel.lock()
        && let Some(prev_cancel) = guard.take()
    {
        let _ = prev_cancel.send(());
    }

    let app_for_cb = app.clone();
    let logger_for_cb = state.shell_logger.clone();
    let (dto, cancel_tx) = spawn_loopback_pkce_callback_server(
        api_base_url,
        allow_custom_api_url,
        web_portal_url,
        allow_loopback_dev,
        Duration::from_secs(u64::from(CLOUD_AUTH_CALLBACK_TTL_SECS)),
        move |payload| {
            logger_for_cb.log_line(
                "INFO",
                "cloud-auth",
                &format!(
                    "received loopback PKCE callback for api_url={} (awaiting human confirmation)",
                    payload.api_url
                ),
            );
            let _ = app_for_cb.emit("wpmmcc://cloud-auth-callback", payload);
            if let Some(window) = app_for_cb.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        },
    )
    .await?;

    if let Ok(mut guard) = state.auth_callback_cancel.lock() {
        *guard = Some(cancel_tx);
    }

    Ok(dto)
}

#[tauri::command]
#[specta::specta]
async fn start_preview_proxy(
    state: tauri::State<'_, AppState>,
    upstream_url: String,
) -> Result<PreviewProxyInfo, String> {
    start_service_preview_proxy(state, "default".to_string(), upstream_url, None).await
}

#[tauri::command]
#[specta::specta]
async fn stop_preview_proxy(state: tauri::State<'_, AppState>) -> Result<PreviewProxyInfo, String> {
    stop_service_preview_proxy(state, "default".to_string(), None).await
}

#[tauri::command]
#[specta::specta]
async fn get_preview_telemetry(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<PreviewTelemetryEvent>, String> {
    get_service_preview_telemetry(state, "default".to_string(), None).await
}

async fn start_service_preview_proxy_inner(
    owner: &OwnerManager,
    service_id: &str,
    upstream_url: String,
    project_dir: Option<&str>,
) -> PreviewProxyInfo {
    let empty = PreviewProxyInfo {
        running: false,
        proxy_url: None,
        upstream_url: None,
        telemetry_count: 0,
    };
    owner
        .preview_start(service_id, &upstream_url, project_dir)
        .await
        .unwrap_or(empty)
}

async fn stop_service_preview_proxy_inner(
    owner: &OwnerManager,
    service_id: &str,
    project_dir: Option<&str>,
) -> PreviewProxyInfo {
    let empty = PreviewProxyInfo {
        running: false,
        proxy_url: None,
        upstream_url: None,
        telemetry_count: 0,
    };
    owner
        .preview_stop(service_id, project_dir)
        .await
        .unwrap_or(empty)
}

async fn get_service_preview_telemetry_inner(
    owner: &OwnerManager,
    service_id: &str,
    project_dir: Option<&str>,
) -> Vec<PreviewTelemetryEvent> {
    owner
        .preview_telemetry(service_id, project_dir)
        .await
        .unwrap_or_default()
}

#[tauri::command]
#[specta::specta]
async fn start_service_preview_proxy(
    state: tauri::State<'_, AppState>,
    service_id: String,
    upstream_url: String,
    project_dir: Option<String>,
) -> Result<PreviewProxyInfo, String> {
    Ok(start_service_preview_proxy_inner(
        &state.owner,
        &service_id,
        upstream_url,
        project_dir.as_deref(),
    )
    .await)
}

#[tauri::command]
#[specta::specta]
async fn stop_service_preview_proxy(
    state: tauri::State<'_, AppState>,
    service_id: String,
    project_dir: Option<String>,
) -> Result<PreviewProxyInfo, String> {
    Ok(
        stop_service_preview_proxy_inner(&state.owner, &service_id, project_dir.as_deref()).await,
    )
}

#[tauri::command]
#[specta::specta]
async fn get_service_preview_telemetry(
    state: tauri::State<'_, AppState>,
    service_id: String,
    project_dir: Option<String>,
) -> Result<Vec<PreviewTelemetryEvent>, String> {
    Ok(get_service_preview_telemetry_inner(
        &state.owner,
        &service_id,
        project_dir.as_deref(),
    )
    .await)
}

/// B6: Renew scoped preview-proxy lease while an active preview iframe is open.
#[tauri::command]
#[specta::specta]
async fn touch_preview_proxy_lease(
    state: tauri::State<'_, AppState>,
    service_id: String,
    project_dir: Option<String>,
) -> Result<bool, String> {
    let svc = if service_id.trim().is_empty() {
        "default"
    } else {
        service_id.trim()
    };
    Ok(state
        .owner
        .preview_touch_lease(svc, project_dir.as_deref())
        .await
        .unwrap_or(false))
}

#[cfg(test)]
fn normalize_preview_key(project_dir: Option<&str>, raw: &str) -> String {
    let t = raw.trim();
    let svc = if t.is_empty() { "default" } else { t };
    let Some(raw_proj) = project_dir.map(str::trim).filter(|s| !s.is_empty()) else {
        return svc.to_string();
    };
    let normalized_proj = std::fs::canonicalize(Path::new(raw_proj))
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_else(|_| raw_proj.to_string());
    format!("{normalized_proj}::{svc}")
}

/// K22: Delegate file watching to the single in-owner `ProjectWatcher` (never duplicate in Desktop shell).
#[tauri::command]
#[specta::specta]
async fn watch_project(
    state: tauri::State<'_, AppState>,
    project_dir: String,
) -> Result<bool, String> {
    let previous = state
        .owner
        .watched_project_dir
        .lock()
        .ok()
        .and_then(|g| g.clone());

    let Some(root) = validate_registered_or_valid_project_dir(&project_dir) else {
        if let Some(prev) = previous {
            let _ = state.owner.unwatch_project(&prev).await;
            if let Ok(mut g) = state.owner.watched_project_dir.lock() {
                *g = None;
            }
        }
        return Ok(false);
    };

    let root_str = root.to_string_lossy().to_string();
    if let Some(prev) = previous
        && prev != root_str
    {
        let _ = state.owner.unwatch_project(&prev).await;
    }

    match state.owner.watch_project(&root_str).await {
        Ok(()) => {
            if let Ok(mut g) = state.owner.watched_project_dir.lock() {
                *g = Some(root_str);
            }
            Ok(true)
        }
        Err(err) => {
            state.shell_logger.log_line(
                "WARN",
                "fs-watcher",
                &format!("in-owner watch_project failed for `{project_dir}`: {}", err.message),
            );
            Ok(false)
        }
    }
}

/// K22: Unregister a watched project directory from the single in-owner `ProjectWatcher`.
#[tauri::command]
#[specta::specta]
async fn unwatch_project(
    state: tauri::State<'_, AppState>,
    project_dir: Option<String>,
) -> Result<bool, String> {
    let target = project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            state
                .owner
                .watched_project_dir
                .lock()
                .ok()
                .and_then(|g| g.clone())
        });
    let Some(dir) = target else {
        return Ok(false);
    };
    let removed = state.owner.unwatch_project(&dir).await.unwrap_or(false);
    if let Ok(mut g) = state.owner.watched_project_dir.lock()
        && g.as_deref() == Some(dir.as_str())
    {
        *g = None;
    }
    Ok(removed)
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn write_ui_e2e_report(
    path: &Path,
    mut payload: serde_json::Value,
    native_window_meta: Option<&serde_json::Value>,
) -> Result<bool, String> {
    let ok = payload.get("ok").and_then(|v| v.as_bool()).unwrap_or(false);
    if let Some(meta) = native_window_meta
        && let Some(obj) = payload.as_object_mut()
    {
        obj.insert("native_window".to_string(), meta.clone());
    }
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)
            .map_err(|e| format!("Failed to create UI E2E report parent dir: {e}"))?;
    }
    let pretty = serde_json::to_string_pretty(&payload)
        .map_err(|e| format!("Failed to serialize UI E2E report: {e}"))?;
    std::fs::write(path, pretty)
        .map_err(|e| format!("Failed to write UI E2E report: {e}"))?;
    Ok(ok)
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn exit_ui_e2e_with_fallback(app: &tauri::AppHandle, code: i32) {
    std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_secs(2));
        std::process::exit(code);
    });
    app.exit(code);
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[tauri::command]
#[specta::specta]
fn finish_ui_e2e(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
    report: JsonPayload,
) -> Result<bool, String> {
    let Some(path) = state.ui_e2e_report_path.as_ref() else {
        return Ok(false);
    };
    let meta_snapshot = state
        .native_window_meta
        .lock()
        .ok()
        .and_then(|guard| guard.clone());
    let ok = write_ui_e2e_report(path, report.0, meta_snapshot.as_ref())?;
    let app_for_exit = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(std::time::Duration::from_millis(150)).await;
        exit_ui_e2e_with_fallback(&app_for_exit, if ok { 0 } else { 1 });
    });
    Ok(true)
}

#[tauri::command]
#[specta::specta]
async fn list_pending_l3_cli_requests(
    state: tauri::State<'_, AppState>,
) -> Result<Vec<L3PendingRequestDto>, String> {
    state
        .owner
        .l3_pending()
        .await
        .map(|items| items.into_iter().map(L3PendingRequestDto::from).collect())
        .map_err(|e| e.message)
}

#[tauri::command]
#[specta::specta]
async fn approve_pending_l3_cli_request(
    state: tauri::State<'_, AppState>,
    request_id: String,
    ttl_secs: Option<u32>,
) -> Result<L3ApprovalTicketDto, String> {
    let effective_ttl = ttl_secs.map(u64::from).unwrap_or(60).clamp(1, 300);
    let ticket = state
        .owner
        .l3_approve(&request_id, effective_ttl)
        .await
        .map_err(|e| e.message)?;
    Ok(L3ApprovalTicketDto {
        ok: true,
        request_id: Some(request_id.trim().to_string()),
        ticket,
        ttl_secs: effective_ttl,
    })
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[derive(Debug, Clone, serde::Serialize, specta::Type)]
struct E2eLoopbackGetResult {
    status: u16,
    body: String,
}

/// ui-e2e only: fetch a loopback URL from Rust so WKWebView App Transport / local-network
/// privacy cannot raise `TypeError: Load failed` on macOS CI.
#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[tauri::command]
#[specta::specta]
async fn e2e_loopback_get(
    state: tauri::State<'_, AppState>,
    url: String,
) -> Result<E2eLoopbackGetResult, String> {
    if state.ui_e2e_report_path.is_none() {
        return Err("e2e_loopback_get is only available during --ui-e2e".into());
    }
    let parsed = tauri::Url::parse(&url).map_err(|e| e.to_string())?;
    if !is_loopback_http_url(&parsed) {
        return Err("e2e_loopback_get only allows http://127.0.0.1|localhost".into());
    }
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .get(parsed.as_str())
        .send()
        .await
        .map_err(|e| e.to_string())?;
    Ok(E2eLoopbackGetResult {
        status: resp.status().as_u16(),
        body: resp.text().await.map_err(|e| e.to_string())?,
    })
}

/// ui-e2e only: POST a synthetic console_error into PreviewProxy telemetry so macOS
/// WKWebView local-network blocks on the live iframe cannot leave the count at 0.
#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[tauri::command]
#[specta::specta]
async fn e2e_seed_preview_telemetry(
    state: tauri::State<'_, AppState>,
    proxy_url: String,
) -> Result<bool, String> {
    if state.ui_e2e_report_path.is_none() {
        return Err("e2e_seed_preview_telemetry is only available during --ui-e2e".into());
    }
    let base = proxy_url.trim_end_matches('/');
    let parsed = tauri::Url::parse(base).map_err(|e| e.to_string())?;
    if !is_loopback_http_url(&parsed) {
        return Err("e2e_seed_preview_telemetry only allows http://127.0.0.1|localhost".into());
    }
    let telemetry_url = format!("{base}/__wpmmcc/telemetry");
    let client = reqwest::Client::builder()
        .no_proxy()
        .timeout(std::time::Duration::from_secs(5))
        .build()
        .map_err(|e| e.to_string())?;
    let resp = client
        .post(&telemetry_url)
        .json(&serde_json::json!({
            "kind": "console_error",
            "message": "native-e2e-seeded console error",
            "url": base,
            "status": null
        }))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if !resp.status().is_success() && resp.status().as_u16() != 204 {
        return Err(format!(
            "e2e_seed_preview_telemetry unexpected status {}",
            resp.status()
        ));
    }
    Ok(true)
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[tauri::command]
#[specta::specta]
async fn emit_e2e_native_probes(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    if state.ui_e2e_report_path.is_none() {
        return Ok(false);
    }
    // Prefer one-time code deeplink (legacy bare-token deeplinks are rejected in UI).
    let _ = app.emit(
        "wpmmcc://deeplink-auth",
        DeeplinkAuthPayload {
            api_url: "http://127.0.0.1:18999".to_string(),
            email: "native-e2e@example.com".to_string(),
            token: String::new(),
            code: Some("e2e_native_code".to_string()),
        },
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    emit_e2e_bus_ping_inner(&app, &state);
    Ok(true)
}

/// ui-e2e only: re-emit `e2e.native.ping` after the deeplink modal is handled so the
/// status-bar probe is not overwritten by intervening Owner/bus traffic.
#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
#[tauri::command]
#[specta::specta]
async fn e2e_emit_bus_ping(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<bool, String> {
    if state.ui_e2e_report_path.is_none() {
        return Ok(false);
    }
    emit_e2e_bus_ping_inner(&app, &state);
    Ok(true)
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn emit_e2e_bus_ping_inner(app: &tauri::AppHandle, state: &AppState) {
    let _ = app.emit(
        "wpmmcc://bus-event",
        BusEvent {
            event_id: format!("ev_{}", Uuid::new_v4().simple()),
            epoch: state.owner.current_epoch(),
            seq: 0,
            event: "e2e.native.ping".to_string(),
            project_id: None,
            env_id: None,
            execution_id: None,
            detail: serde_json::Value::String("native-window-ok".to_string()),
            resync_required: false,
        },
    );
}

/// Shared Specta DTO type registry reused identically across dev, e2e, and release builds.
fn register_specta_types(builder: Builder<tauri::Wry>) -> Builder<tauri::Wry> {
    builder
        .typ::<BusEvent>()
        .typ::<EventsPollResponse>()
        .typ::<ProtocolHandshake>()
        .typ::<OperationRecord>()
        .typ::<OperationState>()
        .typ::<ExecutionRecord>()
        .typ::<CommandDescriptorDto>()
        .typ::<CommandSurface>()
        .typ::<IdempotencyMode>()
        .typ::<AgentRunRecord>()
        .typ::<AgentRunStatus>()
        .typ::<OwnerSupervisorPhase>()
        .typ::<OwnerStatusDto>()
        .typ::<CloudAuthCallbackPayload>()
        .typ::<DesktopCloudAuthStartDto>()
        .typ::<DockerAssistReport>()
        .typ::<CapabilityCatalogReport>()
        .typ::<CapabilityAtom>()
        .typ::<ArchetypePresetDto>()
        .typ::<ContainerSynthesisPlan>()
        .typ::<ContainerRuleAdvisory>()
        .typ::<SetupCheckItem>()
        .typ::<SetupCheckReport>()
        .typ::<DockerImageInfo>()
        .typ::<DockerImagesListReport>()
        .typ::<DockerImagesPruneReport>()
        .typ::<MirrorProbe>()
        .typ::<MirrorRaceResult>()
        .typ::<P2pEnvCheckReport>()
        .typ::<TemplateLockSummary>()
        .typ::<CloudTemplatePublishReport>()
        .typ::<RegistryRefreshReport>()
        .typ::<RegistryOfficialSyncReport>()
        .typ::<MirrorPresetState>()
        .typ::<MirrorEndpointHealthDto>()
        .typ::<MirrorProviderSummaryDto>()
        .typ::<MirrorRouteStatusReport>()
        .typ::<MirrorResolveCandidateDto>()
        .typ::<MirrorResolveReport>()
        .typ::<MirrorCompatIssueDto>()
        .typ::<MirrorCompatReport>()
        .typ::<RemoteTargetSshSummary>()
        .typ::<RemoteTargetPanelSummary>()
        .typ::<RemoteTargetSummaryDto>()
        .typ::<RemoteServiceBindingDto>()
        .typ::<RemoteClusterSpecDto>()
        .typ::<RemotePlanProfileDto>()
        .typ::<RemotePlanProposalSummaryDto>()
        .typ::<RemoteStagingLeaseDto>()
        .typ::<RemotePlanReportDto>()
        .typ::<RemoteNodeProbeDto>()
        .typ::<RemoteProbeReportDto>()
        .typ::<RemoteDeployStepDto>()
        .typ::<RemoteDeployReportDto>()
        .typ::<RemoteLogsReportDto>()
        .typ::<RemoteDeployBriefSummary>()
        .semantic_types(
            specta_typescript::semantic::Configuration::empty().define::<serde_json::Value>(
                |_| specta_typescript::define("unknown").into(),
                None,
                None,
            ),
        )
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn create_specta_builder() -> Builder<tauri::Wry> {
    register_specta_types(Builder::<tauri::Wry>::new().commands(collect_commands![
        get_profile_info,
        get_owner_status,
        restart_owner,
        export_fallback_diagnostics,
        get_owner_handshake,
        list_operations,
        cancel_operation,
        run_hardware_doctor,
        dispatch_command,
        list_run_targets,
        list_workspace_services,
        pick_directory,
        pick_file,
        parse_deeplink_auth,
        start_desktop_cloud_auth,
        start_preview_proxy,
        stop_preview_proxy,
        get_preview_telemetry,
        start_service_preview_proxy,
        stop_service_preview_proxy,
        get_service_preview_telemetry,
        touch_preview_proxy_lease,
        watch_project,
        unwatch_project,
        check_desktop_update,
        install_desktop_update,
        finish_ui_e2e,
        emit_e2e_native_probes,
        e2e_emit_bus_ping,
        e2e_loopback_get,
        e2e_seed_preview_telemetry,
        list_pending_l3_cli_requests,
        approve_pending_l3_cli_request
    ]))
}

#[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
fn create_specta_builder() -> Builder<tauri::Wry> {
    register_specta_types(Builder::<tauri::Wry>::new().commands(collect_commands![
        get_profile_info,
        get_owner_status,
        restart_owner,
        export_fallback_diagnostics,
        get_owner_handshake,
        list_operations,
        cancel_operation,
        run_hardware_doctor,
        dispatch_command,
        list_run_targets,
        list_workspace_services,
        pick_directory,
        pick_file,
        parse_deeplink_auth,
        start_desktop_cloud_auth,
        start_preview_proxy,
        stop_preview_proxy,
        get_preview_telemetry,
        start_service_preview_proxy,
        stop_service_preview_proxy,
        get_service_preview_telemetry,
        touch_preview_proxy_lease,
        watch_project,
        unwatch_project,
        check_desktop_update,
        install_desktop_update,
        list_pending_l3_cli_requests,
        approve_pending_l3_cli_request
    ]))
}

fn read_nonempty_env(key: &str) -> Option<String> {
    std::env::var(key)
        .ok()
        .map(|v| v.trim().to_string())
        .filter(|v| !v.is_empty())
}

fn is_loopback_updater_url(url: &tauri::Url) -> bool {
    matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    )
}

const DUMMY_SEQUENTIAL_UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IHdwbW1jYy1kZXYgdXBkYXRlciBwdWJsaWMga2V5ClJXUUFBUUlEQkFVR0J3QUJBZ01FQlFZSENBa0tDd3dORGc4UUVSSVRGQlVXRnhnWkdoc2NIUjRm";

/// Pure-Rust validation of a Minisign updater public key string, failing closed on empty,
/// malformed, sequential-byte dummy, or uniform-byte placeholder keys.
pub fn validate_minisign_updater_pubkey(pubkey_b64: &str) -> Result<(), String> {
    let trimmed = pubkey_b64.trim();
    if trimmed.is_empty() {
        return Err("更新签名公钥为空".to_string());
    }
    if trimmed == DUMMY_SEQUENTIAL_UPDATER_PUBKEY {
        return Err("检测到禁止使用的占位测试公钥".to_string());
    }
    let decoded_outer = B64
        .decode(trimmed.as_bytes())
        .map_err(|e| format!("更新公钥 Base64 解码失败: {e}"))?;
    let outer_text = std::str::from_utf8(&decoded_outer)
        .map_err(|_| "更新公钥外层文本非有效 UTF-8".to_string())?;
    let mut lines = outer_text.lines();
    let comment_line = lines.next().unwrap_or("").trim();
    if !comment_line.starts_with("untrusted comment:") {
        return Err("更新公钥缺少 Minisign 'untrusted comment:' 头".to_string());
    }
    let key_line = lines
        .next()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "更新公钥缺少第二行密钥体".to_string())?;
    let raw_key = B64
        .decode(key_line.as_bytes())
        .map_err(|e| format!("更新公钥密钥体 Base64 解码失败: {e}"))?;
    if raw_key.len() != 42 || (!raw_key.starts_with(b"Ed") && !raw_key.starts_with(b"ED")) {
        return Err("更新公钥必须为 42 字节 Minisign Ed25519 公钥".to_string());
    }
    let key_id = &raw_key[2..10];
    let pk = &raw_key[10..42];
    let seq_id: [u8; 8] = [0, 1, 2, 3, 4, 5, 6, 7];
    let seq_pk: Vec<u8> = (0u8..32).collect();
    if pk == seq_pk.as_slice() || key_id == seq_id {
        return Err("检测到顺序字节占位测试公钥，已拒绝".to_string());
    }
    if pk.iter().all(|&b| b == pk[0]) {
        return Err("检测到全等弱字节无效公钥，已拒绝".to_string());
    }
    Ok(())
}

fn build_desktop_updater_with_overrides<R: tauri::Runtime>(
    app: &tauri::AppHandle<R>,
    custom_endpoint: Option<String>,
    custom_pubkey: Option<String>,
) -> Result<tauri_plugin_updater::Updater, String> {
    let config_pubkey = app
        .config()
        .plugins
        .0
        .get("updater")
        .and_then(|v| v.get("pubkey"))
        .and_then(|v| v.as_str())
        .unwrap_or("")
        .trim()
        .to_string();
    let effective_pubkey = custom_pubkey
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(&config_pubkey)
        .to_string();

    validate_minisign_updater_pubkey(&effective_pubkey).map_err(|reason| {
        format!("桌面端自动更新器未配置有效签名公钥（已按 fail-closed 拦截）：{reason}")
    })?;

    let mut builder = app.updater_builder().pubkey(effective_pubkey);
    if let Some(ref endpoint_raw) = custom_endpoint {
        let parsed_url = endpoint_raw
            .parse::<tauri::Url>()
            .map_err(|err| format!("自定义更新源 URL 无效（{endpoint_raw}）：{err}"))?;
        // Production stays HTTPS-only; loopback HTTP is allowed for local e2e mocks.
        if parsed_url.scheme() == "http" && !is_loopback_updater_url(&parsed_url) {
            return Err(format!(
                "自定义更新源 `{endpoint_raw}` 禁止非回环明文 HTTP，请使用 HTTPS 或本机回环地址"
            ));
        }
        if is_loopback_updater_url(&parsed_url) {
            builder = builder.no_proxy();
        }
        builder = builder
            .endpoints(vec![parsed_url])
            .map_err(|err| format!("自定义更新源配置被拒绝（{endpoint_raw}）：{err}"))?;
    }

    builder
        .build()
        .map_err(|err| format!("桌面端自动更新器初始化失败：{err}"))
}

fn build_desktop_updater(app: &tauri::AppHandle) -> Result<tauri_plugin_updater::Updater, String> {
    build_desktop_updater_with_overrides(
        app,
        read_nonempty_env("WPMMCC_UPDATER_ENDPOINT"),
        read_nonempty_env("WPMMCC_UPDATER_PUBKEY"),
    )
}

#[tauri::command]
#[specta::specta]
async fn check_desktop_update(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<UpdateCheckDto, String> {
    let current_version = app.package_info().version.to_string();
    let updater = match build_desktop_updater(&app) {
        Ok(u) => u,
        Err(detail) => {
            state.shell_logger.log_line("WARN", "updater", &detail);
            return Ok(UpdateCheckDto {
                current_version,
                update_available: false,
                latest_version: None,
                endpoint_configured: false,
                detail,
            });
        }
    };

    Ok(
        match tokio::time::timeout(std::time::Duration::from_secs(4), updater.check()).await {
            Ok(Ok(Some(update))) => UpdateCheckDto {
                current_version,
                update_available: true,
                latest_version: Some(update.version.clone()),
                endpoint_configured: true,
                detail: format!("发现可用更新 v{}（通过 Minisign 签名通道）。", update.version),
            },
            Ok(Ok(None)) => UpdateCheckDto {
                current_version,
                update_available: false,
                latest_version: None,
                endpoint_configured: true,
                detail: "当前已是最新版本。".to_string(),
            },
            Ok(Err(err)) => {
                let detail = format!("离线或更新源暂不可达，已安全保留当前版本：{err}");
                state.shell_logger.log_line("ERROR", "updater", &detail);
                UpdateCheckDto {
                    current_version,
                    update_available: false,
                    latest_version: None,
                    endpoint_configured: true,
                    detail,
                }
            }
            Err(_) => {
                let detail = "更新检查超时（4s），已安全保留当前版本。".to_string();
                state.shell_logger.log_line("WARN", "updater", &detail);
                UpdateCheckDto {
                    current_version,
                    update_available: false,
                    latest_version: None,
                    endpoint_configured: true,
                    detail,
                }
            }
        },
    )
}

#[tauri::command]
#[specta::specta]
async fn install_desktop_update(
    app: tauri::AppHandle,
    state: tauri::State<'_, AppState>,
) -> Result<UpdateInstallDto, String> {
    let updater = match build_desktop_updater(&app) {
        Ok(u) => u,
        Err(detail) => {
            state.shell_logger.log_line("ERROR", "updater", &detail);
            return Ok(UpdateInstallDto {
                installed: false,
                version: None,
                detail,
            });
        }
    };

    Ok(match updater.check().await {
        Ok(Some(update)) => {
            let version = update.version.clone();
            match update.download_and_install(|_chunk, _total| {}, || {}).await {
                Ok(()) => UpdateInstallDto {
                    installed: true,
                    version: Some(version.clone()),
                    detail: format!(
                        "已通过 Minisign 验签并安装 v{version}，重启应用后生效。"
                    ),
                },
                Err(err) => {
                    let detail = format!("更新下载、签名验证或安装失败，已安全保留当前版本：{err}");
                    state.shell_logger.log_line("ERROR", "updater", &detail);
                    UpdateInstallDto {
                        installed: false,
                        version: Some(version),
                        detail,
                    }
                }
            }
        }
        Ok(None) => UpdateInstallDto {
            installed: false,
            version: None,
            detail: "当前已是最新版本，无需下载安装更新。".to_string(),
        },
        Err(err) => {
            let detail = format!("更新检查失败（网络或签名源不可用），已安全保留当前版本：{err}");
            state.shell_logger.log_line("ERROR", "updater", &detail);
            UpdateInstallDto {
                installed: false,
                version: None,
                detail,
            }
        }
    })
}

/// Export TypeScript IPC client & types into `apps/desktop/src/bindings.ts`.
pub fn export_bindings_to(path: &std::path::Path) -> Result<(), String> {
    create_specta_builder()
        .export(Typescript::default(), path)
        .map_err(|e| format!("Failed to export TypeScript bindings: {e}"))
}

/// Forward broadcast `BusEvent`s without terminating on slow-consumer lag (`SA-03`).
/// When the broadcast channel overflows, emits a synthetic `bus.resync_required`
/// event with the skipped count and continues receiving subsequent events until closed.
#[cfg(test)]
async fn forward_bus_events<F>(
    mut rx: tokio::sync::broadcast::Receiver<BusEvent>,
    mut emit: F,
) where
    F: FnMut(BusEvent),
{
    loop {
        match rx.recv().await {
            Ok(evt) => emit(evt),
            Err(tokio::sync::broadcast::error::RecvError::Lagged(skipped)) => {
                emit(BusEvent {
                    event_id: format!("ev_{}", Uuid::new_v4().simple()),
                    epoch: String::new(),
                    seq: 0,
                    event: "bus.resync_required".to_string(),
                    project_id: None,
                    env_id: None,
                    execution_id: None,
                    detail: serde_json::json!(format!("skipped={skipped}")),
                    resync_required: true,
                });
                continue;
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

struct UiBridgeState {
    owner: OwnerManager,
    profile_info: Arc<StdRwLock<ProfileRuntimeInfo>>,
    shell_logger: DesktopShellLogger,
    daemon_addr: Option<String>,
    session_token: String,
    dist_dir: Option<PathBuf>,
}

#[derive(Debug, serde::Deserialize)]
struct UiDispatchBody {
    #[serde(default)]
    project_dir: Option<String>,
    request: CommandRequest,
    #[serde(default)]
    idempotency_key: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct UiRestartOwnerBody {
    #[serde(default)]
    safe_mode: bool,
}

#[derive(Debug, serde::Deserialize)]
struct UiProjectDirBody {
    #[serde(default)]
    project_dir: String,
}

#[derive(Debug, serde::Deserialize)]
struct UiPreviewStartBody {
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    project_dir: Option<String>,
    upstream_url: String,
}

#[derive(Debug, Default, serde::Deserialize)]
struct UiPreviewServiceBody {
    #[serde(default)]
    service_id: Option<String>,
    #[serde(default)]
    project_dir: Option<String>,
}

#[derive(Debug, serde::Deserialize)]
struct UiApproveL3RequestBody {
    request_id: String,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, serde::Deserialize)]
struct UiIssueL3TicketBody {
    #[serde(default)]
    project_dir: Option<String>,
    request: CommandRequest,
    #[serde(default)]
    ttl_secs: Option<u64>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct UiEventsQuery {
    #[serde(default)]
    since_seq: Option<u64>,
    #[serde(default)]
    epoch: Option<String>,
}

#[derive(Debug, Default, serde::Deserialize)]
struct UiOperationsQuery {
    #[serde(default)]
    project_dir: Option<String>,
    #[serde(default)]
    active_only: Option<bool>,
}

#[derive(Debug, serde::Deserialize)]
struct UiCancelOperationBody {
    operation_id: String,
}

fn is_loopback_listen_addr(listen_addr: &str) -> bool {
    let trimmed = listen_addr.trim();
    (trimmed.starts_with("127.0.0.1:") || trimmed.starts_with("localhost:"))
        && trimmed
            .rsplit_once(':')
            .and_then(|(_, port)| port.parse::<u16>().ok())
            .is_some()
}

fn resolve_desktop_dist_dir() -> Option<PathBuf> {
    let manifest_dist = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../dist");
    if manifest_dist.join("index.html").is_file() {
        return Some(manifest_dist);
    }
    let cwd_dist = PathBuf::from("apps/desktop/dist");
    if cwd_dist.join("index.html").is_file() {
        return Some(cwd_dist);
    }
    if manifest_dist.is_dir() {
        return Some(manifest_dist);
    }
    if cwd_dist.is_dir() {
        return Some(cwd_dist);
    }
    None
}

fn render_bridge_index_html(dist_dir: Option<&Path>, token: &str) -> String {
    let payload = serde_json::json!({ "token": token }).to_string();
    let script_tag = format!("<script>window.__WPMMCC_UI_BRIDGE__={payload};</script>");
    if let Some(dir) = dist_dir
        && let Ok(raw) = std::fs::read_to_string(dir.join("index.html"))
    {
        if let Some(idx) = raw.find("</head>") {
            let mut out = String::with_capacity(raw.len() + script_tag.len());
            out.push_str(&raw[..idx]);
            out.push_str(&script_tag);
            out.push_str(&raw[idx..]);
            return out;
        }
        if let Some(idx) = raw.to_ascii_lowercase().find("</head>") {
            let mut out = String::with_capacity(raw.len() + script_tag.len());
            out.push_str(&raw[..idx]);
            out.push_str(&script_tag);
            out.push_str(&raw[idx..]);
            return out;
        }
        return format!("{script_tag}{raw}");
    }

    format!(
        "<!doctype html><html lang=\"zh-CN\"><head><meta charset=\"UTF-8\" /><title>wpmmcc-dev UI Bridge</title>{script_tag}</head><body><div id=\"root\">wpmmcc-dev UI Bridge (dist/index.html not found)</div></body></html>"
    )
}

fn content_type_for_path(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|e| e.to_str())
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        Some("js" | "mjs") => "application/javascript",
        Some("css") => "text/css",
        Some("svg") => "image/svg+xml",
        Some("png") => "image/png",
        Some("json" | "map") => "application/json",
        Some("ico") => "image/x-icon",
        Some("html" | "htm") => "text/html; charset=utf-8",
        Some("woff2") => "font/woff2",
        _ => "application/octet-stream",
    }
}

fn serve_dist_file(dist_dir: Option<&Path>, rel_path: &str) -> Response {
    let Some(base_dir) = dist_dir else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.contains('\\')
        || rel_path.contains('\0')
    {
        return StatusCode::FORBIDDEN.into_response();
    }

    let mut safe_rel = PathBuf::new();
    for comp in Path::new(rel_path).components() {
        match comp {
            Component::Normal(seg) => safe_rel.push(seg),
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return StatusCode::FORBIDDEN.into_response();
            }
            Component::CurDir => {}
        }
    }

    let Ok(canon_base) = std::fs::canonicalize(base_dir) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let candidate = canon_base.join(&safe_rel);
    let Ok(canon_target) = std::fs::canonicalize(&candidate) else {
        return StatusCode::NOT_FOUND.into_response();
    };
    if !canon_target.starts_with(&canon_base) || !canon_target.is_file() {
        return StatusCode::FORBIDDEN.into_response();
    }
    let Ok(bytes) = std::fs::read(&canon_target) else {
        return StatusCode::NOT_FOUND.into_response();
    };

    let mime = content_type_for_path(&canon_target);
    let mut resp = bytes.into_response();
    resp.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(mime));
    resp
}

fn verify_ui_token(headers: &HeaderMap, expected: &str) -> Result<(), StatusCode> {
    if expected.is_empty() {
        return Err(StatusCode::UNAUTHORIZED);
    }
    let Some(actual) = headers
        .get("X-Wpmmcc-Ui-Token")
        .and_then(|v| v.to_str().ok())
    else {
        return Err(StatusCode::UNAUTHORIZED);
    };
    if constant_time_str_eq(actual, expected) {
        Ok(())
    } else {
        Err(StatusCode::UNAUTHORIZED)
    }
}

async fn ui_bridge_auth_middleware(
    State(state): State<Arc<UiBridgeState>>,
    req: Request,
    next: Next,
) -> Response {
    if verify_ui_token(req.headers(), &state.session_token).is_err() {
        return StatusCode::UNAUTHORIZED.into_response();
    }
    next.run(req).await
}

async fn ui_bridge_index(State(state): State<Arc<UiBridgeState>>) -> Response {
    let html = render_bridge_index_html(state.dist_dir.as_deref(), &state.session_token);
    let mut resp = Html(html).into_response();
    resp.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("text/html; charset=utf-8"),
    );
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store"),
    );
    resp
}

async fn ui_bridge_asset(
    State(state): State<Arc<UiBridgeState>>,
    AxumPath(rel_path): AxumPath<String>,
) -> Response {
    serve_dist_file(state.dist_dir.as_deref(), &format!("assets/{rel_path}"))
}

async fn ui_bridge_root_file(
    State(state): State<Arc<UiBridgeState>>,
    AxumPath(file): AxumPath<String>,
) -> Response {
    if file == "index.html" {
        return ui_bridge_index(State(state)).await;
    }
    serve_dist_file(state.dist_dir.as_deref(), &file)
}

async fn ui_bridge_health(State(state): State<Arc<UiBridgeState>>) -> Json<serde_json::Value> {
    let profile_name = state
        .profile_info
        .read()
        .map(|p| p.profile_name.clone())
        .unwrap_or_else(|_| state.owner.profile_cfg.profile_name.clone());
    Json(serde_json::json!({
        "ok": true,
        "service": "wpmmcc-desktop-ui-bridge",
        "profile": profile_name,
        "daemon_addr": state.daemon_addr
    }))
}

async fn ui_bridge_profile_info(
    State(state): State<Arc<UiBridgeState>>,
) -> Json<ProfileRuntimeInfo> {
    Json(refresh_profile_info(
        &state.owner.profile_cfg,
        &state.profile_info,
        None,
    ))
}

async fn ui_bridge_owner_status(State(state): State<Arc<UiBridgeState>>) -> Json<OwnerStatusDto> {
    Json(state.owner.get_status())
}

async fn ui_bridge_owner_restart(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiRestartOwnerBody>,
) -> Response {
    match state.owner.restart(body.safe_mode).await {
        Ok(status) => (StatusCode::OK, Json(status)).into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "error": err
            })),
        )
            .into_response(),
    }
}

async fn ui_bridge_fallback_diagnostics(State(state): State<Arc<UiBridgeState>>) -> Response {
    let profile_info = refresh_profile_info(&state.owner.profile_cfg, &state.profile_info, None);
    let owner_status = state.owner.get_status();
    let profile_cfg = state.owner.profile_cfg.clone();
    let shell_logger = state.shell_logger.clone();
    match tokio::task::spawn_blocking(move || {
        export_fallback_diagnostics_inner(&profile_cfg, &profile_info, &owner_status, &shell_logger)
    })
    .await
    {
        Ok(Ok(path)) => (
            StatusCode::OK,
            Json(serde_json::json!({ "ok": true, "path": path })),
        )
            .into_response(),
        Ok(Err(msg)) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": msg })),
        )
            .into_response(),
        Err(e) => (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({ "ok": false, "error": e.to_string() })),
        )
            .into_response(),
    }
}

async fn ui_bridge_handshake(State(state): State<Arc<UiBridgeState>>) -> Response {
    match state.owner.handshake().await {
        Ok(hs) => (StatusCode::OK, Json(hs)).into_response(),
        Err(err) => {
            let status = match err.code {
                ErrorCode::UnsupportedProtocolVersion => StatusCode::BAD_REQUEST,
                ErrorCode::OwnerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::INTERNAL_SERVER_ERROR,
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": err
                })),
            )
                .into_response()
        }
    }
}

async fn ui_bridge_operations(
    State(state): State<Arc<UiBridgeState>>,
    Query(query): Query<UiOperationsQuery>,
) -> Response {
    match state
        .owner
        .list_operations(query.project_dir.as_deref(), query.active_only.unwrap_or(false))
        .await
    {
        Ok(ops) => (StatusCode::OK, Json(ops)).into_response(),
        Err(err) => {
            let status = if err.code == ErrorCode::OwnerUnavailable {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::BAD_REQUEST
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": err
                })),
            )
                .into_response()
        }
    }
}

async fn ui_bridge_cancel_operation(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiCancelOperationBody>,
) -> Response {
    match state.owner.cancel_operation(&body.operation_id).await {
        Ok(op) => (StatusCode::OK, Json(op)).into_response(),
        Err(err) => {
            let status = match err.code {
                ErrorCode::ProjectNotFound => StatusCode::NOT_FOUND,
                ErrorCode::OwnerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_REQUEST,
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": err
                })),
            )
                .into_response()
        }
    }
}

async fn ui_bridge_hardware_doctor(
    State(state): State<Arc<UiBridgeState>>,
) -> Json<HardwareDoctorResponse> {
    Json(run_hardware_doctor_inner(&state.owner).await)
}

async fn ui_bridge_dispatch(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiDispatchBody>,
) -> Json<DynamicCommandResponse> {
    Json(
        dispatch_command_inner(
            &state.owner,
            Some(&state.profile_info),
            Some(&state.shell_logger),
            body.project_dir,
            body.request,
            body.idempotency_key,
        )
        .await,
    )
}

async fn ui_bridge_run_targets(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiProjectDirBody>,
) -> Json<Vec<RunTargetDef>> {
    Json(list_run_targets_inner(&state.owner, &body.project_dir).await)
}

async fn ui_bridge_workspace_services(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiProjectDirBody>,
) -> Json<Vec<WorkspaceServiceBrief>> {
    Json(list_workspace_services_inner(&state.owner, &body.project_dir).await)
}

async fn ui_bridge_preview_start(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiPreviewStartBody>,
) -> Json<PreviewProxyInfo> {
    let service_id = body.service_id.as_deref().unwrap_or("default");
    Json(
        start_service_preview_proxy_inner(
            &state.owner,
            service_id,
            body.upstream_url,
            body.project_dir.as_deref(),
        )
        .await,
    )
}

async fn ui_bridge_preview_stop(
    State(state): State<Arc<UiBridgeState>>,
    body: Bytes,
) -> Result<Json<PreviewProxyInfo>, StatusCode> {
    let parsed = if body.is_empty() {
        UiPreviewServiceBody::default()
    } else {
        serde_json::from_slice::<UiPreviewServiceBody>(&body).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let service_id = parsed.service_id.as_deref().unwrap_or("default");
    Ok(Json(
        stop_service_preview_proxy_inner(&state.owner, service_id, parsed.project_dir.as_deref())
            .await,
    ))
}

async fn ui_bridge_preview_telemetry(
    State(state): State<Arc<UiBridgeState>>,
    body: Bytes,
) -> Result<Json<Vec<PreviewTelemetryEvent>>, StatusCode> {
    let parsed = if body.is_empty() {
        UiPreviewServiceBody::default()
    } else {
        serde_json::from_slice::<UiPreviewServiceBody>(&body).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let service_id = parsed.service_id.as_deref().unwrap_or("default");
    Ok(Json(
        get_service_preview_telemetry_inner(
            &state.owner,
            service_id,
            parsed.project_dir.as_deref(),
        )
        .await,
    ))
}

async fn ui_bridge_preview_lease(
    State(state): State<Arc<UiBridgeState>>,
    body: Bytes,
) -> Result<Json<serde_json::Value>, StatusCode> {
    let parsed = if body.is_empty() {
        UiPreviewServiceBody::default()
    } else {
        serde_json::from_slice::<UiPreviewServiceBody>(&body).map_err(|_| StatusCode::BAD_REQUEST)?
    };
    let service_id = parsed.service_id.as_deref().unwrap_or("default");
    let renewed = state
        .owner
        .preview_touch_lease(service_id, parsed.project_dir.as_deref())
        .await
        .unwrap_or(false);
    Ok(Json(serde_json::json!({ "ok": true, "renewed": renewed })))
}

async fn ui_bridge_events(
    State(state): State<Arc<UiBridgeState>>,
    Query(query): Query<UiEventsQuery>,
) -> Response {
    match state
        .owner
        .poll_events(query.since_seq, query.epoch.as_deref())
        .await
    {
        Ok(poll) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "epoch": poll.epoch,
                "current_seq": poll.current_seq,
                "oldest_seq": poll.oldest_seq,
                "resync_required": poll.resync_required,
                "events": poll.events,
                "total_count": poll.current_seq
            })),
        )
            .into_response(),
        Err(err) => (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(serde_json::json!({
                "ok": false,
                "error": err
            })),
        )
            .into_response(),
    }
}

async fn ui_bridge_l3_pending(State(state): State<Arc<UiBridgeState>>) -> Response {
    match state.owner.l3_pending().await {
        Ok(items) => {
            let requests: Vec<L3PendingRequestDto> =
                items.into_iter().map(L3PendingRequestDto::from).collect();
            (
                StatusCode::OK,
                Json(serde_json::json!({
                    "ok": true,
                    "requests": requests
                })),
            )
                .into_response()
        }
        Err(err) => {
            let status = if err.code == ErrorCode::OwnerUnavailable {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::INTERNAL_SERVER_ERROR
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": err.code,
                        "message": err.message,
                        "hint": err.hint
                    }
                })),
            )
                .into_response()
        }
    }
}

async fn ui_bridge_approve_l3_request(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiApproveL3RequestBody>,
) -> Response {
    let ttl_secs = body.ttl_secs.unwrap_or(60).clamp(1, 300);
    match state.owner.l3_approve(&body.request_id, ttl_secs).await {
        Ok(ticket) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "request_id": body.request_id.trim(),
                "ticket": ticket,
                "ttl_secs": ttl_secs
            })),
        )
            .into_response(),
        Err(err) => {
            let status = match err.code {
                ErrorCode::ProjectNotFound | ErrorCode::AuthHumanApprovalRequired => {
                    StatusCode::NOT_FOUND
                }
                ErrorCode::OwnerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                ErrorCode::InvalidParams | ErrorCode::ValidationFailed => StatusCode::BAD_REQUEST,
                _ => StatusCode::BAD_REQUEST,
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": err.code,
                        "message": err.message,
                        "hint": err.hint
                    }
                })),
            )
                .into_response()
        }
    }
}

async fn ui_bridge_issue_l3_ticket(
    State(state): State<Arc<UiBridgeState>>,
    Json(body): Json<UiIssueL3TicketBody>,
) -> Response {
    let ttl_secs = body.ttl_secs.unwrap_or(60).clamp(1, 300);
    let path_opt = body
        .project_dir
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(Path::new);
    match state
        .owner
        .l3_issue_ticket(path_opt, &body.request, ttl_secs)
        .await
    {
        Ok(ticket) => (
            StatusCode::OK,
            Json(serde_json::json!({
                "ok": true,
                "ticket": ticket,
                "ttl_secs": ttl_secs
            })),
        )
            .into_response(),
        Err(err) => {
            let status = match err.code {
                ErrorCode::AuthHumanApprovalRequired => StatusCode::FORBIDDEN,
                ErrorCode::OwnerUnavailable => StatusCode::SERVICE_UNAVAILABLE,
                _ => StatusCode::BAD_REQUEST,
            };
            (
                status,
                Json(serde_json::json!({
                    "ok": false,
                    "error": {
                        "code": err.code,
                        "message": err.message,
                        "hint": err.hint
                    }
                })),
            )
                .into_response()
        }
    }
}

fn build_ui_bridge_router(state: Arc<UiBridgeState>) -> Router {
    let authed_api = Router::new()
        .route("/api/ui/profile-info", get(ui_bridge_profile_info))
        .route("/api/ui/owner/status", get(ui_bridge_owner_status))
        .route("/api/ui/owner/restart", post(ui_bridge_owner_restart))
        .route(
            "/api/ui/fallback-diagnostics",
            post(ui_bridge_fallback_diagnostics),
        )
        .route("/api/ui/handshake", get(ui_bridge_handshake))
        .route("/api/ui/operations", get(ui_bridge_operations))
        .route(
            "/api/ui/operations/cancel",
            post(ui_bridge_cancel_operation),
        )
        .route("/api/ui/hardware-doctor", post(ui_bridge_hardware_doctor))
        .route("/api/ui/dispatch", post(ui_bridge_dispatch))
        .route("/api/ui/run-targets", post(ui_bridge_run_targets))
        .route(
            "/api/ui/workspace-services",
            post(ui_bridge_workspace_services),
        )
        .route("/api/ui/preview/start", post(ui_bridge_preview_start))
        .route("/api/ui/preview/stop", post(ui_bridge_preview_stop))
        .route(
            "/api/ui/preview/telemetry",
            post(ui_bridge_preview_telemetry),
        )
        .route("/api/ui/preview/lease", post(ui_bridge_preview_lease))
        .route("/api/ui/events", get(ui_bridge_events))
        .route("/api/ui/l3-pending", get(ui_bridge_l3_pending))
        .route(
            "/api/ui/approve-l3-request",
            post(ui_bridge_approve_l3_request),
        )
        .route("/api/ui/issue-l3-ticket", post(ui_bridge_issue_l3_ticket))
        .layer(middleware::from_fn_with_state(
            state.clone(),
            ui_bridge_auth_middleware,
        ));

    Router::new()
        .route("/", get(ui_bridge_index))
        .route("/assets/{*path}", get(ui_bridge_asset))
        .route("/api/ui/health", get(ui_bridge_health))
        .merge(authed_api)
        .route("/{file}", get(ui_bridge_root_file))
        .with_state(state)
}

async fn ui_bridge_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };

    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut sig) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            sig.recv().await;
        } else {
            std::future::pending::<()>().await;
        }
    };

    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Headless loopback HTTP UI bridge mode (`--ui-bridge 127.0.0.1:<port>`).
/// Serves built desktop UI assets with an injected session token and exposes
/// authenticated loopback IPC endpoints backed by the real `CommandBus` & daemon.
fn stage_bundled_binaries_with_diagnostics(
    profile_cfg: &ProfileConfig,
    shell_logger: Option<&DesktopShellLogger>,
) -> Option<String> {
    match profile_cfg.stage_bundled_binaries() {
        Ok(_) => None,
        Err(err) => {
            let msg = err.to_string();
            eprintln!(
                "警告：sidecar 二进制落位失败 ({}): {msg}",
                profile_cfg.bin_dir.display()
            );
            if let Some(logger) = shell_logger {
                logger.log_line(
                    "WARN",
                    "staging",
                    &format!("sidecar staging failed ({}): {msg}", profile_cfg.bin_dir.display()),
                );
            }
            Some(msg)
        }
    }
}

pub fn run_ui_bridge(profile: Option<&str>, listen_addr: &str) -> i32 {
    let trimmed_addr = listen_addr.trim();
    if !is_loopback_listen_addr(trimmed_addr) {
        eprintln!(
            "错误：--ui-bridge 仅允许绑定本机回环地址（127.0.0.1:<port> 或 localhost:<port>），拒绝地址 `{listen_addr}`"
        );
        return 2;
    }

    let profile_cfg = ProfileConfig::resolve(profile);
    let _ = profile_cfg.ensure_dirs();
    let shell_logger = DesktopShellLogger::new(profile_cfg.logs_dir.clone());
    shell_logger.install_panic_hook();
    let _ = stage_bundled_binaries_with_diagnostics(&profile_cfg, Some(&shell_logger));
    let profile_info = profile_cfg.to_runtime_info();
    let ui_secret = generate_ui_secret();
    let owner = OwnerManager::new(profile_cfg, ui_secret);

    let Ok(rt) = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    else {
        shell_logger.log_line("ERROR", "ui-bridge", "failed to initialize Tokio runtime");
        eprintln!("错误：无法初始化 Tokio 异步运行时");
        return 1;
    };

    rt.block_on(async move {
        let client = match owner.connect_initial().await {
            Ok(c) => c,
            Err(err) => {
                let msg = format!(
                    "连接或启动 runtime owner 失败 [{:?}]：{}",
                    err.code, err.message
                );
                shell_logger.log_line("ERROR", "ui-bridge", &msg);
                eprintln!("错误：{msg}");
                return 1;
            }
        };
        let daemon_addr = Some(client.daemon_info().listen_addr.clone());

        let session_token = read_nonempty_env("WPMMCC_UI_BRIDGE_TOKEN")
            .unwrap_or_else(|| Uuid::new_v4().simple().to_string());
        let dist_dir = resolve_desktop_dist_dir();

        let state = Arc::new(UiBridgeState {
            owner: owner.clone(),
            profile_info: Arc::new(StdRwLock::new(profile_info.clone())),
            shell_logger: shell_logger.clone(),
            daemon_addr: daemon_addr.clone(),
            session_token,
            dist_dir,
        });

        let router = build_ui_bridge_router(state);
        let listener = match TcpListener::bind(trimmed_addr).await {
            Ok(l) => l,
            Err(err) => {
                let msg = format!("无法监听回环地址 `{trimmed_addr}`：{err}");
                shell_logger.log_line("ERROR", "ui-bridge", &msg);
                eprintln!("错误：{msg}");
                owner.shutdown_if_spawned_and_idle().await;
                return 1;
            }
        };

        let bound_addr = listener
            .local_addr()
            .map(|a| a.to_string())
            .unwrap_or_else(|_| trimmed_addr.to_string());
        println!(
            "{}",
            serde_json::json!({
                "ok": true,
                "service": "wpmmcc-desktop-ui-bridge",
                "listen_addr": bound_addr,
                "profile": profile_info.profile_name,
                "daemon_addr": daemon_addr
            })
        );
        let _ = std::io::stdout().flush();

        let serve_res = axum::serve(listener, router)
            .with_graceful_shutdown(ui_bridge_shutdown_signal())
            .await;

        owner.shutdown_if_spawned_and_idle().await;

        match serve_res {
            Ok(()) => 0,
            Err(err) => {
                eprintln!("错误：UI Bridge 服务异常退出：{err}");
                1
            }
        }
    })
}

/// Non-GUI smoke verification used by CI installer lifecycle pipelines (`--smoke-test`).
pub fn run_smoke_test(profile: Option<&str>) -> i32 {
    let profile_cfg = ProfileConfig::resolve(profile);
    let _ = profile_cfg.ensure_dirs();
    let shell_logger = DesktopShellLogger::new(profile_cfg.logs_dir.clone());
    shell_logger.install_panic_hook();
    let staging_error = stage_bundled_binaries_with_diagnostics(&profile_cfg, Some(&shell_logger));
    let ui_secret = generate_ui_secret();
    let owner = OwnerManager::new(profile_cfg.clone(), ui_secret);

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio runtime");

    rt.block_on(async move {
        if let Err(err) = owner.connect_initial().await {
            let env = CommandEnvelope::<serde_json::Value>::failure(
                "hw.doctor",
                None,
                err,
                ResponseMeta::default(),
            );
            println!(
                "{}",
                serde_json::json!({
                    "ok": false,
                    "profile": profile_cfg.profile_name,
                    "instance_id": profile_cfg.instance_id,
                    "command_id": env.command_id,
                    "data": env.data,
                    "error": env.error,
                    "staging_error": staging_error.as_deref()
                })
            );
            return 1;
        }

        let env = match owner.dispatch_human_ui(None, CommandRequest::HwDoctor).await {
            Ok(e) => e,
            Err(err) => CommandEnvelope::<serde_json::Value>::failure(
                "hw.doctor",
                None,
                err,
                ResponseMeta::default(),
            ),
        };
        println!(
            "{}",
            serde_json::json!({
                "ok": env.ok,
                "profile": profile_cfg.profile_name,
                "instance_id": profile_cfg.instance_id,
                "command_id": env.command_id,
                "data": env.data,
                "error": env.error,
                "staging_error": staging_error.as_deref()
            })
        );
        owner.shutdown_if_spawned_and_idle().await;
        i32::from(!env.ok)
    })
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn build_native_ui_e2e_script_with_config(
    helper_url: Option<&str>,
    registry_pubkey: Option<&str>,
) -> String {
    let cfg_json = serde_json::json!({
        "helper_url": helper_url,
        "registry_pubkey": registry_pubkey,
    })
    .to_string();
    format!("window.__WPMMCC_E2E_CONFIG__ = {cfg_json};\n{NATIVE_UI_E2E_JS}")
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn build_native_ui_e2e_script() -> String {
    let helper_url = read_nonempty_env("WPMMCC_E2E_HELPER_URL");
    let registry_pubkey = read_nonempty_env("WPMMCC_E2E_REGISTRY_PUBKEY");
    build_native_ui_e2e_script_with_config(helper_url.as_deref(), registry_pubkey.as_deref())
}

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
const NATIVE_UI_E2E_JS: &str = r#"(async () => {
  const jsErrors = [];
  window.addEventListener("error", (ev) => {
    jsErrors.push(`error: ${ev.message || String(ev.error || ev)}`);
  });
  window.addEventListener("unhandledrejection", (ev) => {
    jsErrors.push(`unhandledrejection: ${String(ev.reason || ev)}`);
  });

  const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
  const waitUntil = async (predicate, timeoutMs, intervalMs = 100) => {
    const deadline = Date.now() + timeoutMs;
    while (Date.now() < deadline) {
      const val = predicate();
      if (val) return val;
      await sleep(intervalMs);
    }
    return predicate();
  };

  const setReactInputValue = (el, value) => {
    const proto = window.HTMLInputElement.prototype;
    const desc = Object.getOwnPropertyDescriptor(proto, "value");
    if (desc && desc.set) {
      desc.set.call(el, value);
    } else {
      el.value = value;
    }
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };

  const findSectionByHeading = (needle) => {
    const h2 = Array.from(document.querySelectorAll("h2")).find((h) =>
      (h.textContent || "").includes(needle)
    );
    return h2 ? h2.closest("section") : null;
  };

  const isTauriRuntime = Boolean(
    window.__TAURI_INTERNALS__ && typeof window.__TAURI_INTERNALS__.invoke === "function"
  );
  const invoke = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  const e2eConfig = window.__WPMMCC_E2E_CONFIG__ || {};
  const helperUrl =
    typeof e2eConfig.helper_url === "string" ? e2eConfig.helper_url.replace(/\/+$/, "") : "";
  const registryPubkey =
    typeof e2eConfig.registry_pubkey === "string" ? e2eConfig.registry_pubkey.trim() : "";

  const report = {
    ok: false,
    is_tauri_runtime: isTauriRuntime,
    profile_name: null,
    default_projects_dir: null,
    hw_doctor_ok: false,
    hw_os: null,
    updater_check: null,
    i18n_toggled: false,
    deeplink_received: false,
    bus_event_received: false,
    wizard_project_created: false,
    created_project_dir: null,
    tabs_verified: 0,
    tabs: [],
    board_audit_rendered: false,
    preview_proxy_url: null,
    preview_telemetry_count: 0,
    issue_created_from_preview: false,
    l3_cancel_worked: false,
    checkpoint_restored: false,
    tarball_exported: false,
    exported_tarball_path: null,
    registry_refreshed: false,
    safety_scope_aligned: false,
    machine_ui_aligned: false,
    templates_global_scoped: false,
    project_reindexed: false,
    project_deleted_safe: false,
    js_errors: jsErrors,
    error: null,
  };

  try {
    if (!isTauriRuntime) {
      throw new Error("window.__TAURI_INTERNALS__.invoke is unavailable");
    }

    // TipBanner dismiss state lives in shared WKWebView localStorage (not profile-scoped).
    try {
      window.localStorage.removeItem("wpmmcc_dismissed_tips");
    } catch (_) {
      /* ignore */
    }

    // 1. Wait up to 12s for React root & shell activity buttons to mount (slow arm64 CI)
    const mounted = await waitUntil(() => {
      const root = document.getElementById("root");
      const activityBtns = document.querySelectorAll('[data-testid^="activity-btn-"]');
      return root && root.innerText.trim().length > 40 && activityBtns.length >= 5;
    }, 12000, 120);
    if (!mounted) {
      throw new Error("React root or navigation tabs did not mount within 12s");
    }

    // 1b. Wait for Owner supervisor Ready before IPC-heavy steps (catalog / hw.doctor).
    // On Error/Stopped (auto-restart budget exhausted), call restart_owner once to reset.
    let ownerReady = false;
    let lastOwnerState = null;
    let lastOwnerErr = null;
    let didManualRestart = false;
    {
      const deadline = Date.now() + 45000;
      while (Date.now() < deadline) {
        try {
          const st = await invoke("get_owner_status");
          lastOwnerState = st && st.state;
          lastOwnerErr = st && st.last_error;
          if (lastOwnerState === "ready" || lastOwnerState === "Ready") {
            ownerReady = true;
            break;
          }
          if (
            !didManualRestart &&
            (lastOwnerState === "error" ||
              lastOwnerState === "Error" ||
              lastOwnerState === "stopped" ||
              lastOwnerState === "Stopped")
          ) {
            didManualRestart = true;
            try {
              await invoke("restart_owner", { safeMode: false });
            } catch (_) {
              try {
                await invoke("restart_owner", { safe_mode: false });
              } catch (_) {
                /* keep polling */
              }
            }
          }
        } catch (_) {
          /* retry */
        }
        await sleep(250);
      }
    }
    if (!ownerReady) {
      throw new Error(
        `Owner not ready within 45s (state=${lastOwnerState}, last_error=${lastOwnerErr || ""})`
      );
    }

    // 2. Real Tauri IPC checks
    const profileInfo = await invoke("get_profile_info");
    report.profile_name = profileInfo?.profile_name ?? null;
    report.default_projects_dir = profileInfo?.default_projects_dir ?? null;

    let hwRes = null;
    for (let i = 0; i < 6; i++) {
      try {
        hwRes = await invoke("run_hardware_doctor");
      } catch (_) {
        hwRes = null;
      }
      if (hwRes && hwRes.data && hwRes.data.os) break;
      await sleep(500);
    }
    report.hw_doctor_ok = Boolean(hwRes && hwRes.data && hwRes.data.os);
    report.hw_os = hwRes?.data?.os ?? null;

    const updateCheck = await invoke("check_desktop_update");
    report.updater_check = updateCheck ?? null;

    // 3. Emit & verify wpmmcc://deeplink-auth (K30 confirmation modal gate!) & wpmmcc://bus-event AFTER React mount
    await sleep(350);
    await invoke("emit_e2e_native_probes");
    let authDlg = await waitUntil(() => {
      const dlg = document.querySelector('[role="dialog"]');
      return dlg && (dlg.innerText || "").includes("127.0.0.1:18999") ? dlg : null;
    }, 3000, 100);
    if (!authDlg) {
      await invoke("emit_e2e_native_probes");
      authDlg = await waitUntil(() => {
        const dlg = document.querySelector('[role="dialog"]');
        return dlg && (dlg.innerText || "").includes("127.0.0.1:18999") ? dlg : null;
      }, 4000, 100);
    }
    const deeplinkModalOpened = Boolean(authDlg);
    if (authDlg) {
      const cancelAuthBtn = Array.from(authDlg.querySelectorAll("button")).find(
        (b) => (b.textContent || "").trim() === "取消"
      );
      if (cancelAuthBtn) {
        cancelAuthBtn.click();
        await waitUntil(() => !document.querySelector('[role="dialog"]'), 2000, 80);
      }
    }
    report.deeplink_received = deeplinkModalOpened;

    // Re-emit bus ping after deeplink UI settles — the first ping can be overwritten by
    // Owner traffic during the auth modal window, leaving status-last-bus-event empty of
    // e2e.native.ping by the time we sample it.
    await invoke("e2e_emit_bus_ping");
    const busSeen = await waitUntil(() => {
      const statusEl = document.querySelector('[data-testid="status-last-bus-event"]');
      const statusText =
        statusEl?.getAttribute("title") ||
        statusEl?.textContent ||
        document.body.innerText ||
        "";
      return statusText.includes("e2e.native.ping") || statusText.includes("native-window-ok");
    }, 5000, 80);
    report.bus_event_received = Boolean(busSeen);

    // 4. Test real DOM language toggle (ensure ZH -> EN -> ZH)
    const langBtn = document.querySelector('button[title="Switch ZH / EN"]');
    if (!langBtn) {
      throw new Error("Language toggle button not found");
    }
    if ((langBtn.textContent || "").includes("中文")) {
      langBtn.click();
      await sleep(150);
    }
    const zhBefore = (document.body.innerText || "").includes("项目大厅");
    langBtn.click();
    const switchedToEn = await waitUntil(
      () => (document.body.innerText || "").includes("Project Lobby"),
      2000,
      80
    );
    langBtn.click();
    const switchedBackToZh = await waitUntil(
      () => (document.body.innerText || "").includes("项目大厅"),
      2000,
      80
    );
    report.i18n_toggled = Boolean(zhBefore && switchedToEn && switchedBackToZh);

    // 5. Open Project Creation Wizard from Home rail and run real DOM 3-step Wizard
    const PROJECT_NAV_BY_LABEL = {
      "概览与规范": "overview",
      "项目环境": "environment",
      "任务看板": "board",
      "测试与预览": "preview",
      "问题与 Agent": "issues",
      "安全与密钥": "safety",
      "项目协同": "collab",
      "交付导出": "delivery",
    };
    const clickNavTab = (label) => {
      const navId = PROJECT_NAV_BY_LABEL[label];
      const byTestId = navId
        ? document.querySelector(`[data-testid="project-nav-${navId}"]`)
        : null;
      if (byTestId) {
        byTestId.click();
        return byTestId;
      }
      const btn = Array.from(document.querySelectorAll("aside nav button")).find((b) => {
        const span = b.querySelector("[data-label]");
        return (span ? span.textContent : b.textContent || "").trim() === label;
      });
      if (!btn) {
        throw new Error(`Navigation tab not found: ${label}`);
      }
      btn.click();
      return btn;
    };

    const homeBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeBtn) {
      throw new Error("Home activity button not found");
    }
    homeBtn.click();
    const newProjBtn = await waitUntil(
      () => document.querySelector('[data-testid="rail-new-project-btn"]'),
      3000,
      80
    );
    if (!newProjBtn) {
      throw new Error("ProjectRail new project button not found");
    }
    newProjBtn.click();
    const wizardReady = await waitUntil(
      () => (document.body.innerText || "").includes("向导式初始化项目"),
      4000,
      100
    );
    if (!wizardReady) {
      throw new Error("OverviewTab project creation wizard did not render");
    }

    const wizardSection = findSectionByHeading("向导式初始化项目") || document;

    // Step 1: Select Web profile card & click Next
    const webCard = await waitUntil(
      () =>
        Array.from(wizardSection.querySelectorAll("button")).find((b) =>
          (b.textContent || "").includes("Web 全栈 / CMS")
        ),
      3000,
      80
    );
    if (!webCard) {
      throw new Error("Wizard Step 1 Web profile card not found");
    }
    webCard.click();
    await sleep(120);
    const nextBtn1 = Array.from(wizardSection.querySelectorAll("button")).find(
      (b) => (b.textContent || "").trim() === "下一步"
    );
    if (!nextBtn1) {
      throw new Error("Wizard Step 1 Next button not found");
    }
    nextBtn1.click();

    // Step 2: Fill project name & verify isolated default_projects_dir
    const step2Ready = await waitUntil(
      () => (wizardSection.innerText || "").includes("目标本地目录"),
      3000,
      80
    );
    if (!step2Ready) {
      throw new Error("Wizard Step 2 did not render");
    }
    const suffix = Date.now().toString().slice(-5);
    const step2Inputs = Array.from(wizardSection.querySelectorAll("input"));
    if (step2Inputs.length >= 2) {
      setReactInputValue(step2Inputs[0], `Native E2E Web ${suffix}`);
      await sleep(150);
      const currentDirVal = (step2Inputs[1].value || "").trim();
      const expectedBase = (report.default_projects_dir || "").replace(/\/+$/, "");
      if (expectedBase && !currentDirVal.startsWith(expectedBase)) {
        setReactInputValue(step2Inputs[1], `${expectedBase}/native-e2e-web-${suffix}`);
        await sleep(100);
      }
    }
    const nextBtn2 = Array.from(wizardSection.querySelectorAll("button")).find(
      (b) => (b.textContent || "").trim() === "下一步"
    );
    if (!nextBtn2) {
      throw new Error("Wizard Step 2 Next button not found");
    }
    nextBtn2.click();

    // Step 3: Instantiate official built-in Web template (official-web-vite-api)
    // Catalog loads async (with retries in OverviewTab); nudge mode toggle if still empty.
    const findCreateTplBtn = () => {
      const byId = document.querySelector(
        '[data-testid="wizard-use-builtin-official-web-vite-api"]'
      );
      if (byId) return byId;
      const scope = document.querySelector('[data-testid="wizard-step3-project-target"]')
        ?.parentElement || wizardSection || document;
      const btns = Array.from(scope.querySelectorAll("button")).filter((b) => {
        const t = b.textContent || "";
        return (
          t.includes("立即基于模板创建（免登录）") ||
          t.includes("Create From Template (No Login)")
        );
      });
      if (btns.length === 0) return null;
      const preferred = btns.find((b) => {
        const ctx = b.closest("div")?.textContent || b.parentElement?.textContent || "";
        return (
          ctx.includes("现代前后端全栈 Web 起步包") ||
          ctx.includes("official-web-vite-api")
        );
      });
      return preferred || btns[0];
    };
    let createTplBtn = await waitUntil(findCreateTplBtn, 12000, 150);
    if (!createTplBtn) {
      // Toggle Official mode off/on to re-enter the panel while catalog retries fill in.
      const modeBtns = Array.from(document.querySelectorAll("button"));
      const noneMode = modeBtns.find((b) => (b.textContent || "").includes("不使用模板") || (b.textContent || "").includes("No Template"));
      const officialMode = modeBtns.find((b) => (b.textContent || "").includes("官方免费") || (b.textContent || "").includes("Official Free"));
      if (noneMode) {
        noneMode.click();
        await sleep(200);
      }
      if (officialMode) {
        officialMode.click();
        await sleep(200);
      }
      createTplBtn = await waitUntil(findCreateTplBtn, 20000, 150);
    }
    if (!createTplBtn) {
      const step3 = document.querySelector('[data-testid="wizard-step3-project-target"]');
      const diag = ((step3 && step3.parentElement) || wizardSection || document).innerText || "";
      throw new Error(
        `Wizard Step 3 official Web template create button not found (diag=${diag.slice(0, 240)})`
      );
    }
    createTplBtn.click();

    // Intel macOS CI can be slow; retry the create click once if topbar stays empty.
    let createdDir = await waitUntil(() => {
      const headerDirInput = document.querySelector('[data-testid="topbar-project-dir"]');
      const val = (headerDirInput && headerDirInput.value ? headerDirInput.value : "").trim();
      if (
        val.length > 0 &&
        (!report.default_projects_dir || val.startsWith(report.default_projects_dir))
      ) {
        return val;
      }
      return null;
    }, 12000, 150);
    if (!createdDir) {
      createTplBtn.click();
      createdDir = await waitUntil(() => {
        const headerDirInput = document.querySelector('[data-testid="topbar-project-dir"]');
        const val = (headerDirInput && headerDirInput.value ? headerDirInput.value : "").trim();
        if (
          val.length > 0 &&
          (!report.default_projects_dir || val.startsWith(report.default_projects_dir))
        ) {
          return val;
        }
        return null;
      }, 20000, 150);
    }
    report.wizard_project_created = Boolean(createdDir);
    report.created_project_dir = createdDir || null;
    if (!createdDir) {
      const diag = document.querySelector('[data-testid="diag-message"]')?.innerText || "";
      throw new Error(
        `Wizard template create did not populate topbar projectDir within 32s (diag=${diag.slice(0, 180)})`
      );
    }

    // 6. Click through ALL 8 project views + global views in the real DOM
    const expectedTabs = [
      "概览与规范",
      "项目环境",
      "任务看板",
      "测试与预览",
      "问题与 Agent",
      "安全与密钥",
      "项目协同",
      "交付导出",
    ];
    for (const tabLabel of expectedTabs) {
      clickNavTab(tabLabel);
      await sleep(220);
      const contentEl = document.querySelector("main > div");
      const textLen = contentEl ? contentEl.innerText.trim().length : 0;
      let tabOk = textLen > 20;
      if (tabLabel === "项目环境") {
        const envRoot = await waitUntil(
          () => document.querySelector('[data-testid="environment-view"]'),
          3000,
          100
        );
        tabOk = Boolean(envRoot) && textLen > 20;
      }
      if (tabLabel === "任务看板") {
        const auditSection = await waitUntil(
          () =>
            document.querySelector('[data-testid="board-audit-feed"]') ||
            ((contentEl?.innerText || "").includes("本地 Agent 与控制面操作审计流")
              ? contentEl
              : null),
          3000,
          100
        );
        report.board_audit_rendered = Boolean(auditSection);
      }
      report.tabs.push({ label: tabLabel, tab_text_length: textLen, ok: tabOk });
    }
    report.tabs_verified = report.tabs.filter((t) => t.ok).length;

    for (const gid of ["templates", "machine", "account", "settings"]) {
      const gBtn = document.querySelector(`[data-testid="activity-btn-${gid}"]`);
      if (!gBtn) {
        throw new Error(`Global activity button not found: ${gid}`);
      }
      gBtn.click();
      await sleep(160);
      const mainEl = document.querySelector("main > div");
      const gLen = mainEl ? mainEl.innerText.trim().length : 0;
      if (gLen <= 20) {
        throw new Error(`Global view rendered empty content: ${gid}`);
      }
    }

    // Re-enter the created project via Home rail before project workflows
    const homeReenterBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeReenterBtn) {
      throw new Error("Home activity button not found when returning to project");
    }
    homeReenterBtn.click();
    const firstProjBtn = await waitUntil(
      () => document.querySelector('[data-testid="rail-project-item"]'),
      4000,
      100
    );
    if (!firstProjBtn) {
      throw new Error("Created project item not found in ProjectRail");
    }
    firstProjBtn.click();
    const projectMenuReady = await waitUntil(
      () => document.querySelector('[data-testid="project-nav-preview"]'),
      4000,
      100
    );
    if (!projectMenuReady) {
      throw new Error("Project menu rail did not render after selecting project");
    }

    // 7. Deep Interactive Flow #1: TestingTab Preview Proxy Error -> One-Click Issue
    if (!helperUrl) {
      throw new Error("WPMMCC_E2E_HELPER_URL missing from window.__WPMMCC_E2E_CONFIG__");
    }
    clickNavTab("测试与预览");
    const previewSection = await waitUntil(
      () => findSectionByHeading("Web 反代预览与探针抓错"),
      4000,
      100
    );
    if (!previewSection) {
      throw new Error("TestingTab preview section did not render");
    }
    const upstreamInput = Array.from(previewSection.querySelectorAll("input")).find((inp) =>
      (inp.getAttribute("placeholder") || "").includes("上游站点地址")
    );
    if (!upstreamInput) {
      throw new Error("TestingTab upstream URL input not found");
    }
    setReactInputValue(upstreamInput, `${helperUrl}/buggy-app`);
    await sleep(120);
    // Prove helper is reachable from Rust before starting the proxy (records /buggy-app hit).
    try {
      await invoke("e2e_loopback_get", { url: `${helperUrl}/buggy-app` });
    } catch (helperProbeErr) {
      throw new Error(`mock helper /buggy-app unreachable: ${helperProbeErr}`);
    }
    const startProxyBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("启动本地反代")
    );
    if (!startProxyBtn) {
      throw new Error("TestingTab start preview proxy button not found");
    }
    startProxyBtn.click();

    const proxyUrl = await waitUntil(() => {
      const code = Array.from(previewSection.querySelectorAll("code")).find((c) =>
        (c.textContent || "").trim().startsWith("http://127.0.0.1:")
      );
      return code ? (code.textContent || "").trim() : null;
    }, 10000, 100);
    if (!proxyUrl) {
      throw new Error("PreviewProxyServer did not publish proxy_url within 10s");
    }
    report.preview_proxy_url = proxyUrl;

    // Prefer Rust loopback GET: WKWebView on macOS CI raises TypeError: Load failed
    // for page-origin fetch() to freshly bound 127.0.0.1 PreviewProxy ports.
    let proxyStatus = 0;
    let proxyHtml = "";
    let lastProxyFetchErr = null;
    for (let attempt = 0; attempt < 12; attempt++) {
      try {
        const got = await invoke("e2e_loopback_get", { url: `${proxyUrl}/` });
        proxyStatus = Number(got?.status ?? 0);
        proxyHtml = String(got?.body ?? "");
        lastProxyFetchErr = null;
        break;
      } catch (fetchErr) {
        lastProxyFetchErr = fetchErr;
        await sleep(300);
      }
    }
    if (!proxyHtml && lastProxyFetchErr) {
      throw lastProxyFetchErr;
    }
    const proxyProbeInjected =
      proxyStatus >= 200 &&
      proxyStatus < 400 &&
      proxyHtml.includes("__wpmmccProbe") &&
      proxyHtml.includes("Buggy Preview Target");

    // Seed telemetry via Rust when the iframe cannot reach loopback (macOS CI privacy).
    if (proxyProbeInjected) {
      try {
        await invoke("e2e_seed_preview_telemetry", { proxyUrl });
      } catch (_) {
        /* iframe path may still populate telemetry */
      }
    }

    // Poll UI refresh telemetry button while the live iframe executes buggy-app's probe/telemetry POST
    let telemetryCount = 0;
    const telemetryDeadline = Date.now() + 5000;
    while (Date.now() < telemetryDeadline) {
      const refreshTelBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("拉取捕获报错")
      );
      if (refreshTelBtn) {
        refreshTelBtn.click();
      }
      await sleep(220);
      const latestBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
        (b.textContent || "").includes("拉取捕获报错")
      );
      const m = (latestBtn?.textContent || "").match(/\((\d+)\)/);
      telemetryCount = m ? Number(m[1]) : 0;
      if (telemetryCount >= 1) {
        break;
      }
    }
    report.preview_telemetry_count = telemetryCount;

    const createIssueBtn = Array.from(previewSection.querySelectorAll("button")).find(
      (b) =>
        (b.textContent || "").includes("一键转为 Issue") ||
        (b.textContent || "").includes("一键生成 Issue")
    );
    if (!createIssueBtn) {
      throw new Error("TestingTab one-click create Issue button not found");
    }
    createIssueBtn.click();
    const issueNoticeShown = await waitUntil(
      () => (document.querySelector("main")?.innerText || "").includes("一键生成 Issue"),
      5000,
      100
    );
    report.issue_created_from_preview = Boolean(
      proxyProbeInjected && telemetryCount >= 1 && issueNoticeShown
    );
    const stopProxyBtn = Array.from(previewSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("停止代理")
    );
    if (stopProxyBtn) {
      stopProxyBtn.click();
      await sleep(120);
    }

    // 8. Deep Interactive Flow #2: WorkspaceSafetyTab Checkpoint + ConfirmL3Modal Cancel & Confirm
    clickNavTab("安全与密钥");
    const cpSection = await waitUntil(
      () => findSectionByHeading("影子时光机快照与还原"),
      4000,
      100
    );
    if (!cpSection) {
      throw new Error("WorkspaceSafetyTab checkpoint section did not render");
    }
    const createCpBtn = Array.from(cpSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("立即打快照")
    );
    if (!createCpBtn) {
      throw new Error("WorkspaceSafetyTab create checkpoint button not found");
    }
    createCpBtn.click();

    const restoreBtn1 = await waitUntil(
      () =>
        Array.from(cpSection.querySelectorAll("button")).find((b) =>
          (b.textContent || "").includes("恢复（需人工确认）")
        ),
      6000,
      120
    );
    if (!restoreBtn1) {
      throw new Error("Checkpoint row with restore button did not appear");
    }
    restoreBtn1.click();

    const l3Dialog1 = await waitUntil(() => {
      const dlg = document.querySelector('[role="dialog"]');
      return dlg && (dlg.innerText || "").includes("确认还原时光机快照") ? dlg : null;
    }, 3000, 80);
    if (!l3Dialog1) {
      throw new Error("ConfirmL3Modal did not open on checkpoint restore click");
    }
    const cancelL3Btn = Array.from(l3Dialog1.querySelectorAll("button")).find(
      (b) => (b.textContent || "").trim() === "取消"
    );
    if (!cancelL3Btn) {
      throw new Error("ConfirmL3Modal cancel button not found");
    }
    cancelL3Btn.click();
    const l3ClosedAfterCancel = await waitUntil(
      () => !document.querySelector('[role="dialog"]'),
      2500,
      80
    );
    const notRestoredYet = !(cpSection.innerText || "").includes("已恢复");
    report.l3_cancel_worked = Boolean(l3ClosedAfterCancel && notRestoredYet);

    const restoreBtn2 = Array.from(cpSection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("恢复（需人工确认）")
    );
    if (!restoreBtn2) {
      throw new Error("Checkpoint restore button disappeared after L3 cancel");
    }
    restoreBtn2.click();
    const l3Dialog2 = await waitUntil(() => {
      const dlg = document.querySelector('[role="dialog"]');
      return dlg && (dlg.innerText || "").includes("确认还原时光机快照") ? dlg : null;
    }, 3000, 80);
    if (!l3Dialog2) {
      throw new Error("ConfirmL3Modal did not reopen on second restore click");
    }
    const confirmL3Btn = Array.from(l3Dialog2.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("确认执行")
    );
    if (!confirmL3Btn) {
      throw new Error("ConfirmL3Modal confirm button not found");
    }
    confirmL3Btn.click();
    const restoredOk = await waitUntil(
      () =>
        !document.querySelector('[role="dialog"]') &&
        (cpSection.innerText || "").includes("已恢复"),
      8000,
      120
    );
    report.checkpoint_restored = Boolean(restoredOk);

    const safetyScopeOk = await waitUntil(() => {
      const gitBox = document.querySelector('[data-testid="safety-git-remote-box"]');
      const lineageBox = document.querySelector('[data-testid="project-template-lineage-card"]');
      const primaryCatSel = document.querySelector('[data-testid="template-pack-primary-category"]');
      const subCatSel = document.querySelector('[data-testid="template-pack-subcategory"]');
      const publishBox = document.querySelector('[data-testid="template-cloud-publish-panel"]');
      const txt = document.body.innerText || "";
      const lineageTxt = lineageBox ? lineageBox.innerText || "" : "";
      return (
        Boolean(gitBox) &&
        Boolean(lineageBox) &&
        Boolean(primaryCatSel) &&
        Boolean(subCatSel) &&
        Boolean(publishBox) &&
        lineageTxt.includes("official-web-vite-api") &&
        txt.includes("接管绑定模板基线") &&
        txt.includes("活体项目模板包")
      );
    }, 3000, 100);
    report.safety_scope_aligned = Boolean(safetyScopeOk);

    // 9. Deep Interactive Flow #3: DeliveryTab Preflight + Prepare + L3 Export .tar.gz + registry_refresh
    clickNavTab("交付导出");
    const deliverySection = await waitUntil(
      () => findSectionByHeading("标准交付打包与 5 项安全门禁"),
      4000,
      100
    );
    if (!deliverySection) {
      throw new Error("DeliveryTab delivery section did not render");
    }
    const preflightBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("运行发版体检")
    );
    if (!preflightBtn) {
      throw new Error("DeliveryTab preflight button not found");
    }
    preflightBtn.click();
    const preflightPassed = await waitUntil(
      () => (deliverySection.innerText || "").includes("安全门禁通过"),
      5000,
      100
    );
    if (!preflightPassed) {
      throw new Error("DeliveryTab preflight did not pass");
    }

    const prepareBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("生成标准交付包")
    );
    if (!prepareBtn) {
      throw new Error("DeliveryTab release_prepare button not found");
    }
    prepareBtn.click();
    const preparedOk = await waitUntil(() => {
      const pre = deliverySection.querySelector('[data-testid="delivery-bundle-output"]');
      const txt = (pre?.textContent || "").trim();
      return txt.length > 10 && !txt.includes("打包被门禁拦截");
    }, 5000, 100);
    if (!preparedOk) {
      throw new Error("DeliveryTab release_prepare output did not appear");
    }

    const exportBtn = Array.from(deliverySection.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("导出交付包 .tar.gz（需人工确认）")
    );
    if (!exportBtn) {
      throw new Error("DeliveryTab L3 export button not found");
    }
    exportBtn.click();
    const exportDialog = await waitUntil(() => {
      const dlg = document.querySelector('[role="dialog"]');
      return dlg && (dlg.innerText || "").includes("确认导出交付包 .tar.gz") ? dlg : null;
    }, 3000, 80);
    if (!exportDialog) {
      throw new Error("DeliveryTab export ConfirmL3Modal did not open");
    }
    const exportConfirmBtn = Array.from(exportDialog.querySelectorAll("button")).find((b) =>
      (b.textContent || "").includes("确认执行")
    );
    if (!exportConfirmBtn) {
      throw new Error("DeliveryTab export ConfirmL3Modal confirm button not found");
    }
    exportConfirmBtn.click();
    const exportOutputText = await waitUntil(() => {
      if (document.querySelector('[role="dialog"]')) return null;
      const pre = deliverySection.querySelector('[data-testid="delivery-bundle-output"]');
      const txt = pre?.textContent || "";
      return txt.includes(".tar.gz") && !txt.includes("导出 .tar.gz 失败") ? txt : null;
    }, 8000, 120);
    report.tarball_exported = Boolean(exportOutputText);
    if (exportOutputText) {
      const m1 = exportOutputText.match(/归档路径:\s*([^\r\n]+\.tar\.gz)/);
      const m2 = exportOutputText.match(/"(?:archive_path|output_path|tarball_path)"\s*:\s*"([^"]+\.tar\.gz)"/);
      report.exported_tarball_path = (m1 && m1[1]) || (m2 && m2[1]) || null;
    }

    // Track-B Signed Registry Hot-Update via MachineView UI
    if (!registryPubkey) {
      throw new Error("WPMMCC_E2E_REGISTRY_PUBKEY missing from window.__WPMMCC_E2E_CONFIG__");
    }
    const machineBtn = document.querySelector('[data-testid="activity-btn-machine"]');
    if (!machineBtn) {
      throw new Error("Machine activity button not found");
    }
    machineBtn.click();
    const dockerTabBtn = await waitUntil(
      () => document.querySelector('[data-testid="machine-tab-docker"]'),
      3000,
      80
    );
    if (dockerTabBtn) {
      dockerTabBtn.click();
    }
    const dockerCardOk = await waitUntil(() => {
      const card = document.querySelector('[data-testid="docker-engine-status-card"]');
      if (!card) return false;
      const txt = card.innerText || "";
      return txt.includes("docker.m.daocloud.io") && Boolean(card.querySelector("select"));
    }, 6000, 120);
    const regSectionReady = await waitUntil(
      () => document.querySelector('[data-testid="registry-refresh-btn"]'),
      4000,
      100
    );
    if (!regSectionReady) {
      throw new Error("MachineView Track-B registry refresh section did not render");
    }
    const regUrlInput = document.querySelector('[data-testid="registry-url-input"]');
    const regPubkeyInput = document.querySelector('[data-testid="registry-pubkey-input"]');
    const regBtn = document.querySelector('[data-testid="registry-refresh-btn"]');
    if (!regUrlInput || !regPubkeyInput || !regBtn) {
      throw new Error("MachineView Track-B registry refresh inputs/button not found");
    }
    setReactInputValue(regUrlInput, `${helperUrl}/signed-mirrors.json`);
    setReactInputValue(regPubkeyInput, registryPubkey);
    await sleep(120);
    // Warm helper so /signed-mirrors.json is observed even if UI refresh races.
    try {
      await invoke("e2e_loopback_get", { url: `${helperUrl}/signed-mirrors.json` });
    } catch (regProbeErr) {
      throw new Error(`mock helper /signed-mirrors.json unreachable: ${regProbeErr}`);
    }
    regBtn.click();
    const regVerified = await waitUntil(() => {
      const box = document.querySelector('[data-testid="registry-refresh-result"]');
      const txt = box?.innerText || "";
      return (
        (txt.includes("mirrors.json") || txt.includes("asset_kind")) &&
        txt.includes("verified_ed25519") &&
        txt.includes("true")
      );
    }, 12000, 120);
    report.registry_refreshed = Boolean(regVerified);

    const catalogTabBtn = document.querySelector('[data-testid="machine-tab-catalog"]');
    if (catalogTabBtn) {
      catalogTabBtn.click();
    }
    const orphanPanelOk = await waitUntil(
      () => Boolean(document.querySelector('[data-testid="machine-orphan-volumes-panel"]')),
      3000,
      100
    );
    const runtimesTabBtn = document.querySelector('[data-testid="machine-tab-runtimes"]');
    if (runtimesTabBtn) {
      runtimesTabBtn.click();
    }
    const runtimesPanelOk = await waitUntil(
      () =>
        Boolean(document.querySelector('[data-testid="runtime-offline-toggle-btn"]')) &&
        Boolean(document.querySelector('[data-testid="agent-adapters-section"]')),
      4000,
      100
    );
    report.machine_ui_aligned = Boolean(dockerCardOk && orphanPanelOk && runtimesPanelOk);

    // 10. Deep Interactive Flow #4: ProjectRail project_reindex + safe project_delete (purge_files=false)
    const homeCleanupBtn = document.querySelector('[data-testid="activity-btn-home"]');
    if (!homeCleanupBtn) {
      throw new Error("Home activity button not found before reindex/delete");
    }
    homeCleanupBtn.click();
    const reindexBtn = await waitUntil(
      () => document.querySelector('[data-testid="project-reindex-btn"]'),
      4000,
      100
    );
    if (!reindexBtn) {
      throw new Error("ProjectRail project-reindex-btn not found");
    }
    reindexBtn.click();
    const reindexOk = await waitUntil(() => {
      const msg = document.querySelector('[data-testid="diag-message"]')?.innerText || "";
      return msg.includes("项目本地索引已重建");
    }, 5000, 100);
    report.project_reindexed = Boolean(reindexOk);

    const deleteBtn = await waitUntil(() => {
      const btn = document.querySelector('[data-testid="project-delete-btn"]');
      return btn && !btn.disabled ? btn : null;
    }, 4000, 100);
    if (!deleteBtn) {
      throw new Error("ProjectRail project-delete-btn not enabled for active project");
    }
    deleteBtn.click();

    const deleteModal = await waitUntil(
      () => document.querySelector('[data-testid="project-delete-modal"]'),
      3000,
      80
    );
    if (!deleteModal) {
      throw new Error("project-delete-modal did not open");
    }
    const purgeCheckbox = deleteModal.querySelector('[data-testid="project-delete-purge-checkbox"]');
    const purgeDefaultUnchecked = Boolean(purgeCheckbox && purgeCheckbox.checked === false);
    const deleteConfirmBtn = deleteModal.querySelector('[data-testid="project-delete-confirm-btn"]');
    if (!deleteConfirmBtn) {
      throw new Error("project-delete-confirm-btn not found");
    }
    deleteConfirmBtn.click();

    const deletedSafeOk = await waitUntil(() => {
      const modalGone = !document.querySelector('[data-testid="project-delete-modal"]');
      const topbarInp = document.querySelector('[data-testid="topbar-project-dir"]');
      const dirCleared = !topbarInp || (topbarInp.value || "").trim() === "";
      const asideTxt = document.querySelector("aside")?.innerText || "";
      const removedFromList = asideTxt.includes("暂无索引项目");
      const diagTxt = document.querySelector('[data-testid="diag-message"]')?.innerText || "";
      const hasDoneMsg = diagTxt.includes("已移除项目");
      return modalGone && dirCleared && removedFromList && hasDoneMsg;
    }, 6000, 120);
    report.project_deleted_safe = Boolean(purgeDefaultUnchecked && deletedSafeOk);

    const templatesGlobalBtn = document.querySelector('[data-testid="activity-btn-templates"]');
    if (templatesGlobalBtn) {
      templatesGlobalBtn.click();
    }
    // Prefer testids over TipBanner copy — dismissed tips hide Chinese hint text.
    const templatesGlobalOk = await waitUntil(() => {
      const l1Ai = document.querySelector('[data-testid="tpl-l1-filter-ai-agents"]');
      const tip = document.querySelector('[data-testid="tip-banner-templates-project-hint"]');
      const txt = document.body.innerText || "";
      const hintVisible =
        Boolean(tip) ||
        txt.includes("当前未选中本地项目") ||
        txt.includes("No active project selected");
      const noProjectPackUi = !document.querySelector(
        '[data-testid="template-pack-primary-category"]'
      );
      return Boolean(l1Ai) && hintVisible && noProjectPackUi;
    }, 8000, 100);
    let twoTierAndHandoffOk = false;
    if (templatesGlobalOk) {
      const l1Ai = document.querySelector('[data-testid="tpl-l1-filter-ai-agents"]');
      l1Ai?.click();
      const l2Rag = await waitUntil(
        () => document.querySelector('[data-testid="tpl-l2-filter-rag"]'),
        4000,
        80
      );
      l2Rag?.click();
      const useBtn = await waitUntil(
        () => document.querySelector('[data-testid="use-template-wizard-official-ai-llm-rag"]'),
        5000,
        80
      );
      if (l2Rag && useBtn) {
        useBtn.click();
        const handoffOk = await waitUntil(() => {
          const modal = document.querySelector('[data-testid="wizard-modal"]');
          const pinnedCard = document.querySelector('[data-testid="wizard-pinned-card-official-ai-llm-rag"]');
          const nameInp = document.querySelector('[data-testid="wizard-step3-name-input"]');
          const dirInp = document.querySelector('[data-testid="wizard-step3-dir-input"]');
          return Boolean(modal && pinnedCard && nameInp && dirInp);
        }, 6000, 80);
        twoTierAndHandoffOk = Boolean(handoffOk);
      }
    }
    report.templates_global_scoped = Boolean(templatesGlobalOk && twoTierAndHandoffOk);

    report.ok = Boolean(
      report.is_tauri_runtime &&
        Boolean(report.profile_name) &&
        report.hw_doctor_ok &&
        report.updater_check !== null &&
        report.i18n_toggled &&
        report.deeplink_received &&
        report.bus_event_received &&
        report.wizard_project_created &&
        report.tabs_verified >= 8 &&
        report.board_audit_rendered &&
        report.issue_created_from_preview &&
        report.l3_cancel_worked &&
        report.checkpoint_restored &&
        report.safety_scope_aligned &&
        report.tarball_exported &&
        report.registry_refreshed &&
        report.machine_ui_aligned &&
        report.project_reindexed &&
        report.project_deleted_safe &&
        report.templates_global_scoped &&
        report.js_errors.length === 0
    );
  } catch (err) {
    report.ok = false;
    // WKWebView eval stacks are often just "@tauri://localhost:LINE:COL" — keep message first.
    const msg = err && err.message ? String(err.message) : "";
    const stack = err && err.stack ? String(err.stack) : "";
    report.error = msg ? (stack && stack !== msg ? `${msg} | ${stack}` : msg) : stack || String(err);
  } finally {
    try {
      if (isTauriRuntime) {
        await invoke("finish_ui_e2e", { report });
      }
    } catch (_ignore) {
      // Rust 120s watchdog will write timeout report and exit non-zero
    }
  }
})();"#;

#[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
fn capture_native_window_meta(window: &tauri::WebviewWindow) -> serde_json::Value {
    let title = window.title().unwrap_or_default();
    let is_visible = window.is_visible().unwrap_or(false);
    let scale_factor = window.scale_factor().unwrap_or(1.0);
    let (inner_width, inner_height) = window
        .inner_size()
        .map(|s| (s.width, s.height))
        .unwrap_or((0, 0));
    serde_json::json!({
        "label": window.label(),
        "title": title,
        "is_visible": is_visible,
        "inner_width": inner_width,
        "inner_height": inner_height,
        "scale_factor": scale_factor,
    })
}

async fn poll_owner_events_loop(
    owner: OwnerManager,
    profile_info: Arc<StdRwLock<ProfileRuntimeInfo>>,
    shell_logger: DesktopShellLogger,
    app_handle: tauri::AppHandle,
) {
    let mut last_seq: Option<u64> = None;
    let mut last_epoch: Option<String> = None;
    let mut resync_rx = owner.subscribe_resync_events();
    let mut status_rx = owner.subscribe_status_events();

    let _ = app_handle.emit("wpmmcc://owner-status", owner.get_status());

    loop {
        while let Ok(status_dto) = status_rx.try_recv() {
            let _ = app_handle.emit("wpmmcc://owner-status", status_dto);
        }
        while let Ok(resync_evt) = resync_rx.try_recv() {
            last_epoch = Some(resync_evt.epoch.clone());
            last_seq = Some(resync_evt.seq);
            let _ = app_handle.emit("wpmmcc://bus-event", resync_evt);
        }

        // A5: When supervisor is in Error or Stopped state, STOP hammering connect_or_spawn
        // and wait passively until human triggers `restart_owner`.
        let current_phase = owner
            .supervisor
            .lock()
            .map(|s| s.phase)
            .unwrap_or(OwnerSupervisorPhase::Error);
        if matches!(
            current_phase,
            OwnerSupervisorPhase::Error | OwnerSupervisorPhase::Stopped
        ) {
            tokio::select! {
                Ok(status_dto) = status_rx.recv() => {
                    let _ = app_handle.emit("wpmmcc://owner-status", status_dto);
                }
                _ = tokio::time::sleep(Duration::from_millis(500)) => {}
            }
            continue;
        }

        match owner
            .poll_events_once_supervised(last_seq, last_epoch.as_deref())
            .await
        {
            Ok(poll) => {
                let transitioned_ready = owner
                    .supervisor
                    .lock()
                    .map(|mut sup| {
                        let was_ready = sup.phase == OwnerSupervisorPhase::Ready;
                        if !was_ready {
                            sup.mark_ready();
                        }
                        !was_ready
                    })
                    .unwrap_or(false);
                if transitioned_ready {
                    let _ = app_handle.emit("wpmmcc://owner-status", owner.get_status());
                }

                if last_seq.is_none() {
                    last_epoch = Some(poll.epoch);
                    last_seq = Some(poll.current_seq);
                } else if poll.resync_required {
                    let resync_evt = BusEvent {
                        event_id: format!("ev_{}", Uuid::new_v4().simple()),
                        epoch: poll.epoch.clone(),
                        seq: poll.current_seq,
                        event: "bus.resync_required".to_string(),
                        project_id: None,
                        env_id: None,
                        execution_id: None,
                        detail: serde_json::json!({
                            "reason": "cursor_gap_or_epoch_change",
                            "oldest_seq": poll.oldest_seq,
                            "current_seq": poll.current_seq
                        }),
                        resync_required: true,
                    };
                    let _ = app_handle.emit("wpmmcc://bus-event", resync_evt);
                    last_epoch = Some(poll.epoch);
                    last_seq = Some(poll.current_seq);
                } else {
                    last_epoch = Some(poll.epoch);
                    for evt in poll.events {
                        if evt.seq > last_seq.unwrap_or(0) {
                            last_seq = Some(evt.seq);
                        }
                        if evt.event == "hw.storage_migrated" {
                            let _ = refresh_profile_info(
                                &owner.profile_cfg,
                                &profile_info,
                                evt.detail.as_str(),
                            );
                        }
                        let _ = app_handle.emit("wpmmcc://bus-event", evt);
                    }
                    if poll.current_seq > last_seq.unwrap_or(0) {
                        last_seq = Some(poll.current_seq);
                    }
                }
                tokio::time::sleep(Duration::from_millis(150)).await;
            }
            Err(err) => {
                let backoff_plan = owner
                    .supervisor
                    .lock()
                    .ok()
                    .and_then(|mut sup| {
                        sup.record_failure_and_plan_restart(Instant::now(), err.message.clone())
                    });
                let status_now = owner.get_status();
                let _ = app_handle.emit("wpmmcc://owner-status", status_now.clone());

                match backoff_plan {
                    Some(backoff) => {
                        shell_logger.log_line(
                            "WARN",
                            "supervisor",
                            &format!(
                                "owner poll failed ({}); scheduling auto-restart {}/{} after {}ms",
                                err.message,
                                status_now.recent_restarts,
                                status_now.max_restarts_per_window,
                                backoff.as_millis()
                            ),
                        );
                        tokio::select! {
                            Ok(status_dto) = status_rx.recv() => {
                                let _ = app_handle.emit("wpmmcc://owner-status", status_dto);
                                continue;
                            }
                            _ = tokio::time::sleep(backoff) => {}
                        }
                        let still_recovering = owner
                            .supervisor
                            .lock()
                            .map(|s| (s.phase == OwnerSupervisorPhase::Recovering, s.safe_mode))
                            .unwrap_or((false, false));
                        if still_recovering.0 {
                            let _ = owner.connect_with_options(still_recovering.1).await;
                        }
                    }
                    None => {
                        shell_logger.log_line(
                            "ERROR",
                            "supervisor",
                            &format!(
                                "owner restart budget exhausted ({}/{} within 60s); entering error state: {}",
                                status_now.recent_restarts,
                                status_now.max_restarts_per_window,
                                err.message
                            ),
                        );
                    }
                }
            }
        }
    }
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run(profile: Option<&str>) {
    run_with_options(profile, None);
}

pub fn run_with_options(profile: Option<&str>, ui_e2e_report: Option<&str>) {
    let profile_cfg = ProfileConfig::resolve(profile);
    let _ = profile_cfg.ensure_dirs();
    let shell_logger = DesktopShellLogger::new(profile_cfg.logs_dir.clone());
    shell_logger.install_panic_hook();
    let staging_error = stage_bundled_binaries_with_diagnostics(&profile_cfg, Some(&shell_logger));
    let profile_info = profile_cfg.to_runtime_info();
    let ui_secret = generate_ui_secret();
    let owner = OwnerManager::new(profile_cfg, ui_secret);

    if let Err(err) = tauri::async_runtime::block_on(owner.connect_initial()) {
        let msg = format!(
            "Desktop 无法连接或启动 runtime owner [{:?}]：{}",
            err.code, err.message
        );
        shell_logger.log_line("ERROR", "startup", &msg);
        eprintln!("错误：{msg}");
    }

    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    let _ = ui_e2e_report;

    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let ui_e2e_path = ui_e2e_report
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    if let Some(ref report_path) = ui_e2e_path {
        let _ = std::fs::remove_file(report_path);
    }

    let builder = create_specta_builder();

    #[cfg(debug_assertions)]
    if ui_e2e_path.is_none() {
        let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src/bindings.ts");
        let _ = builder.export(Typescript::default(), out_path);
    }

    let mut tauri_builder = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_opener::init())
        .plugin(tauri_plugin_updater::Builder::new().build());

    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let enable_single_instance = ui_e2e_path.is_none();
    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    let enable_single_instance = true;

    if enable_single_instance {
        tauri_builder = tauri_builder.plugin(tauri_plugin_single_instance::init(|app, args, _cwd| {
            for arg in args {
                if let Some(payload) = parse_deeplink_auth_url(&arg) {
                    let _ = app.emit("wpmmcc://deeplink-auth", payload);
                }
            }
            if let Some(window) = app.get_webview_window("main") {
                let _ = window.show();
                let _ = window.set_focus();
            }
        }));
    }

    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let ui_e2e_path_for_setup = ui_e2e_path.clone();

    let app = tauri_builder
        .manage(AppState {
            owner,
            profile_info: Arc::new(StdRwLock::new(profile_info)),
            shell_logger,
            event_pump_task: StdMutex::new(None),
            auth_callback_cancel: StdMutex::new(None),
            #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
            ui_e2e_report_path: ui_e2e_path,
            #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
            native_window_meta: StdMutex::new(None),
        })
        .invoke_handler(builder.invoke_handler())
        .setup(move |app| {
            builder.mount_events(app);
            let app_handle = app.handle().clone();
            let owner_for_task = app_handle.state::<AppState>().owner.clone();
            let profile_info_for_task = app_handle.state::<AppState>().profile_info.clone();
            let logger_for_task = app_handle.state::<AppState>().shell_logger.clone();
            if let Some(err_msg) = staging_error {
                let _ = app_handle.emit(
                    "wpmmcc://bus-event",
                    BusEvent {
                        event_id: format!("ev_{}", Uuid::new_v4().simple()),
                        epoch: owner_for_task.current_epoch(),
                        seq: 0,
                        event: "sidecar.staging_failed".to_string(),
                        project_id: None,
                        env_id: None,
                        execution_id: None,
                        detail: serde_json::Value::String(err_msg),
                        resync_required: false,
                    },
                );
            }
            let handle_for_events = app_handle.clone();
            let pump_task = tauri::async_runtime::spawn(async move {
                poll_owner_events_loop(
                    owner_for_task,
                    profile_info_for_task,
                    logger_for_task,
                    handle_for_events,
                )
                .await;
            });
            if let Ok(mut guard) = app_handle.state::<AppState>().event_pump_task.lock() {
                *guard = Some(pump_task);
            }

            #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
            if let Some(report_path) = ui_e2e_path_for_setup {
                if let Some(window) = app.get_webview_window("main") {
                    let _ = window.show();
                    let meta = capture_native_window_meta(&window);
                    if let Ok(mut guard) = app.state::<AppState>().native_window_meta.lock() {
                        *guard = Some(meta);
                    }
                }

                // Hard 120s watchdog — arm64 CI VMs (3-core) need headroom beyond 55s.
                let watchdog_path = report_path.clone();
                let watchdog_app = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_secs(120)).await;
                    if !watchdog_path.exists() {
                        let meta = watchdog_app
                            .state::<AppState>()
                            .native_window_meta
                            .lock()
                            .ok()
                            .and_then(|g| g.clone());
                        let timeout_payload = serde_json::json!({
                            "ok": false,
                            "error": "native WKWebView E2E timeout (120s)"
                        });
                        let _ = write_ui_e2e_report(&watchdog_path, timeout_payload, meta.as_ref());
                        exit_ui_e2e_with_fallback(&watchdog_app, 1);
                    }
                });

                // Native WKWebView E2E driver task
                let driver_app = app.handle().clone();
                let driver_path = report_path;
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(std::time::Duration::from_millis(1500)).await;
                    if let Some(window) = driver_app.get_webview_window("main") {
                        let _ = window.show();
                        let meta = capture_native_window_meta(&window);
                        if let Ok(mut guard) =
                            driver_app.state::<AppState>().native_window_meta.lock()
                        {
                            *guard = Some(meta);
                        }
                    }

                    if let Some(window) = driver_app.get_webview_window("main") {
                        let eval_script = build_native_ui_e2e_script();
                        if let Err(err) = window.eval(&eval_script) {
                            let meta = driver_app
                                .state::<AppState>()
                                .native_window_meta
                                .lock()
                                .ok()
                                .and_then(|g| g.clone());
                            let _ = write_ui_e2e_report(
                                &driver_path,
                                serde_json::json!({
                                    "ok": false,
                                    "error": format!("window.eval failed: {err}")
                                }),
                                meta.as_ref(),
                            );
                            exit_ui_e2e_with_fallback(&driver_app, 1);
                        }
                    } else {
                        let _ = write_ui_e2e_report(
                            &driver_path,
                            serde_json::json!({
                                "ok": false,
                                "error": "main WebviewWindow not found"
                            }),
                            None,
                        );
                        exit_ui_e2e_with_fallback(&driver_app, 1);
                    }
                });
            }

            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("error while building wpmmcc-dev desktop application");

    app.run(|app_handle, event| {
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        if let RunEvent::Opened { urls } = &event {
            for url in urls {
                if let Some(payload) = parse_deeplink_auth_url(url.as_str()) {
                    let _ = app_handle.emit("wpmmcc://deeplink-auth", payload);
                }
            }
        }
        if let RunEvent::Exit = event {
            if let Ok(mut guard) = app_handle.state::<AppState>().auth_callback_cancel.lock()
                && let Some(cancel) = guard.take()
            {
                let _ = cancel.send(());
            }
            if let Ok(mut guard) = app_handle.state::<AppState>().event_pump_task.lock()
                && let Some(task) = guard.take()
            {
                task.abort();
            }
            let owner = app_handle.state::<AppState>().owner.clone();
            tauri::async_runtime::block_on(owner.shutdown_if_spawned_and_idle());
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn export_ts_bindings() {
        let out_path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../src/bindings.ts");
        export_bindings_to(&out_path).expect("export bindings.ts");
        assert!(out_path.is_file());
    }

    #[test]
    fn parses_valid_deeplink_auth_urls_and_rejects_malformed() {
        let valid = "wpmmcc://auth/callback?api_url=http%3A%2F%2F127.0.0.1%3A8787&email=dev%2B1%40example.com&token=wpt_abc123";
        let parsed = parse_deeplink_auth_url(valid).unwrap();
        assert_eq!(parsed.api_url, "http://127.0.0.1:8787");
        assert_eq!(parsed.email, "dev+1@example.com");
        assert_eq!(parsed.token, "wpt_abc123");
        assert_eq!(parsed.code, None);

        // K30 critical fix: missing api_url MUST default to official HTTPS, NEVER plaintext http://127.0.0.1:8787!
        let dev_scheme = "wpmmcc-dev://auth/callback?email=dev%40example.com&token=wpt_xyz";
        let parsed2 = parse_deeplink_auth_url(dev_scheme).unwrap();
        assert_eq!(parsed2.api_url, OFFICIAL_CLOUD_API_BASE_URL);
        assert_eq!(parsed2.email, "dev@example.com");
        assert_eq!(parsed2.token, "wpt_xyz");
        assert_eq!(parsed2.code, None);

        // K30 / B5: 60s single-use exchange `code` param supported without legacy token
        let code_link = "wpmmcc://auth/callback?code=wpc_onetime_999&email=alice%40example.com";
        let parsed_code = parse_deeplink_auth_url(code_link).unwrap();
        assert_eq!(parsed_code.api_url, OFFICIAL_CLOUD_API_BASE_URL);
        assert_eq!(parsed_code.email, "alice@example.com");
        assert_eq!(parsed_code.token, "");
        assert_eq!(parsed_code.code.as_deref(), Some("wpc_onetime_999"));

        assert!(parse_deeplink_auth_url("https://example.com/auth").is_none());
        assert!(parse_deeplink_auth_url("wpmmcc://auth/callback?email=a@b.com").is_none());
    }

    #[test]
    fn updater_config_has_https_endpoint_and_no_dummy_test_pubkey() {
        let cfg_raw = include_str!("../tauri.conf.json");
        let cfg: serde_json::Value = serde_json::from_str(cfg_raw).unwrap();
        let pubkey = cfg["plugins"]["updater"]["pubkey"].as_str().unwrap().trim();
        assert_ne!(
            pubkey, DUMMY_SEQUENTIAL_UPDATER_PUBKEY,
            "tauri.conf.json must NEVER contain the dummy sequential test key"
        );
        if !pubkey.is_empty() {
            validate_minisign_updater_pubkey(pubkey)
                .expect("non-empty pubkey in tauri.conf.json must be valid non-dummy Minisign key");
        }
        let endpoints = cfg["plugins"]["updater"]["endpoints"].as_array().unwrap();
        assert!(!endpoints.is_empty());
        assert!(endpoints[0].as_str().unwrap().starts_with("https://"));
        assert_eq!(cfg["bundle"]["createUpdaterArtifacts"], true);

        let rel_raw = include_str!("../tauri.release.conf.json");
        assert!(
            !rel_raw.contains(DUMMY_SEQUENTIAL_UPDATER_PUBKEY),
            "tauri.release.conf.json must NEVER contain dummy pubkey"
        );
    }

    #[test]
    fn ui_bridge_rejects_non_loopback_addresses() {
        assert!(is_loopback_listen_addr("127.0.0.1:18790"));
        assert!(is_loopback_listen_addr("localhost:18790"));
        assert!(is_loopback_listen_addr("127.0.0.1:0"));
        assert!(!is_loopback_listen_addr("0.0.0.0:18790"));
        assert!(!is_loopback_listen_addr("192.168.1.5:18790"));
        assert!(!is_loopback_listen_addr("example.com:80"));
        assert!(!is_loopback_listen_addr("localhost:notaport"));

        assert_eq!(run_ui_bridge(Some("test-reject"), "0.0.0.0:18790"), 2);
        assert_eq!(run_ui_bridge(Some("test-reject"), "192.168.1.5:18790"), 2);
    }

    #[test]
    fn ui_bridge_html_injection_mime_types_and_traversal_guard() {
        let tmp = std::env::temp_dir().join(format!(
            "wpmmcc-ui-bridge-dist-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(tmp.join("assets")).unwrap();
        std::fs::write(
            tmp.join("index.html"),
            "<!doctype html><html><head><title>App</title></head><body><div id=\"root\"></div></body></html>",
        )
        .unwrap();
        std::fs::write(tmp.join("assets/app.js"), "console.log('ok');").unwrap();
        std::fs::write(tmp.join("vite.svg"), "<svg></svg>").unwrap();

        let injected = render_bridge_index_html(Some(&tmp), "tok123");
        assert!(injected.contains(
            "<script>window.__WPMMCC_UI_BRIDGE__={\"token\":\"tok123\"};</script></head>"
        ));

        let fallback = render_bridge_index_html(None, "tok456");
        assert!(fallback.contains("window.__WPMMCC_UI_BRIDGE__={\"token\":\"tok456\"}"));

        assert_eq!(
            content_type_for_path(Path::new("a.js")),
            "application/javascript"
        );
        assert_eq!(content_type_for_path(Path::new("a.css")), "text/css");
        assert_eq!(content_type_for_path(Path::new("a.svg")), "image/svg+xml");
        assert_eq!(content_type_for_path(Path::new("a.png")), "image/png");
        assert_eq!(
            content_type_for_path(Path::new("a.json")),
            "application/json"
        );
        assert_eq!(
            content_type_for_path(Path::new("a.bin")),
            "application/octet-stream"
        );

        let ok_js = serve_dist_file(Some(&tmp), "assets/app.js");
        assert_eq!(ok_js.status(), StatusCode::OK);
        assert_eq!(
            ok_js.headers().get(header::CONTENT_TYPE).unwrap(),
            "application/javascript"
        );

        let ok_svg = serve_dist_file(Some(&tmp), "vite.svg");
        assert_eq!(ok_svg.status(), StatusCode::OK);
        assert_eq!(
            ok_svg.headers().get(header::CONTENT_TYPE).unwrap(),
            "image/svg+xml"
        );

        let traversal = serve_dist_file(Some(&tmp), "assets/../../Cargo.toml");
        assert_eq!(traversal.status(), StatusCode::FORBIDDEN);

        let missing = serve_dist_file(Some(&tmp), "assets/missing.js");
        assert_eq!(missing.status(), StatusCode::NOT_FOUND);

        let _ = std::fs::remove_dir_all(&tmp);
    }

    async fn raw_http_request(
        addr: std::net::SocketAddr,
        method: &str,
        path: &str,
        token: Option<&str>,
        body: Option<&str>,
    ) -> (u16, String, String) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let body_bytes = body.unwrap_or("").as_bytes();
        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n");
        if let Some(tok) = token {
            req.push_str(&format!("X-Wpmmcc-Ui-Token: {tok}\r\n"));
        }
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
            req.push_str(&format!("Content-Length: {}\r\n", body_bytes.len()));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.unwrap();
        if !body_bytes.is_empty() {
            stream.write_all(body_bytes).await.unwrap();
        }
        let mut buf = Vec::new();
        stream.read_to_end(&mut buf).await.unwrap();
        let text = String::from_utf8_lossy(&buf).into_owned();
        let (head, resp_body) = text.split_once("\r\n\r\n").unwrap_or((&text, ""));
        let status = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(0);
        (status, head.to_string(), resp_body.to_string())
    }

    #[tokio::test]
    async fn ui_bridge_router_serves_health_auth_dispatch_and_events() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let tmp_home = std::env::temp_dir().join(format!(
            "wpmmcc-ui-bridge-home-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_home).unwrap();
        let profile_name = format!("ut-ui-bridge-{}", Uuid::new_v4().simple());
        let profile_cfg = ProfileConfig::resolve_with_home(&tmp_home, Some(&profile_name));
        let _ = profile_cfg.ensure_dirs();
        let profile_info = profile_cfg.to_runtime_info();
        let ui_secret = generate_ui_secret();
        let mut owner_handle =
            OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).expect("start owner");
        let daemon_addr = owner_handle.info().listen_addr.clone();
        let client = OwnerClient::connect_existing(&profile_cfg, Some(&ui_secret))
            .await
            .expect("connect owner");
        let owner = OwnerManager::from_existing_client(profile_cfg.clone(), ui_secret, client);

        let tmp_dist = std::env::temp_dir().join(format!(
            "wpmmcc-ui-bridge-e2e-dist-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(tmp_dist.join("assets")).unwrap();
        std::fs::write(
            tmp_dist.join("index.html"),
            "<!doctype html><html><head><title>BridgeTest</title></head><body>ok</body></html>",
        )
        .unwrap();
        std::fs::write(tmp_dist.join("assets/main.css"), "body{margin:0}").unwrap();

        let token = Uuid::new_v4().simple().to_string();
        let state = Arc::new(UiBridgeState {
            owner: owner.clone(),
            profile_info: Arc::new(StdRwLock::new(profile_info.clone())),
            shell_logger: DesktopShellLogger::new(profile_cfg.logs_dir.clone()),
            daemon_addr: Some(daemon_addr.clone()),
            session_token: token.clone(),
            dist_dir: Some(tmp_dist.clone()),
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_ui_bridge_router(state)).await;
        });

        // 1. Health check (no auth required)
        let (st, _, body) = raw_http_request(addr, "GET", "/api/ui/health", None, None).await;
        assert_eq!(st, 200);
        let health: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(health["ok"], true);
        assert_eq!(health["service"], "wpmmcc-desktop-ui-bridge");
        assert_eq!(health["profile"], profile_info.profile_name);
        assert_eq!(health["daemon_addr"], daemon_addr);

        // 2. Root HTML injects token and static asset returns CSS
        let (st, head, body) = raw_http_request(addr, "GET", "/", None, None).await;
        assert_eq!(st, 200);
        assert!(head.to_ascii_lowercase().contains("text/html; charset=utf-8"));
        assert!(body.contains(&format!("window.__WPMMCC_UI_BRIDGE__={{\"token\":\"{token}\"}}")));

        let (st, head, body) = raw_http_request(addr, "GET", "/assets/main.css", None, None).await;
        assert_eq!(st, 200);
        assert!(head.to_ascii_lowercase().contains("text/css"));
        assert_eq!(body, "body{margin:0}");

        // 3. Auth guard rejects missing or wrong token
        let (st, _, _) = raw_http_request(addr, "GET", "/api/ui/profile-info", None, None).await;
        assert_eq!(st, 401);
        let (st, _, _) =
            raw_http_request(addr, "GET", "/api/ui/profile-info", Some("wrong"), None).await;
        assert_eq!(st, 401);

        // 4. Authenticated handshake, operations, profile-info, hardware-doctor, dispatch, run-targets, workspace-services
        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/handshake", Some(&token), None).await;
        assert_eq!(st, 200);
        let hs: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(hs["protocol_version"], wpmmcc_protocol::PROTOCOL_VERSION);
        assert_eq!(hs["profile"], profile_info.profile_name);

        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/operations?active_only=true", Some(&token), None)
                .await;
        assert_eq!(st, 200);
        assert!(serde_json::from_str::<serde_json::Value>(&body).unwrap().is_array());

        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/profile-info", Some(&token), None).await;
        assert_eq!(st, 200);
        let pinfo: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pinfo["profile_name"], profile_info.profile_name);

        let (st, _, body) =
            raw_http_request(addr, "POST", "/api/ui/hardware-doctor", Some(&token), Some("{}")).await;
        assert_eq!(st, 200);
        let hw: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(hw["ok"], true);
        assert!(hw["data"].is_object());

        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/dispatch",
            Some(&token),
            Some(r#"{"project_dir":null,"request":{"command":"project_list"}}"#),
        )
        .await;
        assert_eq!(st, 200);
        let disp: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(disp["ok"], true);

        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/run-targets",
            Some(&token),
            Some(r#"{"project_dir":""}"#),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(body.trim(), "[]");

        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/workspace-services",
            Some(&token),
            Some(r#"{"project_dir":""}"#),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(body.trim(), "[]");

        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/preview/stop",
            Some(&token),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);
        let stop_info: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(stop_info["running"], false);

        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/preview/telemetry",
            Some(&token),
            Some("{}"),
        )
        .await;
        assert_eq!(st, 200);
        assert_eq!(body.trim(), "[]");

        // 5. Daemon notify -> owner event ring -> GET /api/ui/events (queryless & cursor/epoch)
        let sample_env = CommandEnvelope::success(
            "board.upsert",
            Some("proj_bridge".to_string()),
            serde_json::json!({}),
            vec![],
            ResponseMeta::default(),
        );
        owner_handle.bus().notify_daemon_for_envelope(&sample_env).await;
        tokio::time::sleep(std::time::Duration::from_millis(80)).await;

        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/events", Some(&token), None).await;
        assert_eq!(st, 200);
        let evts: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(evts["ok"], true);
        assert_eq!(evts["resync_required"], false);
        let arr = evts["events"].as_array().unwrap();
        assert!(arr.iter().any(|e| e["event"] == "board.upsert.completed"));

        let epoch = evts["epoch"].as_str().unwrap();
        let cur_seq = evts["current_seq"].as_u64().unwrap();
        let (st, _, body) = raw_http_request(
            addr,
            "GET",
            &format!("/api/ui/events?since_seq={cur_seq}&epoch={epoch}"),
            Some(&token),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let tail: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(tail["resync_required"], false);
        assert!(tail["events"].as_array().unwrap().is_empty());

        let (st, _, body) = raw_http_request(
            addr,
            "GET",
            "/api/ui/events?since_seq=0&epoch=stale-epoch",
            Some(&token),
            None,
        )
        .await;
        assert_eq!(st, 200);
        let stale: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(stale["resync_required"], true);

        server_task.abort();
        owner_handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&tmp_dist);
        let _ = std::fs::remove_dir_all(&tmp_home);
    }

    #[tokio::test]
    async fn ui_bridge_l3_pending_approve_and_issue_ticket_end_to_end() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let tmp_home = std::env::temp_dir().join(format!(
            "wpmmcc-ui-bridge-l3-home-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&tmp_home).unwrap();
        let profile_name = format!("ut-ui-bridge-l3-{}", Uuid::new_v4().simple());
        let profile_cfg = ProfileConfig::resolve_with_home(&tmp_home, Some(&profile_name));
        let _ = profile_cfg.ensure_dirs();
        let profile_info = profile_cfg.to_runtime_info();
        let ui_secret = generate_ui_secret();
        let mut owner_handle =
            OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).expect("start owner");
        let client = OwnerClient::connect_existing(&profile_cfg, Some(&ui_secret))
            .await
            .expect("connect owner");
        let owner = OwnerManager::from_existing_client(profile_cfg.clone(), ui_secret, client.clone());

        let proj_dir = std::env::temp_dir().join(format!(
            "wpmmcc-ui-bridge-l3-proj-{}",
            Uuid::new_v4().simple()
        ));
        let init_env = owner
            .dispatch_human_ui(
                None,
                CommandRequest::ProjectInit {
                    dir: proj_dir.to_string_lossy().to_string(),
                    name: "L3 Bridge Test".to_string(),
                    profile: wpmmcc_protocol::ProjectProfile::Web,
                    overwrite: false,
                },
            )
            .await
            .expect("dispatch project init");
        assert!(init_env.ok, "project init failed: {:?}", init_env.error);

        let token = Uuid::new_v4().simple().to_string();
        let state = Arc::new(UiBridgeState {
            owner: owner.clone(),
            profile_info: Arc::new(StdRwLock::new(profile_info)),
            shell_logger: DesktopShellLogger::new(profile_cfg.logs_dir.clone()),
            daemon_addr: Some(owner_handle.info().listen_addr.clone()),
            session_token: token.clone(),
            dist_dir: None,
        });

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server_task = tokio::spawn(async move {
            let _ = axum::serve(listener, build_ui_bridge_router(state)).await;
        });

        // 1. All 3 L3 endpoints MUST reject missing or invalid X-Wpmmcc-Ui-Token with 401.
        let (st, _, _) = raw_http_request(addr, "GET", "/api/ui/l3-pending", None, None).await;
        assert_eq!(st, 401);
        let (st, _, _) = raw_http_request(
            addr,
            "POST",
            "/api/ui/approve-l3-request",
            Some("wrong-token"),
            Some(r#"{"request_id":"l3req_fake"}"#),
        )
        .await;
        assert_eq!(st, 401);
        let (st, _, _) = raw_http_request(
            addr,
            "POST",
            "/api/ui/issue-l3-ticket",
            None,
            Some(r#"{"project_dir":null,"request":{"command":"cloud_logout"}}"#),
        )
        .await;
        assert_eq!(st, 401);

        // 2. Trigger a LocalCli L3 command without a ticket -> denied & queued as pending.
        let cli_req = CommandRequest::SecretSet {
            key: "UI_BRIDGE_SECRET_KEY".to_string(),
            value: "top-secret-bridge-val".to_string(),
            env_profile: "dev".to_string(),
        };
        let denied = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: true,
                    ui_nonce: None,
                },
                Some(&proj_dir),
                cli_req.clone(),
            )
            .await
            .expect("dispatch denied");
        assert!(!denied.ok);
        assert_eq!(
            denied.error.as_ref().unwrap().code,
            wpmmcc_protocol::ErrorCode::AuthHumanApprovalRequired
        );

        // 3. GET /api/ui/l3-pending returns the queued request (with redacted secret value).
        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/l3-pending", Some(&token), None).await;
        assert_eq!(st, 200);
        let pending_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(pending_json["ok"], true);
        let reqs = pending_json["requests"].as_array().unwrap();
        assert_eq!(reqs.len(), 1);
        let request_id = reqs[0]["request_id"].as_str().unwrap().to_string();
        assert!(request_id.starts_with("l3req_"));
        assert_eq!(reqs[0]["command_id"], "secret.set");
        assert!(
            !reqs[0]["request_json"]
                .as_str()
                .unwrap()
                .contains("top-secret-bridge-val")
        );

        // 4. POST /api/ui/approve-l3-request mints a single-use ticket and consumes queue entry.
        let approve_body = serde_json::json!({
            "request_id": request_id,
            "ttl_secs": 60
        })
        .to_string();
        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/approve-l3-request",
            Some(&token),
            Some(&approve_body),
        )
        .await;
        assert_eq!(st, 200, "approve failed: {body}");
        let approve_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(approve_json["ok"], true);
        assert_eq!(approve_json["request_id"], request_id);
        assert_eq!(approve_json["ttl_secs"], 60);
        let approved_ticket = approve_json["ticket"].as_str().unwrap().to_string();
        assert!(approved_ticket.contains('.'));

        // Re-approving the already-consumed request_id must fail (404).
        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/approve-l3-request",
            Some(&token),
            Some(&approve_body),
        )
        .await;
        assert_eq!(st, 404);
        let err_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(err_json["ok"], false);
        assert!(err_json["error"]["code"].is_string());

        // Pending queue is now empty.
        let (st, _, body) =
            raw_http_request(addr, "GET", "/api/ui/l3-pending", Some(&token), None).await;
        assert_eq!(st, 200);
        let empty_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert!(empty_json["requests"].as_array().unwrap().is_empty());

        // 5. Redeem minted ticket via LocalCli: executes secret.set ONCE, then fails replay!
        let redeemed = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(approved_ticket.clone()),
                },
                Some(&proj_dir),
                cli_req.clone(),
            )
            .await
            .expect("dispatch redeemed");
        assert!(
            redeemed.ok,
            "approved ticket must execute once: {:?}",
            redeemed.error
        );

        let replayed = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(approved_ticket),
                },
                Some(&proj_dir),
                cli_req,
            )
            .await
            .expect("dispatch replayed");
        assert!(!replayed.ok);
        assert_eq!(
            replayed.error.as_ref().unwrap().code,
            wpmmcc_protocol::ErrorCode::AuthHumanApprovalRequired
        );

        // 6. POST /api/ui/issue-l3-ticket mints a direct HumanUi ticket for a specific command.
        let direct_req = CommandRequest::SecretSet {
            key: "UI_BRIDGE_DIRECT_KEY".to_string(),
            value: "direct-secret-val".to_string(),
            env_profile: "staging".to_string(),
        };
        let issue_body = serde_json::json!({
            "project_dir": proj_dir.to_string_lossy().to_string(),
            "request": direct_req,
            "ttl_secs": 45
        })
        .to_string();
        let (st, _, body) = raw_http_request(
            addr,
            "POST",
            "/api/ui/issue-l3-ticket",
            Some(&token),
            Some(&issue_body),
        )
        .await;
        assert_eq!(st, 200, "issue ticket failed: {body}");
        let issue_json: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(issue_json["ok"], true);
        assert_eq!(issue_json["ttl_secs"], 45);
        let direct_ticket = issue_json["ticket"].as_str().unwrap().to_string();

        let direct_once = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(direct_ticket.clone()),
                },
                Some(&proj_dir),
                direct_req.clone(),
            )
            .await
            .expect("dispatch direct once");
        assert!(
            direct_once.ok,
            "direct issued ticket must execute once: {:?}",
            direct_once.error
        );

        let direct_replay = client
            .dispatch(
                &CallerContext::LocalCli {
                    interactive_tty: false,
                    ui_nonce: Some(direct_ticket),
                },
                Some(&proj_dir),
                direct_req,
            )
            .await
            .expect("dispatch direct replay");
        assert!(!direct_replay.ok);
        assert_eq!(
            direct_replay.error.as_ref().unwrap().code,
            wpmmcc_protocol::ErrorCode::AuthHumanApprovalRequired
        );

        server_task.abort();
        owner_handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&proj_dir);
        let _ = std::fs::remove_dir_all(&tmp_home);
    }

    #[test]
    fn write_ui_e2e_report_merges_native_window_and_creates_parents() {
        let tmp_dir = std::env::temp_dir().join(format!(
            "wpmmcc-ui-e2e-report-test-{}",
            Uuid::new_v4().simple()
        ));
        let report_path = tmp_dir.join("nested").join("report.json");
        let meta = serde_json::json!({
            "label": "main",
            "title": "wpmmcc-dev",
            "is_visible": true,
            "inner_width": 1280,
            "inner_height": 840,
            "scale_factor": 2.0
        });
        let ok = write_ui_e2e_report(
            &report_path,
            serde_json::json!({ "ok": true, "tabs_verified": 7 }),
            Some(&meta),
        )
        .expect("write report");
        assert!(ok);
        let parsed: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&report_path).unwrap()).unwrap();
        assert_eq!(parsed["ok"], true);
        assert_eq!(parsed["tabs_verified"], 7);
        assert_eq!(parsed["native_window"]["label"], "main");
        assert_eq!(parsed["native_window"]["is_visible"], true);

        let fail_ok = write_ui_e2e_report(
            &report_path,
            serde_json::json!({ "ok": false, "error": "boom" }),
            None,
        )
        .expect("write fail report");
        assert!(!fail_ok);

        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[test]
    fn loopback_updater_url_detection_works() {
        let local_ip: tauri::Url = "http://127.0.0.1:18999/update.json".parse().unwrap();
        let localhost: tauri::Url = "http://localhost:8080/update.json".parse().unwrap();
        let ipv6: tauri::Url = "http://[::1]:8080/update.json".parse().unwrap();
        let remote: tauri::Url = "https://releases.wpmmcc.dev/desktop/darwin/aarch64/0.1.0"
            .parse()
            .unwrap();
        assert!(is_loopback_updater_url(&local_ip));
        assert!(is_loopback_updater_url(&localhost));
        assert!(is_loopback_updater_url(&ipv6));
        assert!(!is_loopback_updater_url(&remote));
    }

    #[test]
    fn native_ui_e2e_script_covers_ipc_and_all_8_views() {
        for needle in [
            "get_profile_info",
            "run_hardware_doctor",
            "check_desktop_update",
            "finish_ui_e2e",
            "e2e_emit_bus_ping",
            "e2e_loopback_get",
            "e2e_seed_preview_telemetry",
            "概览与规范",
            "项目环境",
            "任务看板",
            "测试与预览",
            "问题与 Agent",
            "安全与密钥",
            "项目协同",
            "交付导出",
            "board_audit_rendered",
            "issue_created_from_preview",
            "l3_cancel_worked",
            "checkpoint_restored",
            "tarball_exported",
            "registry_refreshed",
            "project_reindexed",
            "project_deleted_safe",
        ] {
            assert!(
                NATIVE_UI_E2E_JS.contains(needle),
                "NATIVE_UI_E2E_JS missing expected needle: {needle}"
            );
        }

        let injected = build_native_ui_e2e_script_with_config(
            Some("http://127.0.0.1:19999"),
            Some("BASE64_PUBKEY"),
        );
        assert!(injected.starts_with("window.__WPMMCC_E2E_CONFIG__ = "));
        assert!(injected.contains("http://127.0.0.1:19999"));
        assert!(injected.contains("BASE64_PUBKEY"));
        assert!(injected.contains("finish_ui_e2e"));
    }

    #[tokio::test]
    async fn project_dir_validator_blocks_non_project_dirs_and_allows_valid_workspaces() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-desktop-sandbox-val-{}",
            Uuid::new_v4().simple()
        ));
        let home = base.join("home");
        let non_project = base.join("arbitrary-dir");
        let valid_project = base.join("valid-proj");
        std::fs::create_dir_all(&home).unwrap();
        std::fs::create_dir_all(&non_project).unwrap();
        std::fs::create_dir_all(&valid_project).unwrap();

        let profile_cfg = ProfileConfig::resolve_with_home(&home, Some("ut-sandbox"));
        let ui_secret = generate_ui_secret();
        let mut owner_handle =
            OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).expect("start owner");
        let client = OwnerClient::connect_existing(&profile_cfg, Some(&ui_secret))
            .await
            .expect("connect owner");
        let owner = OwnerManager::from_existing_client(profile_cfg, ui_secret, client);

        // Populate valid run.json and workspace.toml in a directory WITHOUT wpmmcc.json
        let sample_run_json = r#"{"targets":[{"id":"t1","label":"Test","command":"echo hi","inputs":[]}]}"#;
        let sample_workspace_toml = "schema_version = \"1.0\"\nprofile = \"web\"\n\n[[services]]\nid = \"api\"\nlabel = \"API\"\nprovider = \"native\"\nport = 8080\n";
        std::fs::write(non_project.join("run.json"), sample_run_json).unwrap();
        std::fs::write(non_project.join("workspace.toml"), sample_workspace_toml).unwrap();

        assert!(validate_registered_or_valid_project_dir("").is_none());
        assert!(validate_registered_or_valid_project_dir("   ").is_none());
        assert!(
            validate_registered_or_valid_project_dir(
                &base.join("does-not-exist").to_string_lossy()
            )
            .is_none()
        );
        assert!(
            validate_registered_or_valid_project_dir(&non_project.to_string_lossy()).is_none()
        );
        assert!(list_run_targets_inner(&owner, &non_project.to_string_lossy()).await.is_empty());
        assert!(list_workspace_services_inner(&owner, &non_project.to_string_lossy()).await.is_empty());

        // Valid project with wpmmcc.json + workspace.toml + run.json is accepted
        std::fs::write(valid_project.join("wpmmcc.json"), r#"{"name":"ok"}"#).unwrap();
        std::fs::write(valid_project.join("run.json"), sample_run_json).unwrap();
        std::fs::write(valid_project.join("workspace.toml"), sample_workspace_toml).unwrap();

        let validated =
            validate_registered_or_valid_project_dir(&valid_project.to_string_lossy()).unwrap();
        assert_eq!(validated, std::fs::canonicalize(&valid_project).unwrap());
        let services = list_workspace_services_inner(&owner, &valid_project.to_string_lossy()).await;
        assert_eq!(services.len(), 1);
        assert_eq!(services[0].id, "api");
        let targets = list_run_targets_inner(&owner, &valid_project.to_string_lossy()).await;
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].id, "t1");

        owner_handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn preview_proxy_keys_are_scoped_per_project_dir_and_preserve_legacy_default() {
        assert_eq!(normalize_preview_key(None, ""), "default");
        assert_eq!(normalize_preview_key(None, "  web "), "web");
        assert_eq!(normalize_preview_key(Some("   "), "default"), "default");

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-preview-scope-{}",
            Uuid::new_v4().simple()
        ));
        let proj_a = base.join("proj-a");
        let proj_b = base.join("proj-b");
        std::fs::create_dir_all(&proj_a).unwrap();
        std::fs::create_dir_all(&proj_b).unwrap();

        let key_a = normalize_preview_key(Some(&proj_a.to_string_lossy()), "default");
        let key_b = normalize_preview_key(Some(&proj_b.to_string_lossy()), "default");
        assert_ne!(key_a, key_b);
        assert!(key_a.ends_with("::default"));
        assert!(key_b.ends_with("::default"));

        // Equivalent path with trailing slash normalizes to identical canonical key
        let key_a_trailing = normalize_preview_key(
            Some(&format!("{}/", proj_a.to_string_lossy())),
            "default",
        );
        assert_eq!(key_a, key_a_trailing);

        // Non-existent path falls back to trimmed path without panicking
        let fallback_key = normalize_preview_key(Some("  /nonexistent/proj-x  "), "api");
        assert_eq!(fallback_key, "/nonexistent/proj-x::api");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn bus_event_loop_recovers_from_broadcast_lag_and_emits_resync_required() {
        let (tx, rx) = tokio::sync::broadcast::channel::<BusEvent>(256);

        // Overflow the 256-slot broadcast buffer before the consumer polls (>256 events).
        for i in 0..300u32 {
            let _ = tx.send(BusEvent {
                event_id: format!("ev_{i}"),
                epoch: "ep_test".to_string(),
                seq: u64::from(i) + 1,
                event: "fs.changed".to_string(),
                project_id: Some("proj_lag".to_string()),
                env_id: None,
                execution_id: None,
                detail: serde_json::json!(format!("file-{i}.txt")),
                resync_required: false,
            });
        }

        let collected = Arc::new(StdMutex::new(Vec::<BusEvent>::new()));
        let collected_task = collected.clone();
        let forward_task = tokio::spawn(async move {
            forward_bus_events(rx, move |evt| {
                collected_task.lock().unwrap().push(evt);
            })
            .await;
        });

        // Allow the forwarding loop to drain lagged + buffered events, then send a fresh event.
        tokio::time::sleep(std::time::Duration::from_millis(40)).await;
        let _ = tx.send(BusEvent {
            event_id: "ev_post".to_string(),
            epoch: "ep_test".to_string(),
            seq: 301,
            event: "board.upsert.completed".to_string(),
            project_id: Some("proj_lag".to_string()),
            env_id: None,
            execution_id: None,
            detail: serde_json::json!("post-lag-ok"),
            resync_required: false,
        });
        drop(tx);

        forward_task.await.expect("forward task finishes cleanly on Closed");

        let events = collected.lock().unwrap();
        let resync = events
            .iter()
            .find(|e| e.event == "bus.resync_required")
            .expect("must emit bus.resync_required after >256 overflow");
        assert_eq!(resync.project_id, None);
        assert!(resync.resync_required);
        assert_eq!(resync.detail, serde_json::json!("skipped=44"));
        assert!(
            events
                .iter()
                .any(|e| e.event == "board.upsert.completed" && e.detail == serde_json::json!("post-lag-ok")),
            "event loop must keep receiving subsequent events after RecvError::Lagged"
        );
    }

    #[tokio::test]
    async fn a01_desktop_fails_closed_when_owner_lock_held_and_dead_health() {
        use wpmmcc_core_bus::daemon::{DaemonInfo, write_daemon_info_atomic};
        use wpmmcc_core_bus::owner::OwnerLockGuard;

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-desktop-a01-locked-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let profile_cfg = ProfileConfig::resolve_with_home(&base, Some("desktop-locked"));
        profile_cfg.ensure_dirs().unwrap();

        let guard = OwnerLockGuard::try_acquire(&profile_cfg.owner_lock_file).unwrap();
        let dead_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead_listener.local_addr().unwrap();
        drop(dead_listener);
        write_daemon_info_atomic(
            &profile_cfg.daemon_file,
            &DaemonInfo {
                pid: 999_999,
                profile: profile_cfg.profile_name.clone(),
                instance_id: "own_dead".into(),
                protocol_version: wpmmcc_protocol::PROTOCOL_VERSION.into(),
                min_supported_version: wpmmcc_protocol::MIN_SUPPORTED_PROTOCOL_VERSION.into(),
                listen_addr: dead_addr.to_string(),
                token: "dead-tok".into(),
                epoch: "ep-dead".into(),
                started_at: "2026-12-01T00:00:00Z".into(),
            },
        )
        .unwrap();

        let ui_secret = generate_ui_secret();
        let err = connect_or_spawn_desktop_owner(&profile_cfg, &ui_secret, None)
            .await
            .err()
            .expect("must fail closed when owner.lock held & /health dead");
        assert_eq!(err.code, ErrorCode::OwnerUnavailable);

        drop(guard);
        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn a01_desktop_attaches_without_killing_active_operations() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-desktop-a01-active-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&base).unwrap();
        let profile_cfg = ProfileConfig::resolve_with_home(&base, Some("desktop-active"));
        profile_cfg.ensure_dirs().unwrap();

        // Start a headless owner (ui_secret: None) with an active Running operation.
        let mut owner_handle = OwnerServer::start(profile_cfg.clone(), None).unwrap();
        let headless_instance_id = owner_handle.info().instance_id.clone();
        owner_handle
            .bus()
            .index()
            .insert_operation(&OperationRecord {
                operation_id: "op_active_1".into(),
                idempotency_key: None,
                owner_instance_id: headless_instance_id.clone(),
                caller_kind: "local_cli".into(),
                caller_id: "cli".into(),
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

        let ui_secret = generate_ui_secret();
        let attached = connect_or_spawn_desktop_owner(&profile_cfg, &ui_secret, None)
            .await
            .expect("must attach to existing owner while active ops exist");
        assert_eq!(attached.daemon_info().instance_id, headless_instance_id);
        assert!(!attached.spawned_by_this_client());

        let active_ops = attached.list_operations(None, true).await.unwrap();
        assert_eq!(active_ops.len(), 1);
        assert_eq!(active_ops[0].operation_id, "op_active_1");

        owner_handle.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn m05_tauri_diagnostic_helper_handles_absent_vs_failed_staging() {
        let base = std::env::temp_dir().join(format!(
            "wpmmcc-tauri-m05-{}",
            Uuid::new_v4().simple()
        ));
        std::fs::create_dir_all(&base).unwrap();

        let ok_cfg = ProfileConfig::resolve_with_home(&base.join("home-ok"), Some("m05ok"));
        assert!(stage_bundled_binaries_with_diagnostics(&ok_cfg, None).is_none());

        let bad_cfg = ProfileConfig::resolve_with_home(&base.join("home-bad"), Some("m05bad"));
        std::fs::create_dir_all(&bad_cfg.data_dir).unwrap();
        // Block bin_dir creation with a regular file
        std::fs::write(&bad_cfg.bin_dir, b"not-a-directory").unwrap();
        let shell_logger = DesktopShellLogger::new(bad_cfg.logs_dir.clone());
        let diag = stage_bundled_binaries_with_diagnostics(&bad_cfg, Some(&shell_logger))
            .expect("blocked bin_dir must return diagnostic error");
        assert!(
            diag.contains("create_bin_dir") && diag.contains(&bad_cfg.bin_dir.to_string_lossy().to_string()),
            "diag={diag}"
        );
        let shell_log_text = std::fs::read_to_string(shell_logger.active_log_path()).unwrap();
        assert!(shell_log_text.contains("[staging]"));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn shell_logger_rotates_three_files_and_redacts_secrets() {
        let base = std::env::temp_dir().join(format!(
            "wpmmcc-shell-log-{}",
            Uuid::new_v4().simple()
        ));
        let logger = DesktopShellLogger::with_limits(base.clone(), 1024, 3);
        for i in 0..40 {
            logger.log_line(
                "ERROR",
                "ipc",
                &format!(
                    "entry-{i:02} failed with Authorization: Bearer secret_tok_{i} and sk-live-abcdef0123456789abcdef payload padding 0123456789abcdef0123456789"
                ),
            );
        }

        let f0 = base.join("desktop-shell.log");
        let f1 = base.join("desktop-shell.log.1");
        let f2 = base.join("desktop-shell.log.2");
        let f3 = base.join("desktop-shell.log.3");
        assert!(f0.is_file());
        assert!(f1.is_file());
        assert!(f2.is_file());
        assert!(!f3.exists(), "max_files=3 must never create .3");

        for p in [&f0, &f1, &f2] {
            let txt = std::fs::read_to_string(p).unwrap();
            assert!(!txt.contains("secret_tok_"), "secret leaked in {p:?}: {txt}");
            assert!(!txt.contains("sk-live-abcdef"), "API key leaked in {p:?}: {txt}");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn updater_loopback_minisign_verifies_valid_and_rejects_tampered_wrong_key_and_dummy_keys() {
        use ring::rand::SystemRandom;
        use ring::signature::{Ed25519KeyPair, KeyPair};
        use std::sync::atomic::{AtomicBool, Ordering};

        fn format_ephemeral_minisign_pubkey(kp: &Ed25519KeyPair, key_id: [u8; 8]) -> String {
            let mut raw = Vec::with_capacity(42);
            raw.extend_from_slice(b"Ed");
            raw.extend_from_slice(&key_id);
            raw.extend_from_slice(kp.public_key().as_ref());
            let inner = format!("untrusted comment: ephemeral test key\n{}\n", B64.encode(&raw));
            B64.encode(inner.as_bytes())
        }

        fn sign_ephemeral_minisign(
            kp: &Ed25519KeyPair,
            key_id: [u8; 8],
            artifact: &[u8],
            version: &str,
        ) -> String {
            let sig_data = kp.sign(artifact);
            let mut raw_sig = Vec::with_capacity(74);
            raw_sig.extend_from_slice(b"Ed");
            raw_sig.extend_from_slice(&key_id);
            raw_sig.extend_from_slice(sig_data.as_ref());

            let trusted_comment = format!("timestamp:1700000000\tfile:app.tar.gz\tversion:{version}");
            let mut global_msg = Vec::with_capacity(64 + trusted_comment.len());
            global_msg.extend_from_slice(sig_data.as_ref());
            global_msg.extend_from_slice(trusted_comment.as_bytes());
            let sig_global = kp.sign(&global_msg);

            let sig_text = format!(
                "untrusted comment: ephemeral sig\n{}\ntrusted comment: {trusted_comment}\n{}\n",
                B64.encode(&raw_sig),
                B64.encode(sig_global.as_ref())
            );
            B64.encode(sig_text.as_bytes())
        }

        let rng = SystemRandom::new();
        let pkcs8_a = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp_a = Ed25519KeyPair::from_pkcs8(pkcs8_a.as_ref()).unwrap();
        let key_id_a: [u8; 8] = [0xA1, 0xB2, 0xC3, 0xD4, 0xE5, 0xF6, 0x17, 0x28];
        let pub_a = format_ephemeral_minisign_pubkey(&kp_a, key_id_a);

        let pkcs8_b = Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
        let kp_b = Ed25519KeyPair::from_pkcs8(pkcs8_b.as_ref()).unwrap();
        let key_id_b: [u8; 8] = [0x99, 0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22];
        let pub_b = format_ephemeral_minisign_pubkey(&kp_b, key_id_b);

        let valid_artifact = b"wpmmcc-valid-release-tarball-payload-v9.9.9".to_vec();
        let tampered_artifact = b"wpmmcc-TAMPERED-release-tarball-payload-v9".to_vec();
        let sig_a = sign_ephemeral_minisign(&kp_a, key_id_a, &valid_artifact, "9.9.9");

        let tamper_flag = Arc::new(AtomicBool::new(false));
        let tamper_for_srv = tamper_flag.clone();
        let valid_for_srv = valid_artifact.clone();
        let tampered_for_srv = tampered_artifact.clone();
        let sig_for_srv = sig_a.clone();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let dl_url = format!("{base_url}/app.tar.gz");

        let router = Router::new()
            .route(
                "/update.json",
                get(move || {
                    let dl_url = dl_url.clone();
                    let sig_for_srv = sig_for_srv.clone();
                    async move {
                        Json(serde_json::json!({
                            "version": "9.9.9",
                            "notes": "Ephemeral Minisign loopback test",
                            "pub_date": "2026-12-01T00:00:00Z",
                            "url": dl_url,
                            "signature": sig_for_srv
                        }))
                    }
                }),
            )
            .route(
                "/app.tar.gz",
                get(move || {
                    let tamper = tamper_for_srv.load(Ordering::SeqCst);
                    let bytes = if tamper {
                        tampered_for_srv.clone()
                    } else {
                        valid_for_srv.clone()
                    };
                    async move { bytes }
                }),
            );

        let srv_task = tokio::spawn(async move {
            let _ = axum::serve(listener, router).await;
        });

        let mut ctx = tauri::test::mock_context(tauri::test::noop_assets());
        ctx.config_mut().plugins.0.insert(
            "updater".to_string(),
            serde_json::json!({
                "pubkey": "",
                "endpoints": ["https://releases.wpmmcc.dev/desktop/latest.json"],
                // Loopback HTTP mocks for this unit test only; production default endpoints stay HTTPS.
                "dangerousInsecureTransportProtocol": true
            }),
        );
        let app = tauri::test::mock_builder()
            .plugin(tauri_plugin_updater::Builder::new().build())
            .build(ctx)
            .expect("mock tauri app");
        let endpoint = format!("{base_url}/update.json");

        // 1. Dummy sequential key and empty key MUST fail closed before making any HTTP call
        assert!(
            build_desktop_updater_with_overrides(
                app.handle(),
                Some(endpoint.clone()),
                Some(DUMMY_SEQUENTIAL_UPDATER_PUBKEY.to_string()),
            )
            .is_err()
        );
        assert!(
            build_desktop_updater_with_overrides(
                app.handle(),
                Some(endpoint.clone()),
                Some(String::new()),
            )
            .is_err()
        );

        // 2. Valid key A + valid artifact passes Minisign verification and returns exact bytes
        let updater_ok = build_desktop_updater_with_overrides(
            app.handle(),
            Some(endpoint.clone()),
            Some(pub_a.clone()),
        )
        .unwrap();
        let update_ok = updater_ok.check().await.unwrap().expect("update available");
        assert_eq!(update_ok.version, "9.9.9");
        let downloaded = update_ok.download(|_, _| {}, || {}).await.unwrap();
        assert_eq!(downloaded, valid_artifact);

        // 3. Tampered artifact bytes MUST fail Minisign signature verification
        tamper_flag.store(true, Ordering::SeqCst);
        let updater_tamper = build_desktop_updater_with_overrides(
            app.handle(),
            Some(endpoint.clone()),
            Some(pub_a),
        )
        .unwrap();
        let update_tamper = updater_tamper.check().await.unwrap().expect("update available");
        assert!(
            update_tamper.download(|_, _| {}, || {}).await.is_err(),
            "tampered artifact must be rejected by Minisign verification"
        );

        // 4. Wrong key B MUST fail Minisign signature verification
        tamper_flag.store(false, Ordering::SeqCst);
        let updater_wrong = build_desktop_updater_with_overrides(
            app.handle(),
            Some(endpoint),
            Some(pub_b),
        )
        .unwrap();
        let update_wrong = updater_wrong.check().await.unwrap().expect("update available");
        assert!(
            update_wrong.download(|_, _| {}, || {}).await.is_err(),
            "wrong public key must be rejected by Minisign verification"
        );

        srv_task.abort();
    }

    #[tokio::test]
    async fn r12_owner_manager_invalidates_reconnects_retries_l0_only_reconciles_idem_and_emits_resync() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-desktop-r12-recovery-{}",
            Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let profile_cfg = ProfileConfig::resolve_with_home(&base, Some("desktop-r12"));
        profile_cfg.ensure_dirs().unwrap();

        let ui_secret = generate_ui_secret();

        // 1. Start Owner #1 and attach OwnerManager
        let mut owner1 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let inst1 = owner1.info().instance_id.clone();
        let epoch1 = owner1.info().epoch.clone();
        let manager = OwnerManager::new(profile_cfg.clone(), ui_secret.clone());
        let mut resync_rx = manager.subscribe_resync_events();
        let c1 = manager.connect_initial().await.unwrap();
        assert_eq!(c1.daemon_info().instance_id, inst1);

        let init = manager
            .dispatch_human_ui(
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "R12 Demo".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok, "init failed: {:?}", init.error);

        // 2. Owner #1 crashes / shuts down and replacement Owner #2 starts with new instance_id + epoch
        owner1.shutdown().await;
        let mut owner2 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let inst2 = owner2.info().instance_id.clone();
        let epoch2 = owner2.info().epoch.clone();
        assert_ne!(inst1, inst2);
        assert_ne!(epoch1, epoch2);

        // L0 PureRead (`BoardList`) on stale cached Owner #1 MUST invalidate, reconnect to Owner #2,
        // automatically retry ONCE, succeed, and emit `bus.resync_required`!
        let read_recovered = manager
            .dispatch_human_ui(Some(&proj), CommandRequest::BoardList)
            .await
            .expect("L0 PureRead must automatically recover and succeed on Owner #2");
        assert!(read_recovered.ok, "err={:?}", read_recovered.error);
        assert_eq!(manager.current_instance_id(), inst2);
        assert_eq!(manager.current_epoch(), epoch2);

        let resync1 = resync_rx
            .try_recv()
            .expect("must emit bus.resync_required on Owner #1 -> #2 transition");
        assert_eq!(resync1.event, "bus.resync_required");
        assert!(resync1.resync_required);
        assert_eq!(resync1.epoch, epoch2);

        // 3. Owner #2 crashes and Owner #3 starts -> mutating L1 `BoardUpsert` (no idempotency key)
        // MUST invalidate & reconnect to Owner #3, emit resync, and MUST NOT blindly replay!
        owner2.shutdown().await;
        let mut owner3 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let inst3 = owner3.info().instance_id.clone();
        let epoch3 = owner3.info().epoch.clone();

        let write_err = manager
            .dispatch_human_ui(
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("TASK-NO-REPLAY".into()),
                    title: "Must Not Auto-Replay".into(),
                    column: wpmmcc_protocol::BoardColumn::Doing,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
            )
            .await
            .expect_err("mutating command MUST NOT be blindly replayed after owner crash");
        assert_eq!(write_err.code, ErrorCode::OwnerUnavailable);
        assert!(write_err.retryable);
        assert_eq!(manager.current_instance_id(), inst3);

        let resync2 = resync_rx
            .try_recv()
            .expect("must emit bus.resync_required on Owner #2 -> #3 transition");
        assert_eq!(resync2.event, "bus.resync_required");
        assert_eq!(resync2.epoch, epoch3);

        // Verify TASK-NO-REPLAY was NOT created on Owner #3!
        let board_after = manager
            .dispatch_human_ui(Some(&proj), CommandRequest::BoardList)
            .await
            .unwrap();
        assert!(board_after.ok);
        let cards = board_after.data.unwrap()["cards"]
            .as_array()
            .cloned()
            .unwrap_or_default();
        assert!(
            !cards
                .iter()
                .any(|c| c["card_id"].as_str() == Some("TASK-NO-REPLAY")),
            "mutating BoardUpsert must not have been blindly replayed: {cards:?}"
        );

        // 4. Reconcile mutating command via explicit `idempotency_key` across Owner #3 -> #4 replacement!
        let idem_req = CommandRequest::BoardUpsert {
            card_id: Some("TASK-IDEM-OK".into()),
            title: "Reconciled Card".into(),
            column: wpmmcc_protocol::BoardColumn::Doing,
            note: None,
            expected_revision: None,
            claimed_by: None,
        };
        let committed = manager
            .dispatch_human_ui_with_idempotency(
                Some(&proj),
                idem_req.clone(),
                Some("r12-idem-1"),
            )
            .await
            .unwrap();
        assert!(committed.ok, "err={:?}", committed.error);

        owner3.shutdown().await;
        let mut owner4 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let inst4 = owner4.info().instance_id.clone();
        let epoch4 = owner4.info().epoch.clone();

        // Dispatch with same idempotency_key against stale Owner #3 -> reconnects to Owner #4 and
        // safely reconciles against the persisted Succeeded operation in control.sqlite!
        let reconciled = manager
            .dispatch_human_ui_with_idempotency(Some(&proj), idem_req, Some("r12-idem-1"))
            .await
            .expect("persisted Succeeded idempotency_key should reconcile cleanly on Owner #4");
        assert!(reconciled.ok, "err={:?}", reconciled.error);
        assert_eq!(manager.current_instance_id(), inst4);
        let resync3 = resync_rx
            .try_recv()
            .expect("must emit bus.resync_required on Owner #3 -> #4 transition");
        assert_eq!(resync3.epoch, epoch4);

        // 5. `poll_events` and `handshake` also recover seamlessly from Owner #4 -> #5!
        owner4.shutdown().await;
        let mut owner5 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let inst5 = owner5.info().instance_id.clone();
        let epoch5 = owner5.info().epoch.clone();

        let poll = manager
            .poll_events(Some(0), Some(&epoch4))
            .await
            .expect("poll_events must invalidate stale client and reconnect to Owner #5");
        assert_eq!(poll.epoch, epoch5);
        assert!(poll.resync_required, "stale epoch4 on Owner #5 must set resync_required=true");
        assert_eq!(manager.current_instance_id(), inst5);

        let hs = manager.handshake().await.unwrap();
        assert_eq!(hs.owner_instance_id, inst5);

        owner5.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a10_verify_ui_token_uses_constant_time_compare_and_rejects_mismatches() {
        let mut ok_headers = HeaderMap::new();
        ok_headers.insert("X-Wpmmcc-Ui-Token", HeaderValue::from_static("tok_secret_123456"));
        assert!(verify_ui_token(&ok_headers, "tok_secret_123456").is_ok());

        // Same length mismatch
        assert_eq!(
            verify_ui_token(&ok_headers, "tok_secret_123457"),
            Err(StatusCode::UNAUTHORIZED)
        );
        // Different length mismatch
        assert_eq!(
            verify_ui_token(&ok_headers, "tok_secret_12345"),
            Err(StatusCode::UNAUTHORIZED)
        );
        // Empty expected rejected fail-closed
        let mut empty_headers = HeaderMap::new();
        empty_headers.insert("X-Wpmmcc-Ui-Token", HeaderValue::from_static(""));
        assert_eq!(verify_ui_token(&empty_headers, ""), Err(StatusCode::UNAUTHORIZED));
        // Missing header rejected
        assert_eq!(
            verify_ui_token(&HeaderMap::new(), "tok_secret_123456"),
            Err(StatusCode::UNAUTHORIZED)
        );
    }

    #[test]
    fn a5_owner_supervisor_enforces_two_restarts_per_60s_cap_backoff_and_manual_reset() {
        let mut sup = OwnerSupervisorState::new();
        assert_eq!(sup.phase, OwnerSupervisorPhase::Starting);
        assert!(!sup.safe_mode);

        let t0 = Instant::now();
        // 1st automatic restart -> 500ms backoff
        let b1 = sup.record_failure_and_plan_restart(t0, "crash 1".into());
        assert_eq!(b1, Some(Duration::from_millis(500)));
        assert_eq!(sup.phase, OwnerSupervisorPhase::Recovering);
        assert_eq!(sup.recent_restart_timestamps.len(), 1);

        // 2nd automatic restart within 60s -> 2000ms backoff
        let b2 = sup.record_failure_and_plan_restart(t0 + Duration::from_secs(10), "crash 2".into());
        assert_eq!(b2, Some(Duration::from_millis(2000)));
        assert_eq!(sup.phase, OwnerSupervisorPhase::Recovering);
        assert_eq!(sup.recent_restart_timestamps.len(), 2);

        // 3rd failure within 60s -> budget exhausted -> Error state, returns None (stop hammering!)
        let b3 = sup.record_failure_and_plan_restart(t0 + Duration::from_secs(20), "crash 3".into());
        assert_eq!(b3, None);
        assert_eq!(sup.phase, OwnerSupervisorPhase::Error);
        assert_eq!(sup.last_error.as_deref(), Some("crash 3"));

        // Sliding window expires after >60s -> allows fresh restart again
        let b_after = sup.record_failure_and_plan_restart(
            t0 + Duration::from_secs(75),
            "later crash".into(),
        );
        assert_eq!(b_after, Some(Duration::from_millis(500)));
        assert_eq!(sup.recent_restart_timestamps.len(), 1);

        // Manual restart with safe_mode resets budget cleanly
        sup.reset_for_manual_restart(true);
        assert_eq!(sup.phase, OwnerSupervisorPhase::Starting);
        assert!(sup.safe_mode);
        assert!(sup.recent_restart_timestamps.is_empty());
        assert_eq!(sup.last_error, None);
    }

    #[test]
    fn a10_fallback_diagnostics_writes_redacted_bundle_even_when_owner_is_dead() {
        let base = std::env::temp_dir().join(format!(
            "wpmmcc-fallback-diag-{}",
            Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&base, Some("diag-dead"));
        cfg.ensure_dirs().unwrap();
        let logger = DesktopShellLogger::new(cfg.logs_dir.clone());
        logger.log_line("ERROR", "supervisor", "failed with Authorization: Bearer super_secret_999");

        let info = cfg.to_runtime_info();
        let status = OwnerStatusDto {
            state: OwnerSupervisorPhase::Error,
            safe_mode: false,
            recent_restarts: 2,
            max_restarts_per_window: 2,
            last_error: Some("owner crash token=sk-live-abcdef0123456789abcdef".to_string()),
            instance_id: None,
            epoch: None,
        };

        let out_path = export_fallback_diagnostics_inner(&cfg, &info, &status, &logger)
            .expect("fallback diagnostics must succeed while owner is dead");
        assert!(Path::new(&out_path).is_file());
        let text = std::fs::read_to_string(&out_path).unwrap();
        assert!(!text.contains("super_secret_999"), "shell log secret leaked: {text}");
        assert!(!text.contains("sk-live-abcdef"), "last_error secret leaked: {text}");
        let parsed: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(parsed["mode"], "fallback_shell_diagnostics");
        assert_eq!(parsed["owner_status"]["state"], "error");
        assert_eq!(parsed["profile_info"]["profile_name"], "diag-dead");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn k26_refresh_profile_info_reads_storage_override_live() {
        let base = std::env::temp_dir().join(format!(
            "wpmmcc-k26-profile-{}",
            Uuid::new_v4().simple()
        ));
        let cfg = ProfileConfig::resolve_with_home(&base, Some("k26-live"));
        cfg.ensure_dirs().unwrap();
        let store = StdRwLock::new(cfg.to_runtime_info());
        let migrated_dir = base.join("custom-runtimes-disk");
        std::fs::write(
            cfg.data_dir.join("storage-override.json"),
            serde_json::json!({
                "runtimes_dir": migrated_dir.to_string_lossy(),
                "models_cache_dir": migrated_dir.join("models").to_string_lossy(),
            })
            .to_string(),
        )
        .unwrap();

        let refreshed = refresh_profile_info(&cfg, &store, None);
        assert_eq!(refreshed.runtimes_dir, migrated_dir.to_string_lossy());
        assert_eq!(store.read().unwrap().runtimes_dir, migrated_dir.to_string_lossy());

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn k30_b5_loopback_pkce_callback_server_validates_state_nonce_and_is_single_use() {
        // API URL policy checks
        assert_eq!(
            validate_desktop_cloud_api_url("https://api.wpmmcc.dev/", false, false).unwrap(),
            OFFICIAL_CLOUD_API_BASE_URL
        );
        assert!(validate_desktop_cloud_api_url("https://custom.example.com", false, false).is_err());
        assert_eq!(
            validate_desktop_cloud_api_url("https://custom.example.com/", true, false).unwrap(),
            "https://custom.example.com"
        );
        assert!(validate_desktop_cloud_api_url("http://evil.example.com", true, false).is_err());
        assert!(validate_desktop_cloud_api_url("http://127.0.0.1:8787", false, false).is_err());
        assert_eq!(
            validate_desktop_cloud_api_url("http://127.0.0.1:8787", false, true).unwrap(),
            "http://127.0.0.1:8787"
        );

        let captured = Arc::new(StdMutex::new(Vec::<CloudAuthCallbackPayload>::new()));
        let captured_cb = captured.clone();

        let (dto, _cancel) = spawn_loopback_pkce_callback_server(
            OFFICIAL_CLOUD_API_BASE_URL.to_string(),
            false,
            None,
            true,
            Duration::from_secs(30),
            move |payload| {
                captured_cb.lock().unwrap().push(payload);
            },
        )
        .await
        .expect("spawn loopback callback server");

        assert_eq!(dto.api_base_url, OFFICIAL_CLOUD_API_BASE_URL);
        assert_eq!(dto.code_challenge.len(), 43);
        assert_eq!(dto.expires_in_secs, 30);
        assert!(dto.callback_url.starts_with("http://127.0.0.1:"));
        assert!(dto.authorize_url.contains("code_challenge_method=S256"));
        assert!(dto.authorize_url.contains("desktop_callback="));

        let parsed_cb = tauri::Url::parse(&dto.callback_url).unwrap();
        let addr: std::net::SocketAddr = format!(
            "127.0.0.1:{}",
            parsed_cb.port().expect("ephemeral port")
        )
        .parse()
        .unwrap();
        let nonce_path = parsed_cb.path().to_string();

        // 1. Wrong nonce -> 404, nothing emitted
        let (st, _, _) = raw_http_request(
            addr,
            "GET",
            &format!("/auth/callback/wrongnonce00000000000000?code=c1&state={}", dto.state),
            None,
            None,
        )
        .await;
        assert_eq!(st, 404);
        assert!(captured.lock().unwrap().is_empty());

        // 2. Wrong state -> 400, nothing emitted
        let (st, _, _) = raw_http_request(
            addr,
            "GET",
            &format!("{nonce_path}?code=c1&state=bad_state"),
            None,
            None,
        )
        .await;
        assert_eq!(st, 400);
        assert!(captured.lock().unwrap().is_empty());

        // 3. Disallowed custom api_url in callback query -> 400, nothing emitted
        let (st, _, _) = raw_http_request(
            addr,
            "GET",
            &format!(
                "{nonce_path}?code=c1&state={}&api_url=https%3A%2F%2Fevil.example.com",
                dto.state
            ),
            None,
            None,
        )
        .await;
        assert_eq!(st, 400);
        assert!(captured.lock().unwrap().is_empty());

        // 4. Valid nonce + state + code -> 200 HTML confirmation page + emits payload with matching PKCE verifier!
        let (st, _, body) = raw_http_request(
            addr,
            "GET",
            &format!(
                "{nonce_path}?code=wpc_valid_code_42&state={}&api_url=https%3A%2F%2Fapi.wpmmcc.dev",
                dto.state
            ),
            None,
            None,
        )
        .await;
        assert_eq!(st, 200);
        assert!(body.contains("请返回 wpmmcc-dev 桌面端确认登录"));

        let events = captured.lock().unwrap().clone();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].code, "wpc_valid_code_42");
        assert_eq!(events[0].api_url, OFFICIAL_CLOUD_API_BASE_URL);
        assert_eq!(events[0].source, "loopback");
        assert_eq!(events[0].code_verifier.len(), 64);
        assert_eq!(
            compute_pkce_s256_challenge(&events[0].code_verifier),
            dto.code_challenge,
            "PKCE S256 challenge must match emitted code_verifier"
        );

        // 5. Wait past shutdown grace window: listener MUST be closed (single-use!)
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert!(
            tokio::net::TcpStream::connect(addr).await.is_err(),
            "ephemeral loopback listener must shut down after single callback"
        );
    }

    #[tokio::test]
    async fn f06_reconnect_reconciliation_handles_failed_and_succeeded_via_direct_key_lookup() {
        use wpmmcc_core_bus::owner::OwnerServer;

        let base = std::env::temp_dir().join(format!(
            "wpmmcc-f06-reconcile-{}",
            Uuid::new_v4().simple()
        ));
        let proj = base.join("proj");
        std::fs::create_dir_all(&proj).unwrap();
        let profile_cfg = ProfileConfig::resolve_with_home(&base, Some("f06-rec"));
        profile_cfg.ensure_dirs().unwrap();
        let ui_secret = generate_ui_secret();

        let mut owner1 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();
        let manager = OwnerManager::new(profile_cfg.clone(), ui_secret.clone());
        manager.connect_initial().await.unwrap();

        let init = manager
            .dispatch_human_ui(
                None,
                CommandRequest::ProjectInit {
                    dir: proj.to_string_lossy().to_string(),
                    name: "F06 Reconcile".into(),
                    profile: wpmmcc_protocol::ProjectProfile::Script,
                    overwrite: false,
                },
            )
            .await
            .unwrap();
        assert!(init.ok);

        // Persist a terminal Failed operation with a known idempotency_key in control.sqlite
        owner1
            .bus()
            .index()
            .insert_operation(&OperationRecord {
                operation_id: "op_f06_failed_1".into(),
                idempotency_key: Some("f06-key-failed".into()),
                owner_instance_id: owner1.info().instance_id.clone(),
                caller_kind: "human_ui".into(),
                caller_id: "desktop".into(),
                command_id: "board.upsert".into(),
                project_id: None,
                env_project_id: None,
                resource_scope: "board".into(),
                state: OperationState::Failed,
                result_json: None,
                error: Some(CommandError {
                    code: ErrorCode::VersionConflict,
                    message: "persisted terminal failure".into(),
                    hint: "refresh".into(),
                    retryable: false,
                }),
                created_at_ms: 1000,
                updated_at_ms: 1001,
                project_scope: None,
                request_fingerprint: None,
            })
            .unwrap();

        // Owner #1 stops and Owner #2 starts -> stale client triggers reconnect + direct key reconciliation
        owner1.shutdown().await;
        let mut owner2 = OwnerServer::start(profile_cfg.clone(), Some(ui_secret.clone())).unwrap();

        let failed_reconciled = manager
            .dispatch_human_ui_with_idempotency(
                Some(&proj),
                CommandRequest::BoardUpsert {
                    card_id: Some("C-F06".into()),
                    title: "Should reconcile failed".into(),
                    column: wpmmcc_protocol::BoardColumn::Todo,
                    note: None,
                    expected_revision: None,
                    claimed_by: None,
                },
                Some("f06-key-failed"),
            )
            .await
            .expect("terminal Failed operation must reconcile instead of returning OwnerUnavailable");
        assert!(!failed_reconciled.ok);
        assert_eq!(
            failed_reconciled.error.as_ref().unwrap().code,
            ErrorCode::VersionConflict
        );
        assert_eq!(
            failed_reconciled.error.as_ref().unwrap().message,
            "persisted terminal failure"
        );

        owner2.shutdown().await;
        let _ = std::fs::remove_dir_all(&base);
    }
}
